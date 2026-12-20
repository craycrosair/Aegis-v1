// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! WebSocket recording (research work package B1). After an in-scope request
//! switches protocols to WebSocket, the relay forwards every byte untouched,
//! exactly as the plain bridge does, and reads a copy of each direction for
//! history: messages are reassembled, unmasked and, with `permessage-deflate`,
//! inflated (`aegis_http::WsReader`).
//!
//! History never slows the connection: messages go through a bounded queue,
//! and when history falls behind, messages are counted rather than waited
//! for. The next recorded message in that direction says how many were
//! skipped (`lost_before`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aegis_http::{Deflate, WsReader, WsSide, header_value};
use aegis_net::CancellationToken;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::record::{RecordedWsMessage, Recorder, WsSummary, now_ms};

/// Most bytes one recorded message keeps; the rest is counted.
pub const WS_KEEP: usize = 1024 * 1024;
/// Most bytes of a compressed message held to inflate it.
pub(crate) const WS_MAX_COMPRESSED: usize = 4 * 1024 * 1024;
/// Messages waiting for history before new ones are counted and skipped.
const QUEUE: usize = 4096;
/// Bytes read from one side at a time.
pub(crate) const CHUNK: usize = 16 * 1024;
/// Most messages one connection records; later ones are counted.
const MAX_MESSAGES: u64 = 50_000;
/// Most payload bytes one connection records; later messages are counted.
const MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Shared by both directions of one connection.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    pub(crate) recorded: AtomicU64,
    pub(crate) bytes: AtomicU64,
    pub(crate) not_recorded: AtomicU64,
    pub(crate) unreadable: AtomicBool,
}

impl Tally {
    /// Reserves room for one message of `len` bytes, or says there is none.
    pub(crate) fn admit(&self, len: u64) -> bool {
        let n = self.recorded.fetch_add(1, Ordering::Relaxed);
        let b = self.bytes.fetch_add(len, Ordering::Relaxed);
        if n >= MAX_MESSAGES || b.saturating_add(len) > MAX_BYTES {
            self.recorded.fetch_sub(1, Ordering::Relaxed);
            self.bytes.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        true
    }
}

/// What a WebSocket upgrade needs for its messages to be recorded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WsRecording {
    /// The history entry of the request that upgraded.
    pub(crate) exchange_id: i64,
    pub(crate) deflate: Deflate,
}

impl WsRecording {
    /// Recording for a `101 Switching Protocols` response, when it switched
    /// to WebSocket. Any other protocol is carried untouched, unrecorded.
    pub(crate) fn for_response(exchange_id: i64, headers: &[aegis_http::Header]) -> Option<Self> {
        let upgrade = header_value(headers, "upgrade")?;
        if !upgrade
            .split(|&b| b == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"websocket"))
        {
            return None;
        }
        Some(Self {
            exchange_id,
            deflate: deflate_of(headers),
        })
    }
}

/// The `permessage-deflate` settings a server's `101` accepted.
pub(crate) fn deflate_of(headers: &[aegis_http::Header]) -> Deflate {
    header_value(headers, "sec-websocket-extensions")
        .map(Deflate::from_extensions)
        .unwrap_or_default()
}

/// Copies both ways until both sides close or `cancel` fires, recording the
/// WebSocket messages on the way.
pub(crate) async fn relay<A, B>(
    browser: A,
    server: B,
    recording: WsRecording,
    recorder: Arc<dyn Recorder>,
    cancel: &CancellationToken,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (tx, mut rx) = mpsc::channel::<RecordedWsMessage>(QUEUE);
    let id = recording.exchange_id;
    let writer = tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let Err(e) = recorder.ws_message(id, message).await {
                tracing::warn!(error = %e, "a WebSocket message was not recorded");
            }
        }
        recorder
    });

    let tally = Arc::new(Tally::default());
    let (browser_read, browser_write) = tokio::io::split(browser);
    let (server_read, server_write) = tokio::io::split(server);
    let up = pump(
        browser_read,
        server_write,
        WsReader::new(
            WsSide::Client,
            recording.deflate,
            WS_KEEP,
            WS_MAX_COMPRESSED,
        ),
        tx.clone(),
        tally.clone(),
    );
    let down = pump(
        server_read,
        browser_write,
        WsReader::new(
            WsSide::Server,
            recording.deflate,
            WS_KEEP,
            WS_MAX_COMPRESSED,
        ),
        tx,
        tally.clone(),
    );
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        _ = async { tokio::join!(up, down) } => {}
    }
    // The queue closes once both pumps are dropped; what it holds is still
    // written, then the connection's summary.
    let recorder = writer.await.ok();
    if let Some(recorder) = recorder {
        let summary = WsSummary {
            recorded: tally.recorded.load(Ordering::Relaxed),
            not_recorded: tally.not_recorded.load(Ordering::Relaxed),
            unreadable: tally.unreadable.load(Ordering::Relaxed),
        };
        if let Err(e) = recorder.ws_finished(id, summary).await {
            tracing::warn!(error = %e, "a WebSocket summary was not recorded");
        }
    }
}

/// Copies one direction, reading a copy of every chunk for history.
async fn pump<R, W>(
    mut from: R,
    mut to: W,
    mut reader: WsReader,
    tx: mpsc::Sender<RecordedWsMessage>,
    tally: Arc<Tally>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let from_client = matches!(reader.side(), WsSide::Client);
    let mut buf = vec![0u8; CHUNK];
    let mut lost: u32 = 0;
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if to.write_all(&buf[..n]).await.is_err() || to.flush().await.is_err() {
            break;
        }
        if reader.stopped() {
            continue;
        }
        for m in reader.feed(&buf[..n]) {
            let len = m.data.len() as u64;
            if !tally.admit(len) {
                tally.not_recorded.fetch_add(1, Ordering::Relaxed);
                lost = lost.saturating_add(1);
                continue;
            }
            let message = RecordedWsMessage {
                from_client,
                kind: m.kind,
                data: m.data,
                size: m.size,
                truncated: m.truncated,
                compressed: m.compressed,
                inflate_failed: m.inflate_failed,
                lost_before: lost,
                at: now_ms(),
            };
            if tx.try_send(message).is_ok() {
                lost = 0;
            } else {
                tally.recorded.fetch_sub(1, Ordering::Relaxed);
                tally.bytes.fetch_sub(len, Ordering::Relaxed);
                tally.not_recorded.fetch_add(1, Ordering::Relaxed);
                lost = lost.saturating_add(1);
            }
        }
        if reader.stopped() {
            tally.unreadable.store(true, Ordering::Relaxed);
        }
    }
    let _ = to.shutdown().await;
}
