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
//!
//! Interception (B1b): on a connection without compression, each direction
//! is cut into whole frames before it is passed on, so a message that fits
//! in one frame can be held in Intercept while holding WebSocket messages is
//! on, and forwarded, replaced or dropped. Frames are otherwise passed on
//! exactly as received. A message split over several frames, a compressed
//! connection, and a frame over [`WS_MAX_HOLD`] are passed on unheld.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aegis_http::{
    Deflate, FrameSplitter, RawFrame, WsKind, WsReader, WsSide, encode_frame, header_value,
};
use aegis_net::CancellationToken;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::intercept::{Direction, HeldSummary, Intercept, Outcome};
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
/// The longest frame that can be held in Intercept; longer frames end
/// holding for that direction of the connection.
pub(crate) const WS_MAX_HOLD: usize = 4 * 1024 * 1024;

/// Shared by both directions of one connection.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    pub(crate) recorded: AtomicU64,
    pub(crate) bytes: AtomicU64,
    pub(crate) not_recorded: AtomicU64,
    pub(crate) unreadable: AtomicBool,
    pub(crate) edited: AtomicU64,
    pub(crate) dropped: AtomicU64,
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

/// What a WebSocket upgrade needs for its messages to be recorded and held.
#[derive(Debug, Clone)]
pub(crate) struct WsRecording {
    /// The history entry of the request that upgraded.
    pub(crate) exchange_id: i64,
    pub(crate) deflate: Deflate,
    /// The upgraded URL, as Intercept lists a held message.
    pub(crate) url: String,
}

impl WsRecording {
    /// Recording for a `101 Switching Protocols` response, when it switched
    /// to WebSocket. Any other protocol is carried untouched, unrecorded.
    pub(crate) fn for_response(
        exchange_id: i64,
        headers: &[aegis_http::Header],
        url: String,
    ) -> Option<Self> {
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
            url,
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
    intercept: Arc<Intercept>,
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
    // A compressed connection cannot be held: a replaced or dropped message
    // would break the compression state the two sides share.
    let hold = (!recording.deflate.enabled).then(|| Hold {
        intercept,
        exchange_id: id,
        url: recording.url.clone(),
    });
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
        hold.clone(),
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
        hold,
    );
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        _ = async { tokio::join!(up, down) } => {}
    }
    // The queue closes once both pumps are dropped; what it holds is still
    // written, then the connection's summary.
    let recorder = writer.await.ok();
    if let Some(recorder) = recorder
        && let Err(e) = recorder.ws_finished(id, tally.summary()).await
    {
        tracing::warn!(error = %e, "a WebSocket summary was not recorded");
    }
}

/// What a direction needs to hold messages in Intercept.
#[derive(Clone)]
struct Hold {
    intercept: Arc<Intercept>,
    exchange_id: i64,
    url: String,
}

/// One direction's way to history: the reader, the queue, and the count of
/// messages it could not record since the last one it did.
struct ToHistory {
    reader: WsReader,
    tx: mpsc::Sender<RecordedWsMessage>,
    tally: Arc<Tally>,
    lost: u32,
}

impl ToHistory {
    fn is_from_client(&self) -> bool {
        matches!(self.reader.side(), WsSide::Client)
    }

    /// Reads bytes that were passed on and records the messages they end.
    fn read(&mut self, bytes: &[u8]) {
        if self.reader.stopped() {
            return;
        }
        let from_client = self.is_from_client();
        for m in self.reader.feed(bytes) {
            self.send(RecordedWsMessage {
                from_client,
                kind: m.kind,
                size: m.size,
                truncated: m.truncated,
                compressed: m.compressed,
                inflate_failed: m.inflate_failed,
                lost_before: 0,
                at: now_ms(),
                data: m.data,
            });
        }
        if self.reader.stopped() {
            self.tally.unreadable.store(true, Ordering::Relaxed);
        }
    }

    /// Records a message sent in place of a held one.
    fn replaced(&mut self, kind: WsKind, data: &[u8]) {
        let from_client = self.is_from_client();
        let kept = data.len().min(WS_KEEP);
        self.send(RecordedWsMessage {
            from_client,
            kind,
            data: data[..kept].to_vec(),
            size: data.len() as u64,
            truncated: kept < data.len(),
            compressed: false,
            inflate_failed: false,
            lost_before: 0,
            at: now_ms(),
        });
    }

    fn send(&mut self, mut message: RecordedWsMessage) {
        let len = message.data.len() as u64;
        if !self.tally.admit(len) {
            self.tally.not_recorded.fetch_add(1, Ordering::Relaxed);
            self.lost = self.lost.saturating_add(1);
            return;
        }
        message.lost_before = self.lost;
        if self.tx.try_send(message).is_ok() {
            self.lost = 0;
        } else {
            self.tally.recorded.fetch_sub(1, Ordering::Relaxed);
            self.tally.bytes.fetch_sub(len, Ordering::Relaxed);
            self.tally.not_recorded.fetch_add(1, Ordering::Relaxed);
            self.lost = self.lost.saturating_add(1);
        }
    }
}

impl Tally {
    pub(crate) fn summary(&self) -> WsSummary {
        WsSummary {
            recorded: self.recorded.load(Ordering::Relaxed),
            not_recorded: self.not_recorded.load(Ordering::Relaxed),
            unreadable: self.unreadable.load(Ordering::Relaxed),
            edited: self.edited.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

/// Copies one direction, reading a copy for history. With `hold`, whole
/// frames are passed on one at a time so a message can be held.
async fn pump<R, W>(
    mut from: R,
    mut to: W,
    reader: WsReader,
    tx: mpsc::Sender<RecordedWsMessage>,
    tally: Arc<Tally>,
    hold: Option<Hold>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut history = ToHistory {
        reader,
        tx,
        tally,
        lost: 0,
    };
    let mut splitter = hold
        .as_ref()
        .map(|_| FrameSplitter::new(history.reader.side(), WS_MAX_HOLD));
    let mut buf = vec![0u8; CHUNK];
    'copy: loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let (Some(split), Some(hold)) = (splitter.as_mut(), hold.as_ref()) else {
            if to.write_all(&buf[..n]).await.is_err() || to.flush().await.is_err() {
                break;
            }
            history.read(&buf[..n]);
            continue;
        };
        let found = split.feed(&buf[..n]);
        for frame in found.frames {
            if !pass_frame(&mut to, &mut history, hold, frame).await {
                break 'copy;
            }
        }
        if let Some(rest) = found.rest {
            // Too long to hold: the rest of this direction passes as bytes.
            splitter = None;
            if to.write_all(&rest).await.is_err() || to.flush().await.is_err() {
                break;
            }
            history.read(&rest);
        }
    }
    let _ = to.shutdown().await;
}

/// Passes one whole frame on, holding it first when it is a whole message
/// and holding WebSocket messages is on. False when the write failed.
async fn pass_frame<W: AsyncWrite + Unpin>(
    to: &mut W,
    history: &mut ToHistory,
    hold: &Hold,
    frame: RawFrame,
) -> bool {
    let from_client = history.is_from_client();
    let direction = if from_client {
        Direction::WsToServer
    } else {
        Direction::WsToClient
    };
    let Some(kind) = frame
        .whole_message()
        .filter(|_| hold.intercept.enabled(direction))
    else {
        let ok = to.write_all(&frame.bytes).await.is_ok() && to.flush().await.is_ok();
        history.read(&frame.bytes);
        return ok;
    };
    let payload = frame.payload();
    let text = kind == WsKind::Text && std::str::from_utf8(&payload).is_ok();
    let summary = HeldSummary {
        id: 0,
        direction,
        exchange_id: Some(hold.exchange_id),
        method: "WS".to_owned(),
        url: hold.url.clone(),
        status: None,
        http_version: "WebSocket".to_owned(),
        held_at: now_ms(),
        binary_body: !text,
    };
    let outcome = hold
        .intercept
        .hold(
            summary,
            payload,
            Box::new(move |edited, _| {
                if kind == WsKind::Text && std::str::from_utf8(edited).is_err() {
                    return Err("a text message must be UTF-8".to_owned());
                }
                Ok(edited.to_vec())
            }),
            &CancellationToken::new(),
        )
        .await;
    match outcome {
        Outcome::Forward => {
            let ok = to.write_all(&frame.bytes).await.is_ok() && to.flush().await.is_ok();
            history.read(&frame.bytes);
            ok
        }
        Outcome::Edited(data) | Outcome::Rewritten(data) => {
            let mask = if frame.masked() {
                match mask_key() {
                    Ok(key) => Some(key),
                    Err(_) => return false,
                }
            } else {
                None
            };
            let ok = to.write_all(&encode_frame(kind, &data, mask)).await.is_ok()
                && to.flush().await.is_ok();
            history.tally.edited.fetch_add(1, Ordering::Relaxed);
            history.replaced(kind, &data);
            ok
        }
        Outcome::Drop | Outcome::Expired => {
            history.tally.dropped.fetch_add(1, Ordering::Relaxed);
            true
        }
    }
}

/// A masking key from the system's secure random source (RFC 6455 section
/// 5.3 asks for one that cannot be predicted).
pub(crate) fn mask_key() -> Result<[u8; 4], String> {
    let mut key = [0u8; 4];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut key)
        .map_err(|_| "no random masking key could be made".to_owned())?;
    Ok(key)
}
