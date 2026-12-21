// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! WebSocket replay (research work package B1b): open a new WebSocket to an
//! in-scope server with a recorded handshake, then send the operator's
//! messages and record both directions, as Burp's Repeater does for
//! WebSockets.
//!
//! The connection is made like a Repeater send: the scope is read and the
//! destination admitted first, and the stream comes from [`Egress::open`], so
//! it runs under the scope lease and ends when the scope changes (SEC-1). The
//! handshake is sent exactly as given. Messages from the server are read with
//! the same reader as the proxy's recording; a ping is answered with a pong
//! and a close with a close, as a browser would. Everything sent and received
//! is recorded under the handshake's history entry, within the same limits
//! as the proxy's recording.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aegis_http::{HeadReader, Limits, WsKind, WsReader, WsSide, encode_frame, header_value};
use aegis_model::Scheme;
use aegis_net::{Alpn, CancellationToken, Egress, Pacing, Policy};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::io::Prefixed;
use crate::record::{
    Origin, RecordedRequest, RecordedResponse, RecordedWsMessage, Recorder, elapsed_ms, now_ms,
};
use crate::repeater::{RepeaterError, RepeaterProtocol, RepeaterRequest, kept, prepare};
use crate::ws::{CHUNK, Tally, WS_KEEP, WS_MAX_COMPRESSED, deflate_of, mask_key};

/// The longest message the operator may send in one go.
pub const WS_MAX_SEND: usize = 4 * 1024 * 1024;

type Wire = Prefixed<Box<dyn aegis_net::Stream>>;

/// A recorded handshake to open a replay with.
#[derive(Clone, PartialEq, Eq)]
pub struct WsReplayRequest {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// The upgrade request as text: request line, headers, blank line.
    pub handshake: Vec<u8>,
    /// Shown with the exchange in history.
    pub note: Option<String>,
}

impl std::fmt::Debug for WsReplayRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsReplayRequest")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("handshake_bytes", &self.handshake.len())
            .finish_non_exhaustive()
    }
}

/// A message the operator sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsSendKind {
    Text,
    Binary,
}

/// One replay connection. Dropping it closes the connection.
pub struct WsReplay {
    exchange_id: i64,
    status: u16,
    writer: Option<Arc<tokio::sync::Mutex<WriteHalf<Wire>>>>,
    state: Arc<Mutex<Option<String>>>,
    tally: Arc<Tally>,
    recorder: Arc<dyn Recorder>,
    cancel: CancellationToken,
    /// Held while a message is sent and recorded, and while a received one is
    /// recorded, so the record keeps the order they crossed the wire in.
    order: Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for WsReplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsReplay")
            .field("exchange_id", &self.exchange_id)
            .field("status", &self.status)
            .field("ended", &self.ended())
            .finish_non_exhaustive()
    }
}

impl Drop for WsReplay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl WsReplay {
    /// The history entry of the handshake, under which messages are recorded.
    #[must_use]
    pub fn exchange_id(&self) -> i64 {
        self.exchange_id
    }

    /// The status the server answered the handshake with; `0` when it did not.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Why the connection is no longer open, or `None` while it is.
    #[must_use]
    pub fn ended(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Sends one message and records it.
    ///
    /// # Errors
    ///
    /// The reason, when the connection is closed, the message is too long or
    /// the write failed.
    pub async fn send(&self, kind: WsSendKind, data: Vec<u8>) -> Result<(), String> {
        if data.len() > WS_MAX_SEND {
            return Err(format!(
                "a message can be at most {} MiB",
                WS_MAX_SEND / (1024 * 1024)
            ));
        }
        if let Some(reason) = self.ended() {
            return Err(format!("the connection is closed: {reason}"));
        }
        let kind = match kind {
            WsSendKind::Text => {
                if std::str::from_utf8(&data).is_err() {
                    return Err("a text message must be UTF-8".to_owned());
                }
                WsKind::Text
            }
            WsSendKind::Binary => WsKind::Binary,
        };
        let writer = self
            .writer
            .as_ref()
            .ok_or_else(|| "the connection is closed".to_owned())?;
        let _order = self.order.lock().await;
        write_frame(writer, kind, &data).await?;
        record(
            &*self.recorder,
            self.exchange_id,
            &self.tally,
            true,
            kind,
            data,
        )
        .await;
        Ok(())
    }

    /// Sends a close (code 1000) and stops reading.
    pub async fn close(&self) {
        // The reason is set before the close frame goes out. Set after, the
        // server's answering close could be read and recorded first and name
        // the server as the one that closed (a race seen under parallel test
        // load). Only the first close sends a frame.
        if end(&self.state, "closed by you")
            && let Some(writer) = &self.writer
        {
            let _order = self.order.lock().await;
            let payload = 1000u16.to_be_bytes().to_vec();
            if write_frame(writer, WsKind::Close, &payload).await.is_ok() {
                record(
                    &*self.recorder,
                    self.exchange_id,
                    &self.tally,
                    true,
                    WsKind::Close,
                    payload,
                )
                .await;
            }
        }
        self.cancel.cancel();
    }
}

/// Opens a replay connection: records the handshake as a Repeater exchange,
/// sends it and reads the answer. A `101` leaves the connection open and
/// reading; any other answer is recorded and the replay is returned already
/// ended, with the reason.
///
/// # Errors
///
/// [`RepeaterError`] when nothing was sent: out of scope, not a WebSocket
/// handshake, the scope unreadable, history not writable or cancelled first.
pub async fn open(
    egress: &Egress,
    policy: &dyn Policy,
    recorder: Arc<dyn Recorder>,
    request: &WsReplayRequest,
    cancel: CancellationToken,
) -> Result<WsReplay, RepeaterError> {
    let prepared = prepare(&RepeaterRequest {
        scheme: request.scheme,
        host: request.host.clone(),
        port: request.port,
        protocol: RepeaterProtocol::Http1,
        request: request.handshake.clone(),
        update_length: false,
        note: None,
    })?;
    if !prepared.method.eq_ignore_ascii_case("GET") || !asks_for_websocket(&prepared.head) {
        return Err(RepeaterError::Invalid(
            "a WebSocket handshake is a GET request with Upgrade: websocket".to_owned(),
        ));
    }
    let (scope, settings) = policy
        .current()
        .await
        .map_err(|_| RepeaterError::PolicyUnavailable)?;
    scope
        .admit(&prepared.destination)
        .map_err(|e| RepeaterError::OutOfScope(e.to_string()))?;
    if cancel.is_cancelled() {
        return Err(RepeaterError::Cancelled);
    }
    let deadline = Duration::from_secs(settings.timeout_secs.into());

    let started = Instant::now();
    let exchange_id = recorder
        .begin(RecordedRequest {
            origin: Origin::Repeater,
            started_at: now_ms(),
            scheme: request.scheme,
            host: prepared.destination.host().to_string(),
            port: request.port,
            http_version: "HTTP/1.1".to_owned(),
            method: prepared.method.clone(),
            path: prepared.path.clone(),
            head: prepared.head.clone(),
            body: kept(&prepared.body),
            in_scope: true,
            original: None,
            note: request.note.clone(),
        })
        .await
        .map_err(|e| RepeaterError::Record(e.to_string()))?;

    let handshake = async {
        let opened = egress
            .open_paced(
                policy,
                &prepared.destination,
                Alpn::Http1,
                Pacing::Tool,
                &cancel,
            )
            .await
            .map_err(|e| e.to_string())?;
        let remote = (opened.connected.ip().to_string(), opened.upstream.clone());
        let mut stream = opened.stream;
        stream
            .write_all(&prepared.wire)
            .await
            .map_err(|e| format!("the handshake could not be sent ({e})"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("the handshake could not be sent ({e})"))?;
        let mut reader = HeadReader::new(stream);
        let head = reader
            .response_head(&Limits::default())
            .await
            .map_err(|e| format!("the server's answer could not be read: {e}"))?;
        let (stream, leftover) = reader.into_parts();
        Ok::<_, String>((head, Prefixed::new(leftover, stream), remote))
    };
    let outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => Err("the replay was cancelled".to_owned()),
        outcome = tokio::time::timeout(deadline, handshake) => outcome.unwrap_or_else(|_| {
            Err(format!("no answer to the handshake within {} seconds", deadline.as_secs()))
        }),
    };
    let duration_ms = elapsed_ms(started);
    let state = Arc::new(Mutex::new(None));
    let tally = Arc::new(Tally::default());
    let mut replay = WsReplay {
        exchange_id,
        status: 0,
        writer: None,
        state: state.clone(),
        tally: tally.clone(),
        recorder: recorder.clone(),
        cancel: cancel.clone(),
        order: Arc::new(tokio::sync::Mutex::new(())),
    };
    let (head, wire, remote) = match outcome {
        Ok(got) => got,
        Err(reason) => {
            let _ = recorder
                .complete(
                    exchange_id,
                    RecordedResponse {
                        duration_ms: Some(duration_ms),
                        error: Some(reason.clone()),
                        ..RecordedResponse::default()
                    },
                )
                .await;
            let _ = end(&state, &reason);
            return Ok(replay);
        }
    };
    replay.status = head.status;
    let _ = recorder
        .complete(
            exchange_id,
            RecordedResponse {
                duration_ms: Some(duration_ms),
                remote_ip: Some(remote.0),
                upstream: remote.1,
                http_version: Some("HTTP/1.1".to_owned()),
                status: Some(head.status),
                head: Some(head.raw.clone()),
                ..RecordedResponse::default()
            },
        )
        .await;
    if head.status != 101 || !names_websocket(&head.headers) {
        end(
            &state,
            &format!(
                "the server answered {} {}, not 101 Switching Protocols to WebSocket",
                head.status,
                String::from_utf8_lossy(&head.reason)
            ),
        );
        return Ok(replay);
    }

    let (read, write) = tokio::io::split(wire);
    let writer = Arc::new(tokio::sync::Mutex::new(write));
    replay.writer = Some(writer.clone());
    let reader = WsReader::new(
        WsSide::Server,
        deflate_of(&head.headers),
        WS_KEEP,
        WS_MAX_COMPRESSED,
    );
    tokio::spawn(read_loop(
        read,
        reader,
        writer,
        Reading {
            exchange_id,
            state,
            tally,
            recorder,
            cancel,
            order: replay.order.clone(),
        },
    ));
    Ok(replay)
}

/// What the read loop shares with its [`WsReplay`].
struct Reading {
    exchange_id: i64,
    state: Arc<Mutex<Option<String>>>,
    tally: Arc<Tally>,
    recorder: Arc<dyn Recorder>,
    cancel: CancellationToken,
    order: Arc<tokio::sync::Mutex<()>>,
}

async fn read_loop(
    mut read: ReadHalf<Wire>,
    mut reader: WsReader,
    writer: Arc<tokio::sync::Mutex<WriteHalf<Wire>>>,
    shared: Reading,
) {
    let mut buf = vec![0u8; CHUNK];
    let reason = loop {
        let n = tokio::select! {
            biased;
            () = shared.cancel.cancelled() => break None,
            read = read.read(&mut buf) => match read {
                Ok(0) => break Some("the server closed the connection".to_owned()),
                Err(e) => break Some(format!("the connection ended ({e})")),
                Ok(n) => n,
            },
        };
        if reader.stopped() {
            continue;
        }
        let mut closed = None;
        for m in reader.feed(&buf[..n]) {
            let kind = m.kind;
            let data = m.data;
            // The message is recorded before any answer to it, under the
            // order lock, so a reply sent meanwhile cannot come first.
            let _order = shared.order.lock().await;
            let message = RecordedWsMessage {
                from_client: false,
                kind,
                size: m.size,
                truncated: m.truncated,
                compressed: m.compressed,
                inflate_failed: m.inflate_failed,
                lost_before: 0,
                at: now_ms(),
                data: data.clone(),
            };
            admit_and_record(
                &*shared.recorder,
                shared.exchange_id,
                &shared.tally,
                message,
            )
            .await;
            match kind {
                WsKind::Ping => {
                    // As a browser does: answer with the same payload.
                    if write_frame(&writer, WsKind::Pong, &data).await.is_ok() {
                        record(
                            &*shared.recorder,
                            shared.exchange_id,
                            &shared.tally,
                            true,
                            WsKind::Pong,
                            data,
                        )
                        .await;
                    }
                }
                WsKind::Close => {
                    let code = (data.len() >= 2).then(|| u16::from_be_bytes([data[0], data[1]]));
                    let echo = data.get(..2).map(<[u8]>::to_vec).unwrap_or_default();
                    if write_frame(&writer, WsKind::Close, &echo).await.is_ok() {
                        record(
                            &*shared.recorder,
                            shared.exchange_id,
                            &shared.tally,
                            true,
                            WsKind::Close,
                            echo,
                        )
                        .await;
                    }
                    closed = Some(match code {
                        Some(code) => format!("the server closed the connection (code {code})"),
                        None => "the server closed the connection".to_owned(),
                    });
                }
                WsKind::Text | WsKind::Binary | WsKind::Pong => {}
            }
        }
        if reader.stopped() {
            shared.tally.unreadable.store(true, Ordering::Relaxed);
        }
        if closed.is_some() {
            break closed;
        }
    };
    if let Some(reason) = reason {
        let _ = end(&shared.state, &reason);
    }
    let _ = writer.lock().await.shutdown().await;
    if let Err(e) = shared
        .recorder
        .ws_finished(shared.exchange_id, shared.tally.summary())
        .await
    {
        tracing::warn!(error = %e, "a WebSocket replay summary was not recorded");
    }
}

/// Marks the connection ended, keeping the first reason. True when this call
/// set it.
fn end(state: &Mutex<Option<String>>, reason: &str) -> bool {
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    if state.is_none() {
        *state = Some(reason.to_owned());
        true
    } else {
        false
    }
}

/// `Upgrade: websocket` in the request head as written.
fn asks_for_websocket(head: &[u8]) -> bool {
    aegis_http::parse_text_message(head).is_ok_and(|parsed| names_websocket(&parsed.headers))
}

fn names_websocket(headers: &[aegis_http::Header]) -> bool {
    header_value(headers, "upgrade").is_some_and(|v| {
        v.split(|&b| b == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"websocket"))
    })
}

async fn write_frame(
    writer: &tokio::sync::Mutex<WriteHalf<Wire>>,
    kind: WsKind,
    payload: &[u8],
) -> Result<(), String> {
    let frame = encode_frame(kind, payload, Some(mask_key()?));
    let mut writer = writer.lock().await;
    writer
        .write_all(&frame)
        .await
        .map_err(|e| format!("the message could not be sent ({e})"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("the message could not be sent ({e})"))
}

/// Records a message this side sent.
async fn record(
    recorder: &dyn Recorder,
    exchange_id: i64,
    tally: &Tally,
    from_client: bool,
    kind: WsKind,
    data: Vec<u8>,
) {
    let size = data.len() as u64;
    let truncated = data.len() > WS_KEEP;
    let mut data = data;
    data.truncate(WS_KEEP);
    let message = RecordedWsMessage {
        from_client,
        kind,
        data,
        size,
        truncated,
        compressed: false,
        inflate_failed: false,
        lost_before: 0,
        at: now_ms(),
    };
    admit_and_record(recorder, exchange_id, tally, message).await;
}

async fn admit_and_record(
    recorder: &dyn Recorder,
    exchange_id: i64,
    tally: &Tally,
    message: RecordedWsMessage,
) {
    if !tally.admit(message.data.len() as u64) {
        tally.not_recorded.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if let Err(e) = recorder.ws_message(exchange_id, message).await {
        tally.recorded.fetch_sub(1, Ordering::Relaxed);
        tally.not_recorded.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(error = %e, "a WebSocket replay message was not recorded");
    }
}
