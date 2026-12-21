// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! What the proxy and Repeater hand to the engine for history. The proxy
//! cannot write to the database itself: `aegis-core` implements [`Recorder`].
//! The attempt is recorded before anything is sent (known gap F6), then
//! completed with the response or the reason it failed.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use aegis_model::Scheme;

/// Bodies are kept in memory up to this size before they are recorded; the
/// rest is counted and marked as truncated.
pub const BODY_KEEP: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Proxy,
    Repeater,
    /// Sent by an Aegis tool on the operator's behalf, as Repeater sends.
    Intruder,
    Scanner,
    Sequencer,
    Crawler,
}

/// A body as it was sent: content coding kept, transfer coding removed.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Body {
    pub data: Vec<u8>,
    pub size: u64,
    pub truncated: bool,
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Body")
            .field("kept", &self.data.len())
            .field("size", &self.size)
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl Body {
    pub(crate) fn from_capture(capture: aegis_http::BodyCapture) -> Option<Self> {
        (capture.size > 0).then_some(Self {
            data: capture.data,
            size: capture.size,
            truncated: capture.truncated,
        })
    }
}

/// The request half of an exchange, recorded before it is forwarded.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordedRequest {
    pub origin: Origin,
    /// Milliseconds since the Unix epoch.
    pub started_at: i64,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub http_version: String,
    pub method: String,
    pub path: String,
    /// The request line and headers as forwarded (HTTP/2 as text).
    pub head: Vec<u8>,
    pub body: Option<Body>,
    pub in_scope: bool,
    /// The message as received, when it was edited before forwarding.
    pub original: Option<Vec<u8>>,
    pub note: Option<String>,
}

impl fmt::Debug for RecordedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedRequest")
            .field("origin", &self.origin)
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("head_len", &self.head.len())
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

/// The response half, or how the exchange failed.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RecordedResponse {
    /// From the first byte received to the last passed on, holds included.
    pub duration_ms: Option<i64>,
    /// Time spent waiting in Intercept for the operator, request and response
    /// together; `None` when nothing was held (F-09).
    pub hold_ms: Option<i64>,
    pub remote_ip: Option<String>,
    /// The upstream proxy that carried it, by name (ADR-0044).
    pub upstream: Option<String>,
    pub http_version: Option<String>,
    pub status: Option<u16>,
    pub mime: Option<String>,
    /// The status line and headers as received (HTTP/2 as text).
    pub head: Option<Vec<u8>>,
    pub body: Option<Body>,
    pub original: Option<Vec<u8>>,
    pub note: Option<String>,
    pub error: Option<String>,
}

impl fmt::Debug for RecordedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedResponse")
            .field("status", &self.status)
            .field("duration_ms", &self.duration_ms)
            .field("hold_ms", &self.hold_ms)
            .field("body", &self.body)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// History could not be written. The proxy then does not forward.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("history could not be written: {0}")]
pub struct RecordError(pub String);

pub type RecordFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, RecordError>> + Send + 'a>>;

/// Writes exchanges to the open project. Implemented by the engine.
pub trait Recorder: Send + Sync {
    /// Records the attempt and returns its history id.
    fn begin(&self, request: RecordedRequest) -> RecordFuture<'_, i64>;
    /// Adds the response, or the reason there is none.
    fn complete(&self, id: i64, response: RecordedResponse) -> RecordFuture<'_, ()>;
    /// Adds one WebSocket message to the exchange that upgraded to it. A
    /// recorder that keeps no WebSocket messages accepts and drops them.
    fn ws_message(&self, _exchange_id: i64, _message: RecordedWsMessage) -> RecordFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    /// The WebSocket connection ended: how many messages were recorded and
    /// how many were seen but not recorded.
    fn ws_finished(&self, _exchange_id: i64, _summary: WsSummary) -> RecordFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// What one WebSocket connection's recording came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WsSummary {
    pub recorded: u64,
    /// Seen but not recorded: history fell behind, or the connection passed
    /// its recording limits.
    pub not_recorded: u64,
    /// One direction stopped parsing as WebSocket, so its later messages
    /// were forwarded but not read.
    pub unreadable: bool,
    /// Held in Intercept and replaced with an edited message.
    pub edited: u64,
    /// Held in Intercept and not passed on.
    pub dropped: u64,
}

/// One WebSocket message seen on an upgraded connection.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordedWsMessage {
    /// Browser to server when true, server to browser when false.
    pub from_client: bool,
    pub kind: aegis_http::WsKind,
    pub data: Vec<u8>,
    pub size: u64,
    pub truncated: bool,
    pub compressed: bool,
    pub inflate_failed: bool,
    /// Messages in this direction that were seen but not recorded just
    /// before this one, because history fell behind.
    pub lost_before: u32,
    pub at: i64,
}

impl fmt::Debug for RecordedWsMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedWsMessage")
            .field("from_client", &self.from_client)
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("kept", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// The media type of a `Content-Type` value, lower-cased, without parameters.
pub(crate) fn mime_of(content_type: Option<&[u8]>) -> Option<String> {
    let value = std::str::from_utf8(content_type?).ok()?;
    let mime = value.split(';').next()?.trim().to_ascii_lowercase();
    (!mime.is_empty()).then_some(mime)
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Time an exchange spent held in Intercept, summed over the request and the
/// response hold (F-09). Lives with the connection; reset per exchange.
#[derive(Debug, Default)]
pub(crate) struct HoldClock(std::sync::atomic::AtomicI64);

impl HoldClock {
    pub(crate) fn reset(&self) {
        self.0.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn add(&self, since: std::time::Instant) {
        // Kept at least 1 ms once held, so "held" and "not held" differ.
        let ms = elapsed_ms(since).max(1);
        self.0.fetch_add(ms, std::sync::atomic::Ordering::Relaxed);
    }

    /// `None` when nothing was held.
    pub(crate) fn total(&self) -> Option<i64> {
        let ms = self.0.load(std::sync::atomic::Ordering::Relaxed);
        (ms > 0).then_some(ms)
    }
}

pub(crate) fn elapsed_ms(since: std::time::Instant) -> i64 {
    i64::try_from(since.elapsed().as_millis()).unwrap_or(i64::MAX)
}
