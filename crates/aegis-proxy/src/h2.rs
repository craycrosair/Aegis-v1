// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Intercepted HTTP/2: the browser and the server both speak h2 (ALPN is
//! mirrored), and each browser stream becomes one upstream stream on a single
//! connection opened for this browser connection only. Streams are checked
//! against the host the connection was decided for, may be held, and are
//! recorded like HTTP/1.1 exchanges.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_http::parse_text_message;
use aegis_net::{Alpn, CancellationToken, Opened, Protocol};
use aegis_scope::Destination;
use bytes::{Bytes, BytesMut};
use h2::{RecvStream, SendStream, client::SendRequest, server::SendResponse};
use http::{HeaderMap, Request, Response};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;

use crate::edit;
use crate::intercept::{Direction, HeldSummary, Outcome, WantedBy};
use crate::record::{
    BODY_KEEP, Body, OpenRow, Origin, RecordedRequest, RecordedResponse, elapsed_ms, mime_of,
    now_ms,
};
use crate::{Shared, Standing};

const MAX_STREAMS: u32 = 128;
const MAX_HEADER_LIST: u32 = 64 * 1024;
const STREAM_WINDOW: u32 = 1024 * 1024;
const CONNECTION_WINDOW: u32 = 4 * 1024 * 1024;
const HANDSHAKE: Duration = Duration::from_secs(15);
const RESPONSE_WAIT: Duration = Duration::from_secs(300);
/// How long an upload may pause before it is passed on as it comes, instead
/// of whole.
const IDLE_UPLOAD: Duration = Duration::from_secs(3);
const IDLE_GRPC: Duration = Duration::from_millis(50);

/// Aborts the upstream connection's driver when the browser side ends.
struct Driver(tokio::task::JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn serve<S>(
    shared: &Arc<Shared>,
    browser: S,
    opened: Opened,
    origin: &Destination,
    cancel: &CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(Upstream {
        connected,
        via,
        sender,
        mut driver,
    }) = Upstream::handshake(opened).await
    else {
        return;
    };
    let server = h2::server::Builder::new()
        .max_concurrent_streams(MAX_STREAMS)
        .max_header_list_size(MAX_HEADER_LIST)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .handshake::<_, Bytes>(browser);
    let Ok(Ok(mut server)) = tokio::time::timeout(HANDSHAKE, server).await else {
        return;
    };
    // Cancelled when the browser's side is over, whatever ended it.
    let stop = cancel.child_token();
    let mut streams = JoinSet::new();
    let mut server_open = true;
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            // The server closed, or a scope change ended the connection. The
            // browser is told to open a new one, and this one ends once the
            // streams it already has are done: some hold a response that has
            // arrived, and one waiting in Intercept opens its own connection
            // when it is forwarded (E-2).
            _ = &mut driver.0, if server_open => {
                server_open = false;
                server.graceful_shutdown();
            }
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
            next = server.accept() => match next {
                Some(Ok((request, respond))) => {
                    let stream = Stream {
                        shared: shared.clone(),
                        origin: origin.clone(),
                        connected,
                        via: via.clone(),
                        sender: sender.clone(),
                        own_driver: None,
                        cancel: cancel.clone(),
                        track: Arc::default(),
                    };
                    streams.spawn(stream.run(request, respond, stop.clone()));
                }
                _ => break,
            },
        }
    }
    // Nothing can reach the browser now; each stream completes its history
    // row and ends.
    stop.cancel();
    while streams.join_next().await.is_some() {}
}

/// An HTTP/2 connection to the server.
struct Upstream {
    connected: SocketAddr,
    /// The upstream proxy the connection goes through (ADR-0044).
    via: Option<String>,
    sender: SendRequest<Bytes>,
    driver: Driver,
}

impl Upstream {
    async fn handshake(opened: Opened) -> Option<Self> {
        let connected = opened.connected;
        let via = opened.upstream.clone();
        let upstream = h2::client::Builder::new()
            .max_header_list_size(MAX_HEADER_LIST)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .enable_push(false)
            .handshake::<_, Bytes>(opened.stream);
        let Ok(Ok((sender, connection))) = tokio::time::timeout(HANDSHAKE, upstream).await else {
            return None;
        };
        let driver = Driver(tokio::spawn(async move {
            let _ = connection.await;
        }));
        Some(Self {
            connected,
            via,
            sender,
            driver,
        })
    }
}

/// True when the server said it did not process the request, so it can be
/// sent again on a new connection (RFC 9113, 8.7).
fn not_processed(error: &h2::Error) -> bool {
    (error.is_reset() && error.reason() == Some(h2::Reason::REFUSED_STREAM))
        || (error.is_go_away() && error.is_remote())
}

/// What outlives a stream that is cut short: its history row and the time it
/// was held.
#[derive(Debug, Default)]
struct Track {
    row: OpenRow,
    held_ms: crate::record::HoldClock,
}

struct Stream {
    shared: Arc<Shared>,
    origin: Destination,
    connected: SocketAddr,
    /// The upstream proxy the connection goes through (ADR-0044).
    via: Option<String>,
    sender: SendRequest<Bytes>,
    /// Drives the connection this stream opened for itself after the shared
    /// one ended.
    own_driver: Option<Driver>,
    cancel: CancellationToken,
    track: Arc<Track>,
}

/// Bytes kept for history.
#[derive(Default)]
struct Kept {
    data: Vec<u8>,
    size: u64,
    truncated: bool,
}

impl Kept {
    fn push(&mut self, bytes: &[u8]) {
        self.size += bytes.len() as u64;
        let room = BODY_KEEP.saturating_sub(self.data.len());
        if bytes.len() > room {
            self.truncated = true;
        }
        self.data.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    fn of(bytes: &[u8]) -> Self {
        let mut kept = Self::default();
        kept.push(bytes);
        kept
    }

    fn into_body(self) -> Option<Body> {
        (self.size > 0).then_some(Body {
            data: self.data,
            size: self.size,
            truncated: self.truncated,
        })
    }
}

fn closed() -> String {
    "the stream closed".to_owned()
}

async fn send_all(out: &mut SendStream<Bytes>, mut data: Bytes) -> Result<(), String> {
    while !data.is_empty() {
        out.reserve_capacity(data.len());
        let capacity = match poll_fn(|cx| out.poll_capacity(cx)).await {
            Some(Ok(capacity)) => capacity,
            Some(Err(e)) => return Err(e.to_string()),
            None => return Err(closed()),
        };
        if capacity == 0 {
            continue;
        }
        let part = data.split_to(capacity.min(data.len()));
        out.send_data(part, false).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Copies the rest of `input` to `out`, keeping a copy for history, then
/// ends `out` with the trailers if any.
async fn pipe(
    input: &mut RecvStream,
    out: &mut SendStream<Bytes>,
    kept: &mut Kept,
) -> Result<(), String> {
    while let Some(chunk) = input.data().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        let n = chunk.len();
        kept.push(&chunk);
        send_all(out, chunk).await?;
        let _ = input.flow_control().release_capacity(n);
    }
    finish(input, out).await
}

async fn finish(input: &mut RecvStream, out: &mut SendStream<Bytes>) -> Result<(), String> {
    match input.trailers().await.map_err(|e| e.to_string())? {
        Some(trailers) => out.send_trailers(trailers).map_err(|e| e.to_string()),
        None => out.send_data(Bytes::new(), true).map_err(|e| e.to_string()),
    }
}

/// Reads a body into memory up to [`BODY_KEEP`]. `true` when it ended; `false`
/// also when nothing more came for `idle`.
async fn collect(
    input: &mut RecvStream,
    into: &mut BytesMut,
    idle: Option<Duration>,
) -> Result<bool, String> {
    while into.len() <= BODY_KEEP {
        let next = match idle {
            None => input.data().await,
            Some(idle) => match tokio::time::timeout(idle, input.data()).await {
                Ok(next) => next,
                Err(_) => return Ok(false),
            },
        };
        match next {
            None => return Ok(true),
            Some(Ok(chunk)) => {
                let _ = input.flow_control().release_capacity(chunk.len());
                into.extend_from_slice(&chunk);
            }
            Some(Err(e)) => return Err(e.to_string()),
        }
    }
    Ok(input.is_end_stream())
}

fn without_alt_svc(mut headers: HeaderMap) -> HeaderMap {
    headers.remove("alt-svc");
    headers
}

fn is_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok()
}

async fn error_reply(respond: &mut SendResponse<Bytes>, status: u16, message: &str) {
    let Ok(response) = Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("cache-control", "no-store")
        .body(())
    else {
        return;
    };
    if let Ok(mut out) = respond.send_response(response, false) {
        let _ = out.send_data(Bytes::from(format!("Aegis: {message}\n")), true);
    }
}

impl Stream {
    async fn finish(&self, id: i64, mut response: RecordedResponse) {
        response.hold_ms = self.track.held_ms.total();
        self.track.row.finish(&self.shared, id, response).await;
    }

    /// Opens this stream's own connection, decided under the current scope.
    async fn reconnect(&mut self) -> Result<(), String> {
        let opened = self
            .shared
            .egress
            .open(
                &*self.shared.policy,
                &self.origin,
                Alpn::H2OrHttp1,
                &self.cancel,
            )
            .await
            .map_err(|e| e.to_string())?;
        if opened.protocol != Protocol::H2 {
            return Err("it no longer offers HTTP/2".to_owned());
        }
        let upstream = Upstream::handshake(opened)
            .await
            .ok_or_else(|| "the HTTP/2 handshake failed".to_owned())?;
        self.connected = upstream.connected;
        self.via = upstream.via;
        self.sender = upstream.sender;
        self.own_driver = Some(upstream.driver);
        Ok(())
    }

    /// Sends the request on the shared connection, or on a new one when the
    /// server has ended that.
    async fn send(
        &mut self,
        request: &Request<()>,
        end: bool,
    ) -> Result<(h2::client::ResponseFuture, SendStream<Bytes>), String> {
        let mut fresh = false;
        loop {
            let ready = self.sender.clone().ready().await;
            let sent = match ready {
                Ok(mut sender) => sender.send_request(request.clone(), end),
                Err(e) => Err(e),
            };
            match sent {
                Ok(pair) => return Ok(pair),
                // The caller's mistake, not the connection's.
                Err(e) if fresh || e.is_reset() => {
                    return Err(format!("the request could not be sent ({e})"));
                }
                Err(e) => {
                    self.reconnect().await.map_err(|why| {
                        format!(
                            "the connection to the server ended ({e}) and a new one could not be \
                             opened: {why}"
                        )
                    })?;
                    fresh = true;
                }
            }
        }
    }

    fn record(&self, head: &[u8], method: &str, path: &str) -> RecordedRequest {
        RecordedRequest {
            origin: Origin::Proxy,
            started_at: now_ms(),
            scheme: self.origin.scheme(),
            host: self.origin.host().to_string(),
            port: self.origin.port(),
            http_version: "HTTP/2".to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            head: head.to_vec(),
            body: None,
            in_scope: true,
            original: None,
            note: None,
        }
    }

    async fn record_failure(&self, record: RecordedRequest, reason: &str, started: Instant) {
        if let Ok(id) = self.track.row.begin(&self.shared, record, started).await {
            self.finish(id, crate::h1::failed(reason.to_owned(), started))
                .await;
        }
    }

    /// Runs the stream to its end, or until `stop`; its history row is
    /// completed either way.
    async fn run(
        self,
        request: Request<RecvStream>,
        respond: SendResponse<Bytes>,
        stop: CancellationToken,
    ) {
        let (shared, cancel, track) =
            (self.shared.clone(), self.cancel.clone(), self.track.clone());
        track.row.run(&stop, self.exchange(request, respond)).await;
        let reason = if cancel.is_cancelled() {
            "the proxy stopped before this exchange ended"
        } else {
            "the browser closed the connection before this exchange ended"
        };
        track
            .row
            .close(&shared, track.held_ms.total(), reason)
            .await;
    }

    #[allow(clippy::too_many_lines)] // One linear sequence; splitting it hides the order.
    async fn exchange(mut self, request: Request<RecvStream>, mut respond: SendResponse<Bytes>) {
        let started = Instant::now();
        let (mut parts, mut body) = request.into_parts();
        let authority = parts
            .uri
            .authority()
            .map(|a| a.as_str().to_owned())
            .or_else(|| {
                parts
                    .headers
                    .get(http::header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let path = parts
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
        let mut head_text = edit::h2_request_text(&parts, &authority, &[]);
        let method_name = parts.method.to_string();
        if parts.method == http::Method::CONNECT {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            return;
        }
        let host_agrees = parts
            .headers
            .get_all(http::header::HOST)
            .iter()
            .all(|host| edit::same_authority(host.as_bytes(), &self.origin));
        if !host_agrees || !edit::same_authority(authority.as_bytes(), &self.origin) {
            let reason = format!(
                "the request names {authority}, not {}, the host this connection is for",
                self.origin.authority()
            );
            error_reply(&mut respond, 421, &reason).await;
            self.record_failure(
                self.record(&head_text, parts.method.as_str(), &path),
                &reason,
                started,
            )
            .await;
            return;
        }
        match self.shared.standing(&self.origin, path.as_bytes()).await {
            Standing::In => {
                if let Some(value) = parts
                    .headers
                    .get(http::header::ACCEPT_ENCODING)
                    .and_then(|v| edit::readable_encodings(v.as_bytes()))
                    .and_then(|v| http::HeaderValue::from_bytes(&v).ok())
                {
                    parts.headers.insert(http::header::ACCEPT_ENCODING, value);
                    head_text = edit::h2_request_text(&parts, &authority, &[]);
                }
            }
            Standing::PathExcluded => self.shared = self.shared.unseen().clone(),
            // Safe for the browser to retry on a new connection, which the
            // new scope decides.
            Standing::Gone => {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                return;
            }
        }

        let mut buffered = BytesMut::new();
        // A two-way stream (gRPC, for example) sends more only after it has
        // heard something, so its first silence is where it is passed on
        // (E-26). Other requests get longer. One that the operator or a rule
        // wants whole is never passed on in part: it gets all the time it
        // needs, and a two-way call, which would wait for ever, is refused
        // (EB2-1).
        let grpc = mime_of(
            parts
                .headers
                .get(http::header::CONTENT_TYPE)
                .map(http::HeaderValue::as_bytes),
        )
        .is_some_and(|m| m.starts_with("application/grpc"));
        let mut wanted = self.shared.intercept.wanted_whole(&head_text);
        let complete = loop {
            let idle = match (grpc, wanted.is_some()) {
                (true, false) => Some(IDLE_GRPC),
                (false, true) => None,
                _ => Some(IDLE_UPLOAD),
            };
            match collect(&mut body, &mut buffered, idle).await {
                Ok(true) => break true,
                Ok(false) => {}
                Err(_) => return,
            }
            // What holds now decides, not what held when the wait began:
            // Intercept may have been switched on, or a rule added, since.
            let before =
                std::mem::replace(&mut wanted, self.shared.intercept.wanted_whole(&head_text));
            let Some(by) = wanted else { break false };
            let too_large = buffered.len() > BODY_KEEP;
            if too_large && !grpc {
                // Passed on with a note, as over HTTP/1.1.
                break false;
            }
            if before.is_none() && !too_large {
                continue;
            }
            let reason = if too_large {
                "not sent: the request is over 32 MiB, too large for Intercept and for match \
                 and replace; switch them off for requests to let it through"
            } else {
                by.refusal()
            };
            let mut record = self.record(&head_text, parts.method.as_str(), &path);
            record.body = Kept::of(&buffered).into_body();
            if let Some(kept) = record.body.as_mut() {
                kept.truncated = true;
            }
            record.note = Some(reason.to_owned());
            error_reply(&mut respond, 502, reason).await;
            self.record_failure(record, reason, started).await;
            return;
        };
        let mut trailers = None;
        if complete {
            match body.trailers().await {
                Ok(t) => trailers = t,
                Err(_) => return,
            }
        }
        let request_text = edit::h2_request_text(&parts, &authority, &buffered);

        let mut original = None;
        let mut note = None;
        let mut send_text = None;
        if complete && self.shared.intercept.wants(Direction::Request) {
            let summary = HeldSummary {
                id: 0,
                direction: Direction::Request,
                exchange_id: None,
                method: parts.method.to_string(),
                url: format!("{}{path}", self.origin.origin()),
                status: None,
                http_version: "HTTP/2".to_owned(),
                held_at: now_ms(),
                binary_body: !is_text(&buffered),
            };
            let origin = self.origin.clone();
            let operator = self.shared.intercept.enabled(Direction::Request);
            let held_from = Instant::now();
            let outcome = self
                .shared
                .intercept
                .hold(
                    summary,
                    request_text.clone(),
                    Box::new(move |text, update| edit::h2_request_check(text, update, &origin)),
                    &self.cancel,
                )
                .await;
            if operator {
                self.track.held_ms.add(held_from);
            }
            match outcome {
                Outcome::Forward => {}
                Outcome::Edited(text) => {
                    original = Some(request_text.clone());
                    note = Some("edited in Intercept".to_owned());
                    send_text = Some(text);
                }
                Outcome::Rewritten(text) => {
                    original = Some(request_text.clone());
                    note = Some(crate::h1::REWRITTEN.to_owned());
                    send_text = Some(text);
                }
                Outcome::Drop | Outcome::Expired => {
                    let (status, reason) = if matches!(outcome, Outcome::Drop) {
                        (502, "dropped in Intercept; not sent")
                    } else {
                        (504, "not decided in Intercept within 5 minutes; not sent")
                    };
                    let mut record = self.record(&head_text, parts.method.as_str(), &path);
                    record.body = Kept::of(&buffered).into_body();
                    record.note = Some(reason.to_owned());
                    error_reply(&mut respond, status, reason).await;
                    self.record_failure(record, reason, started).await;
                    return;
                }
            }
        }

        // The request as it will be sent.
        let (upstream_request, send_body, record) = match send_text {
            Some(text) => {
                let Ok(message) = parse_text_message(&text) else {
                    return;
                };
                let Ok(request) = edit::h2_request(&message, "https", &authority, false) else {
                    return;
                };
                let mut record =
                    self.record(edit::head_of(&text), request.method().as_str(), &path);
                record.path = request
                    .uri()
                    .path_and_query()
                    .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
                let body = Bytes::from(message.body);
                record.body = Kept::of(&body).into_body();
                (request, body, record)
            }
            None => {
                let mut forwarded = Request::from_parts(parts.clone(), ());
                *forwarded.version_mut() = http::Version::HTTP_2;
                let mut record = self.record(&head_text, parts.method.as_str(), &path);
                let body = buffered.freeze();
                record.body = Kept::of(&body).into_body();
                if !complete {
                    if let Some(kept) = record.body.as_mut() {
                        kept.truncated = true;
                    }
                    record.note = Some(if body.len() > BODY_KEEP {
                        format!(
                            "{}request body over 32 MiB: forwarded, only the first 32 MiB stored",
                            wanted.map_or("", WantedBy::passed_by)
                        )
                    } else {
                        "the request body was still arriving when it was passed on: only \
                         its start is stored"
                            .to_owned()
                    });
                }
                (forwarded, body, record)
            }
        };
        let mut record = record;
        record.original = original;
        if note.is_some() {
            record.note = note;
        }
        let streaming_request = !complete;
        let body_size_known = send_body.len();
        let id = match self.track.row.begin(&self.shared, record, started).await {
            Ok(id) => id,
            Err(e) => {
                error_reply(&mut respond, 502, &format!("{e}; nothing was sent")).await;
                return;
            }
        };

        let end = complete && body_size_known == 0 && trailers.is_none();
        let mut resent = false;
        let mut body = Some(body);
        // Held until the response is over; then the rest of the upload is moot.
        let mut _uploading = None;
        let (mut rparts, mut rbody) = loop {
            let (response, mut upload) = match self.send(&upstream_request, end).await {
                Ok(pair) => pair,
                Err(reason) => {
                    error_reply(&mut respond, 502, &reason).await;
                    self.finish(id, crate::h1::failed(reason, started)).await;
                    return;
                }
            };
            if streaming_request {
                // On its own, so the server may answer before it ends.
                if let Some(mut body) = body.take() {
                    let start = send_body.clone();
                    _uploading = Some(Driver(tokio::spawn(async move {
                        if send_all(&mut upload, start).await.is_ok() {
                            let _ = pipe(&mut body, &mut upload, &mut Kept::default()).await;
                        }
                    })));
                }
            } else if !end && send_all(&mut upload, send_body.clone()).await.is_ok() {
                // A server may answer, or refuse the stream, without reading
                // the whole body, so a failure here is not the end: what the
                // server says comes next.
                let _ = match &trailers {
                    Some(t) => upload.send_trailers(t.clone()),
                    None => upload.send_data(Bytes::new(), true),
                };
            }

            let answer = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return,
                // The browser no longer wants it, for example because the
                // operator went to another page.
                _ = poll_fn(|cx| respond.poll_reset(cx)) => {
                    let reason = "the browser cancelled the request before it was answered";
                    self.finish(id, crate::h1::failed(reason.to_owned(), started)).await;
                    return;
                }
                answer = tokio::time::timeout(RESPONSE_WAIT, response) => answer,
            };
            match answer {
                Ok(Ok(response)) => break response.into_parts(),
                Ok(Err(e)) if !resent && !streaming_request && not_processed(&e) => {
                    resent = true;
                    if let Err(why) = self.reconnect().await {
                        let reason = format!(
                            "the server ended the connection without answering, and a new one \
                             could not be opened: {why}"
                        );
                        error_reply(&mut respond, 502, &reason).await;
                        self.finish(id, crate::h1::failed(reason, started)).await;
                        return;
                    }
                }
                Ok(Err(e)) => {
                    let reason = format!("the server's response could not be read ({e})");
                    error_reply(&mut respond, 502, &reason).await;
                    self.finish(id, crate::h1::failed(reason, started)).await;
                    return;
                }
                Err(_) => {
                    let reason = "the server did not answer within 5 minutes";
                    error_reply(&mut respond, 504, reason).await;
                    self.finish(id, crate::h1::failed(reason.to_owned(), started))
                        .await;
                    return;
                }
            }
        };
        let response_head = edit::h2_response_text(&rparts, &[]);
        let mut recorded = RecordedResponse {
            remote_ip: Some(self.connected.ip().to_string()),
            upstream: self.via.clone(),
            http_version: Some("HTTP/2".to_owned()),
            status: Some(rparts.status.as_u16()),
            mime: mime_of(
                rparts
                    .headers
                    .get(http::header::CONTENT_TYPE)
                    .map(http::HeaderValue::as_bytes),
            ),
            head: Some(response_head),
            ..RecordedResponse::default()
        };
        self.track.row.answered(&recorded);

        let intercepting = self.shared.intercept.enabled(Direction::Response);
        let live = edit::is_live(recorded.mime.as_deref());
        let no_body = rbody.is_end_stream();
        // Read whole only for the operator or for a rule that changes bodies;
        // a rule that changes heads needs no body (E-10).
        if !live
            && (intercepting
                || (!no_body && self.shared.intercept.changes_bodies(Direction::Response)))
        {
            let mut received = BytesMut::new();
            let ended = match collect(&mut rbody, &mut received, None).await {
                Ok(ended) => ended,
                Err(e) => {
                    let reason = format!("the server's response body could not be read ({e})");
                    error_reply(&mut respond, 502, &reason).await;
                    recorded.error = Some(reason);
                    recorded.duration_ms = Some(elapsed_ms(started));
                    self.finish(id, recorded).await;
                    return;
                }
            };
            if !ended {
                let reason = if intercepting {
                    "the response is over 32 MiB and cannot be held in Intercept; \
                     switch response interception off to receive it"
                } else {
                    "the response is over 32 MiB, too large for match and replace; \
                     switch off the response rules to receive it"
                };
                error_reply(&mut respond, 502, reason).await;
                recorded.error = Some(reason.to_owned());
                recorded.duration_ms = Some(elapsed_ms(started));
                self.finish(id, recorded).await;
                return;
            }
            let response_trailers = rbody.trailers().await.ok().flatten();
            let text = edit::h2_response_text(&rparts, &received);
            let summary = HeldSummary {
                id: 0,
                direction: Direction::Response,
                exchange_id: Some(id),
                method: method_name.clone(),
                url: format!("{}{path}", self.origin.origin()),
                status: Some(rparts.status.as_u16()),
                http_version: "HTTP/2".to_owned(),
                held_at: now_ms(),
                binary_body: !is_text(&received),
            };
            let held_from = Instant::now();
            let outcome = self
                .shared
                .intercept
                .hold(
                    summary,
                    text.clone(),
                    Box::new(move |text, update| edit::h2_response_check(text, update, no_body)),
                    &self.cancel,
                )
                .await;
            if intercepting {
                self.track.held_ms.add(held_from);
            }
            let by_rules = matches!(outcome, Outcome::Rewritten(_));
            let (out_parts, out_body) = match outcome {
                Outcome::Forward => {
                    recorded.body = Kept::of(&received).into_body();
                    (rparts, received.freeze())
                }
                Outcome::Edited(edited) | Outcome::Rewritten(edited) => {
                    let Ok(message) = parse_text_message(&edited) else {
                        return;
                    };
                    let Ok(response) = edit::h2_response(&message, false) else {
                        return;
                    };
                    recorded.original = Some(text);
                    recorded.note = Some(if by_rules {
                        crate::h1::REWRITTEN.to_owned()
                    } else {
                        "response edited in Intercept".to_owned()
                    });
                    recorded.head = Some(edit::head_of(&edited).to_vec());
                    recorded.status = Some(response.status().as_u16());
                    recorded.mime = mime_of(
                        response
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .map(http::HeaderValue::as_bytes),
                    );
                    recorded.body = Kept::of(&message.body).into_body();
                    (response.into_parts().0, Bytes::from(message.body))
                }
                Outcome::Drop | Outcome::Expired => {
                    let (status, reason) = if matches!(outcome, Outcome::Drop) {
                        (502, "response dropped in Intercept")
                    } else {
                        (504, "response not decided in Intercept within 5 minutes")
                    };
                    error_reply(&mut respond, status, reason).await;
                    recorded.note = Some(reason.to_owned());
                    recorded.duration_ms = Some(elapsed_ms(started));
                    self.finish(id, recorded).await;
                    return;
                }
            };
            let mut out = Response::from_parts(out_parts, ());
            *out.headers_mut() = without_alt_svc(std::mem::take(out.headers_mut()));
            let empty = out_body.is_empty() && response_trailers.is_none();
            let delivered = match respond.send_response(out, empty) {
                Ok(mut stream) if !empty => {
                    let mut result = send_all(&mut stream, out_body).await;
                    if result.is_ok() {
                        result = match response_trailers {
                            Some(t) => stream.send_trailers(t).map_err(|e| e.to_string()),
                            None => stream
                                .send_data(Bytes::new(), true)
                                .map_err(|e| e.to_string()),
                        };
                    }
                    result
                }
                Ok(_) => Ok(()),
                Err(e) => Err(e.to_string()),
            };
            recorded.error = delivered
                .err()
                .map(|e| format!("the browser stopped the stream ({e})"));
            recorded.duration_ms = Some(elapsed_ms(started));
            self.finish(id, recorded).await;
            return;
        }

        let received_head = edit::h2_response_text(&rparts, &[]);
        let rewritten = self
            .shared
            .intercept
            .rewritten_head(Direction::Response, &received_head)
            .and_then(|text| edit::h2_response_head(&text, &rparts));
        let changed = rewritten.is_some();
        if let Some(new) = rewritten {
            recorded.head = Some(edit::h2_response_text(&new, &[]));
            recorded.mime = mime_of(
                new.headers
                    .get(http::header::CONTENT_TYPE)
                    .map(http::HeaderValue::as_bytes),
            );
            recorded.note = Some(crate::h1::REWRITTEN.to_owned());
            rparts = new;
        }
        if live && intercepting {
            recorded.note = Some(edit::LIVE.to_owned());
        }
        let status = rparts.status;
        let mut out = Response::from_parts(rparts, ());
        *out.headers_mut() = without_alt_svc(std::mem::take(out.headers_mut()));
        let empty = rbody.is_end_stream();
        let mut kept = Kept::default();
        let delivered = match respond.send_response(out, empty) {
            Ok(mut stream) if !empty => pipe(&mut rbody, &mut stream, &mut kept).await,
            Ok(_) => Ok(()),
            Err(e) => Err(e.to_string()),
        };
        if changed {
            // As received: the head before the rules, and the body, which
            // they did not touch.
            recorded.original = Some(edit::h1_text(&received_head, &kept.data));
        }
        recorded.body = kept.into_body();
        recorded.status = Some(status.as_u16());
        recorded.error = delivered
            .err()
            .map(|e| format!("the transfer stopped ({e})"));
        recorded.duration_ms = Some(elapsed_ms(started));
        self.finish(id, recorded).await;
    }
}
