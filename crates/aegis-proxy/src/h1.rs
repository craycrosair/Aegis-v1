// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! One HTTP/1.1 exchange on an in-scope connection, for intercepted TLS and
//! for plain HTTP alike: read the request strictly, optionally hold it,
//! record it, forward it over a connection from `aegis-net`, read the
//! response strictly, optionally hold it, forward it and record it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use aegis_http::{
    BodyCapture, Framing, HeadReader, Limits, ParseError, RequestHead, ResponseHead, copy_body,
    header_value, parse_request_head, parse_response_head, request_framing, response_framing,
};
use aegis_net::{Alpn, CancellationToken, NetError, Opened, Stream};
use aegis_scope::Destination;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::edit;
use crate::intercept::{Direction, HeldSummary, Outcome, WantedBy};
use crate::io::{Prefixed, error_response, reply, without_header};
use crate::record::{
    BODY_KEEP, Body, OpenRow, Origin, RecordedRequest, RecordedResponse, elapsed_ms, mime_of,
    now_ms,
};
use crate::{Shared, Standing};

/// The history note on a message that match and replace changed.
pub(crate) const REWRITTEN: &str = "changed by match and replace";

/// Waiting for the browser's next request on a kept-alive connection.
pub(crate) const IDLE: Duration = Duration::from_secs(120);
/// Waiting for the server's response head.
const RESPONSE_WAIT: Duration = Duration::from_secs(300);
/// Bodies are streamed, so this only bounds what one message may carry.
pub(crate) const MAX_FORWARD: u64 = 64 * 1024 * 1024 * 1024;

/// A connection to the target, split for reading heads and writing.
pub(crate) struct Upstream {
    reader: HeadReader<ReadHalf<Box<dyn Stream>>>,
    writer: WriteHalf<Box<dyn Stream>>,
    connected: SocketAddr,
    /// The upstream proxy the connection goes through (ADR-0044).
    via: Option<String>,
    /// Has carried an exchange already; the server may have closed it.
    reused: bool,
}

impl Upstream {
    pub(crate) fn new(opened: Opened) -> Self {
        let connected = opened.connected;
        let via = opened.upstream;
        let (reader, writer) = tokio::io::split(opened.stream);
        // The slot and lease travel with the stream inside `Opened`; keeping
        // the stream keeps them. The lease guards every poll already.
        Self {
            reader: HeadReader::new(reader),
            writer,
            connected,
            via,
            reused: false,
        }
    }

    pub(crate) fn into_stream(self) -> Prefixed<Box<dyn Stream>> {
        let (read, leftover) = self.reader.into_parts();
        Prefixed::new(leftover, read.unsplit(self.writer))
    }
}

pub(crate) enum After {
    KeepAlive,
    Close,
    /// The server switched protocols; carry bytes untouched, recording the
    /// messages when it switched to WebSocket.
    Upgrade(Upstream, Option<crate::ws::WsRecording>),
}

pub(crate) struct Exchange<'a> {
    pub(crate) shared: &'a Shared,
    /// Scheme, host and port this connection was decided for.
    pub(crate) origin: &'a Destination,
    pub(crate) cancel: &'a CancellationToken,
    /// Time the current exchange has waited in Intercept for the operator.
    pub(crate) held_ms: crate::record::HoldClock,
    row: OpenRow,
}

/// Why an exchange that was cut short has no full response.
const STOPPED: &str = "the proxy stopped before this exchange ended";

fn wants_close(head: &RequestHead) -> bool {
    let tokens = header_value(&head.headers, "connection").unwrap_or_default();
    let has = |t: &[u8]| {
        tokens
            .split(|&b| b == b',')
            .any(|x| x.trim_ascii().eq_ignore_ascii_case(t))
    };
    match head.version {
        aegis_http::Version::Http10 => !has(b"keep-alive"),
        aegis_http::Version::Http11 => has(b"close"),
    }
}

fn response_closes(head: &ResponseHead) -> bool {
    header_value(&head.headers, "connection").is_some_and(|v| {
        v.split(|&b| b == b',')
            .any(|x| x.trim_ascii().eq_ignore_ascii_case(b"close"))
    }) || head.version == aegis_http::Version::Http10
}

fn is_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok()
}

/// Decoded body bytes of an in-memory message, for history.
async fn capture_of(body: &[u8], framing: Framing) -> Result<BodyCapture, ParseError> {
    let mut reader = HeadReader::new(body);
    let mut capture = BodyCapture::new(BODY_KEEP);
    copy_body(
        &mut reader,
        framing,
        None::<&mut tokio::io::Sink>,
        &mut capture,
        MAX_FORWARD,
    )
    .await?;
    Ok(capture)
}

impl<'a> Exchange<'a> {
    pub(crate) fn new(
        shared: &'a Shared,
        origin: &'a Destination,
        cancel: &'a CancellationToken,
    ) -> Self {
        Self {
            shared,
            origin,
            cancel,
            held_ms: crate::record::HoldClock::default(),
            row: OpenRow::default(),
        }
    }

    fn request_record(&self, head: &[u8], method: &str, path: &str) -> RecordedRequest {
        RecordedRequest {
            origin: Origin::Proxy,
            started_at: now_ms(),
            scheme: self.origin.scheme(),
            host: self.origin.host().to_string(),
            port: self.origin.port(),
            http_version: "HTTP/1.1".to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            head: head.to_vec(),
            body: None,
            in_scope: true,
            original: None,
            note: None,
        }
    }

    /// Records an attempt that ends here with `error`.
    pub(crate) async fn record_failure(
        &self,
        request: RecordedRequest,
        error: String,
        started: Instant,
    ) {
        if let Ok(id) = self.row.begin(self.shared, request, started).await {
            self.finish(id, failed(error, started)).await;
        }
    }

    async fn finish(&self, id: i64, mut response: RecordedResponse) {
        response.hold_ms = self.held_ms.total();
        self.row.finish(self.shared, id, response).await;
    }

    async fn open(&self) -> Result<Upstream, NetError> {
        self.shared
            .egress
            .open(&*self.shared.policy, self.origin, Alpn::Http1, self.cancel)
            .await
            .map(Upstream::new)
    }

    /// Runs one exchange. `head` is the request as it will be sent (its raw
    /// bytes are the wire head).
    pub(crate) async fn run<CR, CW>(
        &self,
        client: &mut HeadReader<CR>,
        out: &mut CW,
        head: RequestHead,
        upstream: &mut Option<Upstream>,
    ) -> After
    where
        CR: AsyncRead + Unpin,
        CW: AsyncWrite + Unpin,
    {
        let target = target_of(&head.raw);
        match self.shared.standing(self.origin, target).await {
            Standing::In => {}
            // Decided under an older scope; the browser reconnects and the
            // new scope decides. Nothing is sent or recorded.
            Standing::Gone => return After::Close,
            Standing::PathExcluded => {
                let unseen = Exchange::new(self.shared.unseen(), self.origin, self.cancel);
                return match unseen.exchange(client, out, head, upstream).await {
                    After::Upgrade(up, _) => After::Upgrade(up, None),
                    after => after,
                };
            }
        }
        let head = edit::h1_readable(head);
        let ran = self
            .row
            .run(self.cancel, self.exchange(client, out, head, upstream))
            .await;
        self.row
            .close(self.shared, self.held_ms.total(), STOPPED)
            .await;
        ran.unwrap_or(After::Close)
    }

    #[allow(clippy::too_many_lines)] // One linear sequence; splitting it hides the order.
    async fn exchange<CR, CW>(
        &self,
        client: &mut HeadReader<CR>,
        out: &mut CW,
        head: RequestHead,
        upstream: &mut Option<Upstream>,
    ) -> After
    where
        CR: AsyncRead + Unpin,
        CW: AsyncWrite + Unpin,
    {
        let started = Instant::now();
        self.held_ms.reset();
        let framing = match request_framing(&head) {
            Ok(framing) => framing,
            Err(e) => {
                let record = self.request_record(&head.raw, &head.method, &head.target);
                let reason = format!("the request was not forwarded: {e}");
                reply(out, 400, &reason).await;
                self.record_failure(record, reason, started).await;
                return After::Close;
            }
        };

        // A client that asked first waits for a yes before it sends its body,
        // and that body is read before the server is asked (E-25). The
        // server's own 100 is then not passed on.
        let asked_first = framing != Framing::Empty
            && head.version == aegis_http::Version::Http11
            && header_value(&head.headers, "expect")
                .is_some_and(|v| v.eq_ignore_ascii_case(b"100-continue"));
        if asked_first {
            let yes = out.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
            if yes.is_err() || out.flush().await.is_err() {
                return After::Close;
            }
        }

        // Buffer the body unless it is known to be large; a buffered request
        // can be held, retried on a stale connection and recorded whole.
        let streamed = matches!(framing, Framing::Length(n) if n > BODY_KEEP as u64);
        let mut wire = head.raw.clone();
        let mut decoded = Vec::new();
        if !streamed {
            let mut capture = BodyCapture::new(BODY_KEEP).with_raw();
            if let Err(e) = copy_body(
                client,
                framing,
                None::<&mut tokio::io::Sink>,
                &mut capture,
                BODY_KEEP as u64,
            )
            .await
            {
                let record = self.request_record(&head.raw, &head.method, &head.target);
                let reason = match e {
                    ParseError::BodyTooLarge(_) => "chunked request bodies over 32 MiB are not \
                        forwarded; send it with a Content-Length"
                        .to_owned(),
                    other => format!("the request body could not be read: {other}"),
                };
                reply(out, 413, &reason).await;
                self.record_failure(record, reason, started).await;
                return After::Close;
            }
            wire.extend_from_slice(capture.raw.as_deref().unwrap_or_default());
            decoded = capture.data;
        }

        // Intercept: requests.
        let mut original = None;
        let mut note = None;
        if !streamed && self.shared.intercept.wants(Direction::Request) {
            let summary = HeldSummary {
                id: 0,
                direction: Direction::Request,
                exchange_id: None,
                method: head.method.clone(),
                url: format!("{}{}", self.origin.origin(), head.target),
                status: None,
                http_version: "HTTP/1.1".to_owned(),
                held_at: now_ms(),
                binary_body: !is_text(&decoded),
            };
            let origin = self.origin.clone();
            let operator = self.shared.intercept.enabled(Direction::Request);
            let held_from = Instant::now();
            let outcome = self
                .shared
                .intercept
                .hold(
                    summary,
                    edit::h1_text(&head.raw, &decoded),
                    Box::new(move |text, update| edit::h1_request(text, update, &origin)),
                    self.cancel,
                )
                .await;
            if operator {
                self.held_ms.add(held_from);
            }
            match outcome {
                Outcome::Forward => {}
                Outcome::Edited(edited) => {
                    original = Some(std::mem::replace(&mut wire, edited));
                    note = Some("edited in Intercept".to_owned());
                }
                Outcome::Rewritten(edited) => {
                    original = Some(std::mem::replace(&mut wire, edited));
                    note = Some(REWRITTEN.to_owned());
                }
                Outcome::Drop | Outcome::Expired => {
                    let (status, reason) = if outcome == Outcome::Drop {
                        (502, "dropped in Intercept; not sent")
                    } else {
                        (504, "not decided in Intercept within 5 minutes; not sent")
                    };
                    let mut record = self.request_record(&head.raw, &head.method, &head.target);
                    let size = decoded.len() as u64;
                    record.body = (size > 0).then_some(Body {
                        size,
                        data: decoded,
                        truncated: false,
                    });
                    record.note = Some(reason.to_owned());
                    reply(out, status, reason).await;
                    self.record_failure(record, reason.to_owned(), started)
                        .await;
                    return After::Close;
                }
            }
        }

        // Holding WebSocket messages needs an uncompressed connection, so the
        // compression offer is taken out of the handshake (history keeps the
        // request as the browser sent it).
        if !streamed
            && decoded.is_empty()
            && self.shared.intercept.websockets()
            && asks_for_websocket(&head)
            && header_value(&head.headers, "sec-websocket-extensions").is_some()
        {
            let stripped = without_header(&wire, "sec-websocket-extensions");
            if original.is_none() {
                original = Some(std::mem::replace(&mut wire, stripped));
            } else {
                wire = stripped;
            }
            note = Some(
                note.map_or_else(String::new, |n| format!("{n}; "))
                    + "WebSocket compression offer removed so messages can be held in Intercept",
            );
        }

        // What is sent, parsed again so history shows exactly that.
        let (sent, used) = match parse_request_head(&wire, &Limits::default()) {
            Ok(Some(parsed)) => parsed,
            _ => {
                reply(out, 400, "the request could not be read back").await;
                return After::Close;
            }
        };
        let mut record = self.request_record(&wire[..used], &sent.method, &sent.target);
        record.original = original;
        record.note = note;
        if streamed {
            if let Framing::Length(n) = framing {
                let wanted = self.shared.intercept.wanted_whole(&wire[..used]);
                record.note = Some(format!(
                    "{}request body of {n} bytes forwarded but not stored (over 32 MiB)",
                    wanted.map_or("", WantedBy::passed_by)
                ));
            }
        } else {
            let body_framing = request_framing(&sent).unwrap_or(Framing::Empty);
            match capture_of(&wire[used..], body_framing).await {
                Ok(capture) => record.body = Body::from_capture(capture),
                Err(_) => {
                    reply(out, 400, "the edited body could not be read").await;
                    return After::Close;
                }
            }
        }
        let id = match self.row.begin(self.shared, record, started).await {
            Ok(id) => id,
            Err(e) => {
                reply(out, 502, &format!("{e}; nothing was sent")).await;
                return After::Close;
            }
        };

        // Send, retrying once on a kept-alive connection the server closed.
        let response_head;
        let mut attempt = 0;
        loop {
            attempt += 1;
            if upstream.is_none() {
                match self.open().await {
                    Ok(opened) => *upstream = Some(opened),
                    Err(e) => {
                        if !crate::scope_moved(&e) {
                            reply(out, 502, &e.to_string()).await;
                        }
                        self.finish(id, failed(e.to_string(), started)).await;
                        return After::Close;
                    }
                }
            }
            let Some(up) = upstream.as_mut() else {
                return After::Close;
            };
            let reused = up.reused;
            up.reused = true;
            let sent_ok = if streamed {
                match up.writer.write_all(&wire).await {
                    Ok(()) => copy_body(
                        client,
                        framing,
                        Some(&mut up.writer),
                        &mut BodyCapture::new(0),
                        MAX_FORWARD,
                    )
                    .await
                    .map_err(|e| e.to_string()),
                    Err(e) => Err(e.kind().to_string()),
                }
            } else {
                up.writer
                    .write_all(&wire)
                    .await
                    .map_err(|e| e.kind().to_string())
            };
            let _ = up.writer.flush().await;
            let read = match sent_ok {
                Ok(()) => read_final_head(up, out, asked_first, self.cancel).await,
                Err(e) => Err(ReadFailure::Send(e)),
            };
            match read {
                Ok(head) => {
                    response_head = head;
                    break;
                }
                Err(ReadFailure::Stale) | Err(ReadFailure::Send(_))
                    if reused && !streamed && attempt == 1 =>
                {
                    *upstream = None;
                }
                Err(failure) => {
                    *upstream = None;
                    let reason = failure.describe();
                    reply(out, 502, &reason).await;
                    self.finish(id, failed(reason, started)).await;
                    return After::Close;
                }
            }
        }
        let Some(up) = upstream.as_mut() else {
            return After::Close;
        };
        let remote_ip = Some(up.connected.ip().to_string());

        let mut response = RecordedResponse {
            remote_ip,
            upstream: up.via.clone(),
            http_version: Some(response_head.version.as_str().to_owned()),
            status: Some(response_head.status),
            mime: mime_of(header_value(&response_head.headers, "content-type")),
            head: Some(response_head.raw.clone()),
            ..RecordedResponse::default()
        };
        self.row.answered(&response);

        if response_head.status == 101 {
            let forwarded =
                out.write_all(&response_head.raw).await.is_ok() && out.flush().await.is_ok();
            response.duration_ms = Some(elapsed_ms(started));
            let recording = crate::ws::WsRecording::for_response(
                id,
                &response_head.headers,
                format!("{}{}", self.origin.origin(), sent.target),
            );
            response.note = Some(
                if recording.is_some() {
                    "switched protocols (WebSocket): passed on as received unless a \
                     message is edited or dropped in Intercept; its messages are recorded \
                     with this exchange"
                } else {
                    "switched protocols: carried through untouched; not recorded"
                }
                .to_owned(),
            );
            self.finish(id, response).await;
            return match (forwarded, upstream.take()) {
                (true, Some(up)) => After::Upgrade(up, recording),
                _ => After::Close,
            };
        }

        let framing = match response_framing(&response_head, &sent.method) {
            Ok(framing) => framing,
            Err(e) => {
                *upstream = None;
                let reason = format!("the server's response was not forwarded: {e}");
                reply(out, 502, &reason).await;
                response.error = Some(reason);
                response.duration_ms = Some(elapsed_ms(started));
                self.finish(id, response).await;
                return After::Close;
            }
        };

        let intercepting = self.shared.intercept.enabled(Direction::Response);
        let live = edit::is_live(response.mime.as_deref());
        // Read whole only for the operator or for a rule that changes bodies;
        // a rule that changes heads needs no body (E-10).
        let hold = !live
            && !matches!(framing, Framing::Length(n) if n > BODY_KEEP as u64)
            && (intercepting
                || (framing != Framing::Empty
                    && self.shared.intercept.changes_bodies(Direction::Response)));
        let upstream_reusable = framing != Framing::UntilClose && !response_closes(&response_head);
        let mut client_must_close = framing == Framing::UntilClose;
        let delivered: Result<(), String> = if hold {
            let mut capture = BodyCapture::new(BODY_KEEP).with_raw();
            if let Err(e) = copy_body(
                &mut up.reader,
                framing,
                None::<&mut tokio::io::Sink>,
                &mut capture,
                BODY_KEEP as u64,
            )
            .await
            {
                *upstream = None;
                let reason = match e {
                    ParseError::BodyTooLarge(_) if intercepting => {
                        "the response is over 32 MiB and cannot be held \
                        in Intercept; switch response interception off to receive it"
                            .to_owned()
                    }
                    ParseError::BodyTooLarge(_) => "the response is over 32 MiB, too large for \
                        match and replace; switch off the response rules to receive it"
                        .to_owned(),
                    other => format!("the server's response body could not be read: {other}"),
                };
                reply(out, 502, &reason).await;
                response.error = Some(reason);
                response.duration_ms = Some(elapsed_ms(started));
                self.finish(id, response).await;
                return After::Close;
            }
            let raw_body = capture.raw.take().unwrap_or_default();
            let summary = HeldSummary {
                id: 0,
                direction: Direction::Response,
                exchange_id: Some(id),
                method: sent.method.clone(),
                url: format!("{}{}", self.origin.origin(), sent.target),
                status: Some(response_head.status),
                http_version: response_head.version.as_str().to_owned(),
                held_at: now_ms(),
                binary_body: !is_text(&capture.data),
            };
            let method = sent.method.clone();
            let held_from = Instant::now();
            let outcome = self
                .shared
                .intercept
                .hold(
                    summary,
                    edit::h1_text(&response_head.raw, &capture.data),
                    Box::new(move |text, update| edit::h1_response(text, update, &method)),
                    self.cancel,
                )
                .await;
            if intercepting {
                self.held_ms.add(held_from);
            }
            let mut received = response_head.raw.clone();
            received.extend_from_slice(&raw_body);
            let dropped = matches!(outcome, Outcome::Drop);
            let by_rules = matches!(outcome, Outcome::Rewritten(_));
            let to_send = match outcome {
                Outcome::Forward => {
                    response.body = Body::from_capture(capture);
                    Some(received)
                }
                Outcome::Edited(edited) | Outcome::Rewritten(edited) => {
                    response.original = Some(received);
                    response.note = Some(if by_rules {
                        REWRITTEN.to_owned()
                    } else {
                        "response edited in Intercept".to_owned()
                    });
                    if let Ok(Some((edited_head, used))) =
                        parse_response_head(&edited, &Limits::default())
                    {
                        response.status = Some(edited_head.status);
                        response.mime = mime_of(header_value(&edited_head.headers, "content-type"));
                        response.head = Some(edited[..used].to_vec());
                        let body_framing =
                            response_framing(&edited_head, &sent.method).unwrap_or(Framing::Empty);
                        if let Ok(edited_capture) = capture_of(&edited[used..], body_framing).await
                        {
                            response.body = Body::from_capture(edited_capture);
                        }
                        // The browser reads to close if the edit says so.
                        if body_framing == Framing::UntilClose {
                            client_must_close = true;
                        }
                    }
                    Some(edited)
                }
                Outcome::Drop | Outcome::Expired => {
                    response.body = Body::from_capture(capture);
                    None
                }
            };
            match to_send {
                Some(bytes) => {
                    let (head_part, body_part) = split_head(&bytes);
                    let mut forwarded = without_header(head_part, "alt-svc");
                    forwarded.extend_from_slice(body_part);
                    let sent_back = out.write_all(&forwarded).await;
                    let _ = out.flush().await;
                    sent_back
                        .map_err(|e| format!("the browser closed the connection ({})", e.kind()))
                }
                None => {
                    let reason = if dropped {
                        "response dropped in Intercept"
                    } else {
                        "response not decided in Intercept within 5 minutes"
                    };
                    let _ = out
                        .write_all(&error_response(if dropped { 502 } else { 504 }, reason))
                        .await;
                    let _ = out.flush().await;
                    response.note = Some(reason.to_owned());
                    response.duration_ms = Some(elapsed_ms(started));
                    self.finish(id, response).await;
                    *upstream = None;
                    return After::Close;
                }
            }
        } else {
            let rewritten = self
                .shared
                .intercept
                .rewritten_head(Direction::Response, &response_head.raw)
                .and_then(|text| edit::h1_response_head(&text, &sent.method, framing));
            if let Some(new) = &rewritten {
                response.status = Some(new.status);
                response.mime = mime_of(header_value(&new.headers, "content-type"));
                response.head = Some(new.raw.clone());
                response.note = Some(REWRITTEN.to_owned());
            }
            if live && intercepting {
                response.note = Some(edit::LIVE.to_owned());
            }
            let head_out =
                without_header(&rewritten.as_ref().unwrap_or(&response_head).raw, "alt-svc");
            match out.write_all(&head_out).await {
                Ok(()) => {
                    let mut capture = BodyCapture::new(BODY_KEEP);
                    let copied = copy_body(
                        &mut up.reader,
                        framing,
                        Some(out),
                        &mut capture,
                        MAX_FORWARD,
                    )
                    .await;
                    let _ = out.flush().await;
                    if rewritten.is_some() {
                        // As received: the head before the rules, and the
                        // body, which they did not touch.
                        response.original = Some(edit::h1_text(&response_head.raw, &capture.data));
                    }
                    response.body = Body::from_capture(capture);
                    copied.map_err(|e| match e {
                        ParseError::Io(kind) => format!("the transfer stopped ({kind})"),
                        other => format!("the server's response body could not be read: {other}"),
                    })
                }
                Err(e) => Err(format!("the browser closed the connection ({})", e.kind())),
            }
        };
        response.duration_ms = Some(elapsed_ms(started));
        let keep_upstream = delivered.is_ok() && upstream_reusable;
        if let Err(reason) = delivered {
            response.error = Some(reason);
        }
        let failed_delivery = response.error.is_some();
        self.finish(id, response).await;
        if !keep_upstream {
            *upstream = None;
        }
        // A body that ends at close, a browser that asked to close, or a
        // broken transfer all end the browser's connection too.
        if failed_delivery || client_must_close || wants_close(&sent) {
            let _ = out.shutdown().await;
            return After::Close;
        }
        After::KeepAlive
    }
}

/// The request target exactly as in a raw request head.
pub(crate) fn target_of(raw: &[u8]) -> &[u8] {
    raw.split(|&b| b == b' ').nth(1).unwrap_or_default()
}

fn split_head(bytes: &[u8]) -> (&[u8], &[u8]) {
    let at = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(bytes.len(), |at| at + 4);
    bytes.split_at(at)
}

pub(crate) fn failed(error: String, started: Instant) -> RecordedResponse {
    RecordedResponse {
        duration_ms: Some(elapsed_ms(started)),
        error: Some(error),
        ..RecordedResponse::default()
    }
}

enum ReadFailure {
    /// The connection closed before any byte of a response.
    Stale,
    Send(String),
    Parse(ParseError),
    Timeout,
    Cancelled,
}

impl ReadFailure {
    fn describe(&self) -> String {
        match self {
            Self::Stale => "the server closed the connection without answering".to_owned(),
            Self::Send(kind) => format!("the request could not be sent ({kind})"),
            Self::Parse(e) => format!("the server's response could not be read: {e}"),
            Self::Timeout => "the server did not answer within 5 minutes".to_owned(),
            Self::Cancelled => "the proxy stopped".to_owned(),
        }
    }
}

/// Reads response heads, passing interim (1xx) ones to the browser, until a
/// final one or a protocol switch.
async fn read_final_head<CW: AsyncWrite + Unpin>(
    up: &mut Upstream,
    out: &mut CW,
    skip_continue: bool,
    cancel: &CancellationToken,
) -> Result<ResponseHead, ReadFailure> {
    loop {
        let limits = Limits::default();
        let read = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ReadFailure::Cancelled),
            read = tokio::time::timeout(RESPONSE_WAIT, up.reader.response_head(&limits)) => read,
        };
        let head = match read {
            Err(_) => return Err(ReadFailure::Timeout),
            Ok(Err(ParseError::Truncated)) if up.reader.buffered().is_empty() => {
                return Err(ReadFailure::Stale);
            }
            Ok(Err(ParseError::Io(_))) if up.reader.buffered().is_empty() => {
                return Err(ReadFailure::Stale);
            }
            Ok(Err(e)) => return Err(ReadFailure::Parse(e)),
            Ok(Ok(head)) => head,
        };
        if (100..200).contains(&head.status) && head.status != 101 {
            if !(skip_continue && head.status == 100) {
                let _ = out.write_all(&head.raw).await;
                let _ = out.flush().await;
            }
            continue;
        }
        return Ok(head);
    }
}

/// Serves an intercepted HTTP/1.1 connection until it ends.
pub(crate) async fn serve<S>(
    shared: &Shared,
    stream: S,
    upstream: Result<Opened, NetError>,
    origin: &Destination,
    cancel: &CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let exchange = Exchange::new(shared, origin, cancel);
    let (read, mut write) = tokio::io::split(stream);
    let mut client = HeadReader::new(read);
    let (mut up, mut open_error) = match upstream {
        Ok(opened) => (Some(Upstream::new(opened)), None),
        Err(e) => (None, Some(e)),
    };
    loop {
        let limits = Limits::default();
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            next = tokio::time::timeout(IDLE, client.request_head(&limits)) => next,
        };
        let head = match next {
            Ok(Ok(Some(head))) => head,
            Ok(Err(e)) => {
                reply(
                    &mut write,
                    400,
                    &format!("the request was not forwarded: {e}"),
                )
                .await;
                return;
            }
            _ => return,
        };
        let started = Instant::now();
        if let Some(e) = open_error.take() {
            // The connection to the server failed when the browser
            // connected (for example its certificate was not trusted).
            let reason = e.to_string();
            let record = exchange.request_record(&head.raw, &head.method, &head.target);
            reply(&mut write, 502, &reason).await;
            exchange.record_failure(record, reason, started).await;
            return;
        }
        if let Err(reason) = edit::check_request(&head, origin) {
            let record = exchange.request_record(&head.raw, &head.method, &head.target);
            reply(&mut write, 421, &reason).await;
            exchange.record_failure(record, reason, started).await;
            return;
        }
        match exchange.run(&mut client, &mut write, head, &mut up).await {
            After::KeepAlive => {}
            After::Close => return,
            After::Upgrade(upstream, recording) => {
                let (read, leftover) = client.into_parts();
                let browser = Prefixed::new(leftover, read.unsplit(write));
                match recording {
                    Some(r) => {
                        crate::ws::relay(
                            browser,
                            upstream.into_stream(),
                            r,
                            shared.recorder.clone(),
                            shared.intercept.clone(),
                            cancel,
                        )
                        .await;
                    }
                    None => {
                        crate::tunnel::bridge(browser, upstream.into_stream(), cancel).await;
                    }
                }
                return;
            }
        }
    }
}

/// `Upgrade: websocket` on a request.
fn asks_for_websocket(head: &RequestHead) -> bool {
    header_value(&head.headers, "upgrade").is_some_and(|v| {
        v.split(|&b| b == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"websocket"))
    })
}
