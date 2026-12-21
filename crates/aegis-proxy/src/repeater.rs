// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Repeater: one request, written by the operator, sent to an in-scope
//! target through the egress gate and recorded in history.
//!
//! HTTP/1.1 requests go out as written: only bare line feeds in the head
//! become CRLF, and the Content-Length values are rewritten when asked. That
//! keeps malformed requests (duplicate Content-Length, odd spacing) exactly as
//! the operator typed them. HTTP/2 requests are rebuilt from their text form.
//! A send the scope refuses is refused before any packet and is not recorded.

use std::future::poll_fn;
use std::time::{Duration, Instant};

use aegis_http::{
    BodyCapture, Framing, HeadReader, Limits, ParseError, copy_body, parse_text_message,
    response_framing,
};
use aegis_model::Scheme;
use aegis_net::{Alpn, CancellationToken, Egress, NetError, Pacing, Policy, Protocol};
use aegis_scope::Destination;
use bytes::Bytes;
use tokio::io::AsyncWriteExt;

use crate::edit;
use crate::record::{
    BODY_KEEP, Body, Origin, RecordedRequest, RecordedResponse, Recorder, elapsed_ms, mime_of,
    now_ms,
};

/// Counted past [`BODY_KEEP`], but not read past this.
const MAX_RESPONSE: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeaterProtocol {
    Http1,
    Http2,
}

/// What the operator asked to send.
#[derive(Clone, PartialEq, Eq)]
pub struct RepeaterRequest {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub protocol: RepeaterProtocol,
    /// The request as text: request line, headers, blank line, body.
    pub request: Vec<u8>,
    pub update_length: bool,
    /// Shown with the exchange in history, such as the access role it was
    /// replayed as.
    pub note: Option<String>,
}

impl std::fmt::Debug for RepeaterRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepeaterRequest")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("request_bytes", &self.request.len())
            .field("note", &self.note)
            .finish_non_exhaustive()
    }
}

/// The response as text: status line and headers as received, then the body
/// with its transfer coding removed (content coding kept).
#[derive(Clone, PartialEq, Eq)]
pub struct Received {
    pub http_version: String,
    pub status: u16,
    pub text: Vec<u8>,
    pub body_size: u64,
    pub body_truncated: bool,
}

impl std::fmt::Debug for Received {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Received")
            .field("status", &self.status)
            .field("body_size", &self.body_size)
            .finish_non_exhaustive()
    }
}

/// A send that was made: its history id, and the response or why there is
/// none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub exchange_id: i64,
    pub duration_ms: i64,
    pub response: Result<Received, String>,
}

/// A send that was not made. Nothing left the machine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepeaterError {
    #[error("out of scope: {0}")]
    OutOfScope(String),
    #[error("the request is not valid: {0}")]
    Invalid(String),
    #[error("the scope could not be read")]
    PolicyUnavailable,
    #[error("{0}")]
    Record(String),
    #[error("the send was cancelled")]
    Cancelled,
}

/// The request as it goes on the wire, and what history needs from it.
pub(crate) struct Prepared {
    pub(crate) destination: Destination,
    pub(crate) wire: Vec<u8>,
    pub(crate) head: Vec<u8>,
    pub(crate) body: Vec<u8>,
    pub(crate) method: String,
    pub(crate) path: String,
    h2: Option<http::Request<()>>,
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Splits at the end of the head: CRLF CRLF, or LF LF as typed in an editor.
fn split_typed(text: &[u8]) -> (&[u8], &[u8]) {
    let mut at = 0;
    while at < text.len() {
        if text[at..].starts_with(b"\r\n\r\n") {
            return (&text[..at + 2], &text[at + 4..]);
        }
        if text[at..].starts_with(b"\n\r\n") {
            return (&text[..at + 1], &text[at + 3..]);
        }
        if text[at..].starts_with(b"\n\n") {
            return (&text[..at + 1], &text[at + 2..]);
        }
        at += 1;
    }
    (text, &[])
}

/// The HTTP/1.1 request as written, with bare line feeds in the head made
/// CRLF and, when asked, the Content-Length values set to the body's length.
pub(crate) fn raw_h1(text: &[u8], update_length: bool) -> Result<(Vec<u8>, usize), String> {
    let (head, body) = split_typed(text);
    let mut lines: Vec<Vec<u8>> = head
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line).to_vec())
        .collect();
    while lines.last().is_some_and(Vec::is_empty) {
        lines.pop();
    }
    let first = lines.first().ok_or("the request is empty")?;
    let mut parts = first.splitn(3, |&b| b == b' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err("the first line must be: METHOD /path HTTP/1.1".to_owned());
    };
    if method.is_empty() || !aegis_http::is_token(method) {
        return Err("the method is not valid".to_owned());
    }
    if !(target.starts_with(b"/") || target == b"*") {
        return Err("the path must start with / (or be * for OPTIONS)".to_owned());
    }
    if !version.starts_with(b"HTTP/1.") {
        return Err("the first line must end in HTTP/1.1 or HTTP/1.0".to_owned());
    }
    if lines.iter().any(|line| line.contains(&b'\r')) {
        return Err("a header line holds a carriage return on its own".to_owned());
    }
    if update_length {
        let size = body.len().to_string().into_bytes();
        let is_length = |line: &[u8]| {
            line.split(|&b| b == b':')
                .next()
                .is_some_and(|name| name.trim_ascii().eq_ignore_ascii_case(b"content-length"))
                && line.contains(&b':')
        };
        let chunked = lines.iter().skip(1).any(|line| {
            line.split(|&b| b == b':')
                .next()
                .is_some_and(|name| name.trim_ascii().eq_ignore_ascii_case(b"transfer-encoding"))
        });
        let mut found = false;
        for line in lines.iter_mut().skip(1) {
            if is_length(line) {
                let name_end = line.iter().position(|&b| b == b':').unwrap_or(line.len());
                let mut updated = line[..name_end].to_vec();
                updated.extend_from_slice(b": ");
                updated.extend_from_slice(&size);
                *line = updated;
                found = true;
            }
        }
        if !found && !chunked && !body.is_empty() {
            let mut line = b"Content-Length: ".to_vec();
            line.extend_from_slice(&size);
            lines.push(line);
        }
    }
    let mut wire = Vec::with_capacity(text.len() + lines.len() + 4);
    for line in &lines {
        wire.extend_from_slice(line);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    let head_len = wire.len();
    wire.extend_from_slice(body);
    Ok((wire, head_len))
}

pub(crate) fn prepare(request: &RepeaterRequest) -> Result<Prepared, RepeaterError> {
    let invalid = RepeaterError::Invalid;
    if request.host.is_empty() || request.port == 0 {
        return Err(invalid("a host and a port are needed".to_owned()));
    }
    let origin = format!(
        "{}://{}",
        request.scheme.as_str(),
        authority(&request.host, request.port)
    );
    match request.protocol {
        RepeaterProtocol::Http1 => {
            let (wire, head_len) =
                raw_h1(&request.request, request.update_length).map_err(invalid)?;
            let first_end = wire.iter().position(|&b| b == b'\r').unwrap_or(0);
            let mut parts = wire[..first_end].splitn(3, |&b| b == b' ');
            let method = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
            let target = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
            let path = if target == "*" {
                "/".to_owned()
            } else {
                target.clone()
            };
            let destination = Destination::parse(&format!("{origin}{path}"))
                .map_err(|e| invalid(format!("the host or path is not valid ({e})")))?;
            Ok(Prepared {
                destination,
                head: wire[..head_len].to_vec(),
                body: wire[head_len..].to_vec(),
                wire,
                method,
                path: target,
                h2: None,
            })
        }
        RepeaterProtocol::Http2 => {
            if request.scheme != Scheme::Https {
                return Err(invalid("HTTP/2 is sent over HTTPS only".to_owned()));
            }
            let message =
                parse_text_message(&request.request).map_err(|e| invalid(e.to_string()))?;
            let default_authority = authority(&request.host, request.port);
            let h2 = edit::h2_request(&message, "https", &default_authority, request.update_length)
                .map_err(invalid)?;
            let path = h2
                .uri()
                .path_and_query()
                .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
            let named = h2
                .uri()
                .authority()
                .map(|a| a.as_str().to_owned())
                .unwrap_or_default();
            let destination = Destination::parse(&format!("{origin}{path}"))
                .map_err(|e| invalid(format!("the host or path is not valid ({e})")))?;
            if !edit::same_authority(named.as_bytes(), &destination) {
                return Err(invalid(format!(
                    "the host line names {named}; HTTP/2 sends it as :authority, so it must be {}",
                    destination.authority()
                )));
            }
            let (parts, ()) = h2.into_parts();
            let text = edit::h2_request_text(&parts, &named, &message.body);
            let head = edit::head_of(&text).to_vec();
            Ok(Prepared {
                destination,
                wire: Vec::new(),
                head,
                body: message.body,
                method: parts.method.to_string(),
                path,
                h2: Some(http::Request::from_parts(parts, ())),
            })
        }
    }
}

pub(crate) fn kept(bytes: &[u8]) -> Option<Body> {
    (!bytes.is_empty()).then(|| Body {
        data: bytes[..bytes.len().min(BODY_KEEP)].to_vec(),
        size: bytes.len() as u64,
        truncated: bytes.len() > BODY_KEEP,
    })
}

/// Sends one Repeater request.
///
/// # Errors
///
/// [`RepeaterError`] when nothing was sent: out of scope, not valid, the
/// scope unreadable, history not writable or cancelled first. Once the
/// attempt is in history, failures are in [`Sent::response`].
pub async fn send(
    egress: &Egress,
    policy: &dyn Policy,
    recorder: &dyn Recorder,
    request: &RepeaterRequest,
    cancel: &CancellationToken,
) -> Result<Sent, RepeaterError> {
    send_as(Origin::Repeater, egress, policy, recorder, request, cancel).await
}

/// [`send`] for another tool, which history names as the sender.
pub async fn send_as(
    origin: Origin,
    egress: &Egress,
    policy: &dyn Policy,
    recorder: &dyn Recorder,
    request: &RepeaterRequest,
    cancel: &CancellationToken,
) -> Result<Sent, RepeaterError> {
    let prepared = prepare(request)?;
    let (scope, settings) = policy
        .current()
        .await
        .map_err(|_| RepeaterError::PolicyUnavailable)?;
    scope
        .admit(&prepared.destination)
        .map_err(|e| RepeaterError::OutOfScope(e.to_string()))?;
    let deadline = Duration::from_secs(settings.timeout_secs.into());
    if cancel.is_cancelled() {
        return Err(RepeaterError::Cancelled);
    }

    let started = Instant::now();
    let record = RecordedRequest {
        origin,
        started_at: now_ms(),
        scheme: request.scheme,
        host: prepared.destination.host().to_string(),
        port: request.port,
        http_version: match request.protocol {
            RepeaterProtocol::Http1 => "HTTP/1.1".to_owned(),
            RepeaterProtocol::Http2 => "HTTP/2".to_owned(),
        },
        method: prepared.method.clone(),
        path: prepared.path.clone(),
        head: prepared.head.clone(),
        body: kept(&prepared.body),
        in_scope: true,
        original: None,
        note: request.note.clone(),
    };
    let exchange_id = recorder
        .begin(record)
        .await
        .map_err(|e| RepeaterError::Record(e.to_string()))?;

    let exchange = async {
        let alpn = match request.protocol {
            RepeaterProtocol::Http1 => Alpn::Http1,
            RepeaterProtocol::Http2 => Alpn::H2OrHttp1,
        };
        let opened = egress
            .open_paced(policy, &prepared.destination, alpn, Pacing::Tool, cancel)
            .await
            .map_err(|e| describe(&e))?;
        let remote = (opened.connected.ip().to_string(), opened.upstream.clone());
        let result = match &prepared.h2 {
            None => send_h1(opened.stream, &prepared).await,
            Some(h2) => {
                if opened.protocol != Protocol::H2 {
                    return Err("the server did not offer HTTP/2 (ALPN chose HTTP/1.1)".to_owned());
                }
                send_h2(
                    opened.stream,
                    h2.clone(),
                    Bytes::from(prepared.body.clone()),
                )
                .await
            }
        };
        result.map(|r| (r, remote))
    };
    let outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => Err("the send was cancelled".to_owned()),
        outcome = tokio::time::timeout(deadline, exchange) => outcome.unwrap_or_else(|_| {
            Err(format!("no complete response within {} seconds", deadline.as_secs()))
        }),
    };
    let duration_ms = elapsed_ms(started);
    let recorded = match &outcome {
        Ok((got, remote)) => RecordedResponse {
            duration_ms: Some(duration_ms),
            remote_ip: Some(remote.0.clone()),
            upstream: remote.1.clone(),
            http_version: Some(got.received.http_version.clone()),
            status: Some(got.received.status),
            mime: mime_of(got.content_type.as_deref()),
            head: Some(got.head.clone()),
            body: got.body.clone(),
            ..RecordedResponse::default()
        },
        Err(reason) => RecordedResponse {
            duration_ms: Some(duration_ms),
            error: Some(reason.clone()),
            ..RecordedResponse::default()
        },
    };
    // The send happened; a failure to complete its record is not a reason to
    // hide the response from the operator.
    let _ = recorder.complete(exchange_id, recorded).await;
    Ok(Sent {
        exchange_id,
        duration_ms,
        response: outcome.map(|(got, _)| got.received),
    })
}

fn describe(error: &NetError) -> String {
    error.to_string()
}

struct Got {
    received: Received,
    head: Vec<u8>,
    content_type: Option<Vec<u8>>,
    body: Option<Body>,
}

async fn send_h1(
    mut stream: Box<dyn aegis_net::Stream>,
    prepared: &Prepared,
) -> Result<Got, String> {
    stream
        .write_all(&prepared.wire)
        .await
        .map_err(|e| format!("the request could not be sent ({e})"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("the request could not be sent ({e})"))?;
    let mut reader = HeadReader::new(stream);
    let mut interim = Vec::new();
    let head = loop {
        let head = reader
            .response_head(&Limits::default())
            .await
            .map_err(|e| format!("the server's response could not be read: {e}"))?;
        if (100..200).contains(&head.status) && head.status != 101 {
            interim.extend_from_slice(&head.raw);
            continue;
        }
        break head;
    };
    let framing = if head.status == 101 {
        Framing::Empty
    } else {
        response_framing(&head, &prepared.method)
            .map_err(|e| format!("the response framing is not valid: {e}"))?
    };
    let mut capture = BodyCapture::new(BODY_KEEP);
    let copied = copy_body(
        &mut reader,
        framing,
        None::<&mut tokio::io::Sink>,
        &mut capture,
        MAX_RESPONSE,
    )
    .await;
    if let Err(e) = copied {
        // Show what arrived; say why it stopped.
        if !matches!(e, ParseError::BodyTooLarge(_)) {
            return Err(format!("the response body could not be read: {e}"));
        }
    }
    let content_type = aegis_http::header_value(&head.headers, "content-type").map(<[u8]>::to_vec);
    let mut text = interim;
    text.extend_from_slice(&head.raw);
    text.extend_from_slice(&capture.data);
    let version = match head.version {
        aegis_http::Version::Http10 => "HTTP/1.0",
        aegis_http::Version::Http11 => "HTTP/1.1",
    };
    Ok(Got {
        received: Received {
            http_version: version.to_owned(),
            status: head.status,
            text,
            body_size: capture.size,
            body_truncated: capture.truncated,
        },
        head: head.raw.clone(),
        content_type,
        body: Body::from_capture(capture),
    })
}

async fn send_h2(
    stream: Box<dyn aegis_net::Stream>,
    request: http::Request<()>,
    body: Bytes,
) -> Result<Got, String> {
    let (sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(|e| format!("the HTTP/2 connection could not be set up ({e})"))?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let _abort = AbortOnDrop(driver);
    let mut sender = sender
        .ready()
        .await
        .map_err(|e| format!("the HTTP/2 connection ended ({e})"))?;
    let end = body.is_empty();
    let (response, mut upload) = sender
        .send_request(request, end)
        .map_err(|e| format!("the request could not be sent ({e})"))?;
    if !end {
        let mut data = body;
        while !data.is_empty() {
            upload.reserve_capacity(data.len());
            let capacity = match poll_fn(|cx| upload.poll_capacity(cx)).await {
                Some(Ok(n)) => n,
                Some(Err(e)) => return Err(format!("the request body could not be sent ({e})")),
                None => return Err("the stream closed while sending".to_owned()),
            };
            if capacity == 0 {
                continue;
            }
            let part = data.split_to(capacity.min(data.len()));
            upload
                .send_data(part, false)
                .map_err(|e| format!("the request body could not be sent ({e})"))?;
        }
        upload
            .send_data(Bytes::new(), true)
            .map_err(|e| format!("the request body could not be sent ({e})"))?;
    }
    let (parts, mut received) = response
        .await
        .map_err(|e| format!("the server's response could not be read ({e})"))?
        .into_parts();
    let mut data = Vec::new();
    let mut size = 0u64;
    let mut truncated = false;
    while let Some(chunk) = received.data().await {
        let chunk = chunk.map_err(|e| format!("the response body could not be read ({e})"))?;
        let _ = received.flow_control().release_capacity(chunk.len());
        size += chunk.len() as u64;
        let room = BODY_KEEP.saturating_sub(data.len());
        if chunk.len() > room {
            truncated = true;
        }
        data.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if size > MAX_RESPONSE {
            break;
        }
    }
    let head = edit::h2_response_text(&parts, &[]);
    let mut text = head.clone();
    text.extend_from_slice(&data);
    let content_type = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .map(|v| v.as_bytes().to_vec());
    Ok(Got {
        received: Received {
            http_version: "HTTP/2".to_owned(),
            status: parts.status.as_u16(),
            text,
            body_size: size,
            body_truncated: truncated,
        },
        head,
        content_type,
        body: (size > 0).then_some(Body {
            data,
            size,
            truncated,
        }),
    })
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h1_requests_go_out_as_written() {
        let typed = b"POST /x HTTP/1.1\nHost: a.test\nContent-Length: 3\nContent-Length:  3\n\nabc";
        let (wire, head) = raw_h1(typed, false).unwrap();
        assert_eq!(
            wire,
            b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\nContent-Length:  3\r\n\r\nabc"
        );
        assert_eq!(&wire[head..], b"abc");
        let (wire, _) = raw_h1(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nab\n", true).unwrap();
        assert_eq!(wire, b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nab\n");
        let (wire, _) = raw_h1(b"GET / HTTP/1.1\nHost: a", false).unwrap();
        assert_eq!(wire, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(raw_h1(b"GET http://a/ HTTP/1.1\n\n", false).is_err());
        assert!(raw_h1(b"GET / HTTP/2\n\n", false).is_err());
        assert!(raw_h1(b"GET / HTTP/1.1\nA: b\rc\n\n", false).is_err());
    }

    #[test]
    fn hosts_are_bracketed_when_needed() {
        assert_eq!(authority("::1", 8443), "[::1]:8443");
        assert_eq!(authority("a.test", 80), "a.test:80");
    }
}
