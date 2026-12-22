// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Text forms of messages for Intercept and Repeater, and the checks an
//! edited message must pass before it is sent. Edited text is parsed
//! leniently (a person typed it) and then checked strictly, exactly like a
//! message from the browser: it must still be addressed to the host the
//! connection was decided for (`docs/WP3_DESIGN.md` section 6).

use aegis_http::{
    Framing, Header, Limits, RequestHead, ResponseHead, TextMessage, header_value,
    parse_request_head, parse_response_head, parse_text_message, request_framing, response_framing,
};
use aegis_scope::Destination;

/// Hop-by-hop and connection headers that HTTP/2 forbids.
/// Headers HTTP/2 has no place for; they are left out of what is sent (the
/// host goes as `:authority`).
pub const H2_FORBIDDEN: [&str; 6] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "host",
];

/// True when `value` (a Host header or `:authority`) names the same host and
/// port as `origin`.
pub(crate) fn same_authority(value: &[u8], origin: &Destination) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    if value.is_empty() || value.contains(['/', '?', '#', '@', ' ']) {
        return false;
    }
    Destination::parse(&format!("{}://{value}/", origin.scheme().as_str()))
        .is_ok_and(|d| d.host() == origin.host() && d.port() == origin.port())
}

/// The request has exactly one Host header and it names `origin`.
pub(crate) fn host_matches(headers: &[Header], origin: &Destination) -> bool {
    let mut hosts = headers.iter().filter(|h| h.is("host"));
    match (hosts.next(), hosts.next()) {
        (Some(host), None) => same_authority(&host.value, origin),
        _ => false,
    }
}

fn is_chunked(headers: &[Header]) -> bool {
    header_value(headers, "transfer-encoding").is_some_and(|v| {
        v.rsplit(|&b| b == b',')
            .next()
            .is_some_and(|last| last.trim_ascii().eq_ignore_ascii_case(b"chunked"))
    })
}

fn chunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 16);
    if !body.is_empty() {
        out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// HTTP/1.1 bytes for an edited message. The text form shows a chunked body
/// decoded, so it is chunked again here as one chunk.
pub(crate) fn h1_wire(message: &TextMessage, update_length: bool) -> Vec<u8> {
    if is_chunked(&message.headers) {
        let mut out = TextMessage {
            body: Vec::new(),
            ..message.clone()
        }
        .to_http1(false);
        out.extend_from_slice(&chunk(&message.body));
        out
    } else {
        message.to_http1(update_length)
    }
}

fn body_fits(framing: Framing, body: &[u8], chunked_ok: bool) -> Result<(), String> {
    match framing {
        Framing::Empty if body.is_empty() => Ok(()),
        Framing::Empty => Err("this message cannot have a body".to_owned()),
        Framing::Length(n) if body.len() as u64 == n => Ok(()),
        Framing::Length(n) => Err(format!(
            "Content-Length is {n} but the body is {} bytes; tick \"Update Content-Length\"",
            body.len()
        )),
        Framing::Chunked if chunked_ok => Ok(()),
        Framing::Chunked => Err("the chunked body is malformed".to_owned()),
        Framing::UntilClose => Ok(()),
    }
}

/// The text shown for an HTTP/1.1 message: its head exactly, then the body
/// with any transfer coding removed.
pub(crate) fn h1_text(head_raw: &[u8], body: &[u8]) -> Vec<u8> {
    let mut text = head_raw.to_vec();
    text.extend_from_slice(body);
    text
}

/// Checks an edited HTTP/1.1 request for `origin` and returns its wire bytes.
pub(crate) fn h1_request(
    text: &[u8],
    update_length: bool,
    origin: &Destination,
) -> Result<Vec<u8>, String> {
    let message = parse_text_message(text).map_err(|e| e.to_string())?;
    let wire = h1_wire(&message, update_length);
    let (head, used) = parse_request_head(&wire, &Limits::default())
        .map_err(|e| e.to_string())?
        .ok_or("the request head is incomplete")?;
    check_request(&head, origin)?;
    let framing = request_framing(&head).map_err(|e| e.to_string())?;
    body_fits(framing, &wire[used..], true)?;
    Ok(wire)
}

pub(crate) fn check_request(head: &RequestHead, origin: &Destination) -> Result<(), String> {
    if head.method.eq_ignore_ascii_case("CONNECT") {
        return Err("CONNECT cannot be sent inside a connection".to_owned());
    }
    if !(head.target.starts_with('/') || head.target == "*") {
        return Err("the request target must start with /".to_owned());
    }
    if !host_matches(&head.headers, origin) {
        return Err(format!(
            "the Host header must name {}, the host this connection is for",
            origin.authority()
        ));
    }
    Ok(())
}

/// Checks an edited HTTP/1.1 response to a `method` request.
pub(crate) fn h1_response(
    text: &[u8],
    update_length: bool,
    method: &str,
) -> Result<Vec<u8>, String> {
    let message = parse_text_message(text).map_err(|e| e.to_string())?;
    // A response that never has a body states the length it would have had,
    // which is the server's to say (E-24).
    let no_body = method.eq_ignore_ascii_case("HEAD")
        || message
            .first_line_parts()
            .is_some_and(|(_, status, _)| matches!(status, b"204" | b"304"));
    let wire = h1_wire(&message, update_length && !no_body);
    let (head, used) = parse_response_head(&wire, &Limits::default())
        .map_err(|e| e.to_string())?
        .ok_or("the response head is incomplete")?;
    if head.status < 200 || head.status == 101 {
        return Err("only a final response can replace this one".to_owned());
    }
    let framing = response_framing(&head, method).map_err(|e| e.to_string())?;
    body_fits(framing, &wire[used..], true)?;
    Ok(wire)
}

/// A response head changed by match and replace while its body is passed on
/// as it comes. `None` when it no longer fits that body.
pub(crate) fn h1_response_head(
    text: &[u8],
    method: &str,
    framing: Framing,
) -> Option<ResponseHead> {
    let (head, used) = parse_response_head(text, &Limits::default()).ok()??;
    (used == text.len()
        && head.status >= 200
        && response_framing(&head, method).is_ok_and(|f| f == framing))
    .then_some(head)
}

/// [`h1_response_head`] for HTTP/2, where only the stated length has to stay.
pub(crate) fn h2_response_head(
    text: &[u8],
    was: &http::response::Parts,
) -> Option<http::response::Parts> {
    let message = parse_text_message(text).ok()?;
    let (parts, ()) = h2_response(&message, false).ok()?.into_parts();
    let length = |p: &http::response::Parts| p.headers.get(http::header::CONTENT_LENGTH).cloned();
    (length(&parts) == length(was)).then_some(parts)
}

/// An `Accept-Encoding` value without the codings Aegis cannot decode
/// (Zstandard and the dictionary ones), so the responses it records can be
/// read, searched and scanned (E-4). `None` when there is none in it.
pub(crate) fn readable_encodings(value: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(value).ok()?;
    let readable = |coding: &&str| {
        let name = coding.split(';').next().unwrap_or_default().trim();
        !["zstd", "dcz", "dcb"]
            .iter()
            .any(|c| name.eq_ignore_ascii_case(c))
    };
    let all: Vec<&str> = text.split(',').map(str::trim).collect();
    let kept: Vec<&str> = all.iter().copied().filter(readable).collect();
    if kept.len() == all.len() {
        return None;
    }
    Some(if kept.is_empty() {
        b"identity".to_vec()
    } else {
        kept.join(", ").into_bytes()
    })
}

/// `head` with [`readable_encodings`]; everything else stays byte for byte.
pub(crate) fn h1_readable(head: RequestHead) -> RequestHead {
    let offers = |h: &Header| h.is("accept-encoding") && readable_encodings(&h.value).is_some();
    if !head.headers.iter().any(offers) {
        return head;
    }
    let mut raw = Vec::with_capacity(head.raw.len());
    for line in head.raw.split_inclusive(|&b| b == b'\n') {
        let colon = line.iter().position(|&b| b == b':');
        let changed = colon
            .filter(|&at| line[..at].eq_ignore_ascii_case(b"accept-encoding"))
            .and_then(|at| Some((at, readable_encodings(line[at + 1..].trim_ascii())?)));
        match changed {
            Some((at, value)) => {
                raw.extend_from_slice(&line[..=at]);
                raw.push(b' ');
                raw.extend_from_slice(&value);
                raw.extend_from_slice(b"\r\n");
            }
            None => raw.extend_from_slice(line),
        }
    }
    match parse_request_head(&raw, &Limits::default()) {
        Ok(Some((changed, _))) => changed,
        _ => head,
    }
}

/// The media types that arrive bit by bit for as long as the page is open.
/// Reading one whole before passing it on would pass on nothing (E-10).
pub(crate) fn is_live(mime: Option<&str>) -> bool {
    mime.is_some_and(|m| {
        matches!(m, "text/event-stream" | "multipart/x-mixed-replace")
            || m.starts_with("application/grpc")
    })
}

/// The note on a response that response interception let pass.
pub(crate) const LIVE: &str = "a live stream: passed on as it arrived, not held in Intercept";

/// The text form of an HTTP/2 request: the pseudo-headers as a request line
/// and a `host` line, then the headers and the body.
pub(crate) fn h2_request_text(
    parts: &http::request::Parts,
    authority: &str,
    body: &[u8],
) -> Vec<u8> {
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let mut text = format!("{} {path} HTTP/2\r\nhost: {authority}\r\n", parts.method).into_bytes();
    push_headers(&mut text, &parts.headers);
    text.extend_from_slice(b"\r\n");
    text.extend_from_slice(body);
    text
}

pub(crate) fn h2_response_text(parts: &http::response::Parts, body: &[u8]) -> Vec<u8> {
    let mut text = format!("HTTP/2 {}\r\n", parts.status.as_u16()).into_bytes();
    push_headers(&mut text, &parts.headers);
    text.extend_from_slice(b"\r\n");
    text.extend_from_slice(body);
    text
}

/// The head part of a text form, for history.
pub(crate) fn head_of(text: &[u8]) -> &[u8] {
    text.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(text, |at| &text[..at + 4])
}

fn push_headers(text: &mut Vec<u8>, headers: &http::HeaderMap) {
    for (name, value) in headers {
        text.extend_from_slice(name.as_str().as_bytes());
        text.extend_from_slice(b": ");
        text.extend_from_slice(value.as_bytes());
        text.extend_from_slice(b"\r\n");
    }
}

fn header_map(headers: &[Header], update_length: Option<usize>) -> Result<http::HeaderMap, String> {
    let mut map = http::HeaderMap::new();
    for header in headers {
        let name = http::HeaderName::from_bytes(&header.name)
            .map_err(|_| "a header name is not valid in HTTP/2".to_owned())?;
        if H2_FORBIDDEN.contains(&name.as_str()) {
            continue;
        }
        if name == http::header::TE && !header.value.eq_ignore_ascii_case(b"trailers") {
            return Err("HTTP/2 allows TE only as \"trailers\"".to_owned());
        }
        if name == http::header::CONTENT_LENGTH && update_length.is_some() {
            continue;
        }
        let value = http::HeaderValue::from_bytes(&header.value)
            .map_err(|_| format!("the value of {name} is not valid"))?;
        map.append(name, value);
    }
    if let Some(size) = update_length
        && (size > 0 || headers.iter().any(|h| h.is("content-length")))
    {
        map.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from(size));
    }
    Ok(map)
}

/// An HTTP/2 request from its text form. The `host` line becomes
/// `:authority`; without one, `default_authority` is used.
pub(crate) fn h2_request(
    message: &TextMessage,
    scheme: &str,
    default_authority: &str,
    update_length: bool,
) -> Result<http::Request<()>, String> {
    let (method, path, version) = message
        .first_line_parts()
        .ok_or("the first line must be: METHOD /path HTTP/2")?;
    if version != b"HTTP/2" {
        return Err("the first line must end in HTTP/2".to_owned());
    }
    let method =
        http::Method::from_bytes(method).map_err(|_| "the method is not valid".to_owned())?;
    if method == http::Method::CONNECT {
        return Err("CONNECT cannot be sent inside a connection".to_owned());
    }
    let path = std::str::from_utf8(path).map_err(|_| "the path is not valid".to_owned())?;
    if !path.starts_with('/') {
        return Err("the path must start with /".to_owned());
    }
    let authority = match header_value(&message.headers, "host") {
        Some(value) => {
            std::str::from_utf8(value).map_err(|_| "the host is not valid".to_owned())?
        }
        None => default_authority,
    };
    let uri: http::Uri = format!("{scheme}://{authority}{path}")
        .parse()
        .map_err(|_| "the host or path is not valid".to_owned())?;
    let mut request = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(http::Version::HTTP_2)
        .body(())
        .map_err(|e| e.to_string())?;
    *request.headers_mut() = header_map(
        &message.headers,
        update_length.then_some(message.body.len()),
    )?;
    Ok(request)
}

pub(crate) fn h2_response(
    message: &TextMessage,
    update_length: bool,
) -> Result<http::Response<()>, String> {
    let (version, status, _) = message
        .first_line_parts()
        .or_else(|| {
            // "HTTP/2 200" has no reason phrase.
            let mut parts = message.first_line.splitn(2, |&b| b == b' ');
            Some((parts.next()?, parts.next()?, &[][..]))
        })
        .ok_or("the first line must be: HTTP/2 STATUS")?;
    if version != b"HTTP/2" {
        return Err("the first line must start with HTTP/2".to_owned());
    }
    let status =
        http::StatusCode::from_bytes(status).map_err(|_| "the status is not valid".to_owned())?;
    if status.is_informational() {
        return Err("only a final response can replace this one".to_owned());
    }
    let mut response = http::Response::builder()
        .status(status)
        .version(http::Version::HTTP_2)
        .body(())
        .map_err(|e| e.to_string())?;
    *response.headers_mut() = header_map(
        &message.headers,
        update_length.then_some(message.body.len()),
    )?;
    Ok(response)
}

/// Checks edited HTTP/2 request text for `origin`. Returns the text as it
/// will be sent (Content-Length updated when asked).
pub(crate) fn h2_request_check(
    text: &[u8],
    update_length: bool,
    origin: &Destination,
) -> Result<Vec<u8>, String> {
    let message = parse_text_message(text).map_err(|e| e.to_string())?;
    let request = h2_request(
        &message,
        origin.scheme().as_str(),
        &origin.authority(),
        update_length,
    )?;
    let authority = request
        .uri()
        .authority()
        .map(|a| a.as_str())
        .unwrap_or_default()
        .to_owned();
    if !same_authority(authority.as_bytes(), origin) {
        return Err(format!(
            "the host must be {}, the host this connection is for",
            origin.authority()
        ));
    }
    let (parts, ()) = request.into_parts();
    Ok(h2_request_text(&parts, &authority, &message.body))
}

/// Checks edited HTTP/2 response text; returns it as it will be sent.
/// With `no_body` (an answer to HEAD, for example) the length stays as it is.
pub(crate) fn h2_response_check(
    text: &[u8],
    update_length: bool,
    no_body: bool,
) -> Result<Vec<u8>, String> {
    let message = parse_text_message(text).map_err(|e| e.to_string())?;
    let update_length = update_length && !(no_body && message.body.is_empty());
    let (parts, ()) = h2_response(&message, update_length)?.into_parts();
    Ok(h2_response_text(&parts, &message.body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Destination {
        Destination::parse("https://a.test/").unwrap()
    }

    #[test]
    fn edits_must_keep_the_host() {
        let ok = h1_request(b"POST /x HTTP/1.1\nHost: a.test\n\nabc", true, &origin()).unwrap();
        assert_eq!(
            ok,
            b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nabc"
        );
        assert!(h1_request(b"GET / HTTP/1.1\nHost: a.test:443\n\n", false, &origin()).is_ok());
        for bad in [
            &b"GET / HTTP/1.1\nHost: b.test\n\n"[..],
            b"GET / HTTP/1.1\nHost: a.test:8443\n\n",
            b"GET / HTTP/1.1\n\n",
            b"GET / HTTP/1.1\nHost: a.test\nHost: a.test\n\n",
            b"GET http://b.test/ HTTP/1.1\nHost: a.test\n\n",
            b"CONNECT a.test:443 HTTP/1.1\nHost: a.test\n\n",
        ] {
            assert!(h1_request(bad, false, &origin()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn length_must_match_unless_updated_and_chunked_is_rechunked() {
        let err = h1_request(
            b"POST / HTTP/1.1\nHost: a.test\nContent-Length: 1\n\nabc",
            false,
            &origin(),
        );
        assert!(err.unwrap_err().contains("Content-Length is 1"));
        let wire = h1_request(
            b"POST / HTTP/1.1\nHost: a.test\nTransfer-Encoding: chunked\n\nhello",
            true,
            &origin(),
        )
        .unwrap();
        assert!(wire.ends_with(b"\r\n\r\n5\r\nhello\r\n0\r\n\r\n"));
        let resp = h1_response(b"HTTP/1.1 200 OK\nContent-Length: 2\n\nhi", false, "GET").unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        assert!(h1_response(b"HTTP/1.1 100 Continue\n\n", false, "GET").is_err());
    }

    #[test]
    fn h2_text_round_trips_and_keeps_the_authority() {
        let message = parse_text_message(
            b"POST /p?q=1 HTTP/2\nhost: a.test\nx-a: 1\ncontent-length: 9\n\nab",
        )
        .unwrap();
        let request = h2_request(&message, "https", "a.test", true).unwrap();
        assert_eq!(request.uri(), "https://a.test/p?q=1");
        assert_eq!(request.headers()["content-length"], "2");
        assert!(request.headers().get("host").is_none());
        assert!(h2_request_check(b"GET / HTTP/2\nhost: b.test\n\n", false, &origin()).is_err());
        assert_eq!(
            h2_request_check(b"POST / HTTP/2\ncontent-length: 1\n\nabc", true, &origin()).unwrap(),
            b"POST / HTTP/2\r\nhost: a.test\r\ncontent-length: 3\r\n\r\nabc"
        );
        let response =
            h2_response(&parse_text_message(b"HTTP/2 404\nx: y\n\n").unwrap(), false).unwrap();
        assert_eq!(response.status(), 404);
    }
}
