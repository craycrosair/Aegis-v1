// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Reading just enough of an HTTP request to record a callback, and the fixed
//! replies the server sends back. The server never acts on a request; it only
//! notes that one arrived and for which host.

/// The head of a captured HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    /// The `Host` header value, lower-cased, without any port.
    pub host: Option<String>,
    /// The raw request head as text, for the operator to read.
    pub raw: String,
}

/// Parses the request line and headers from the bytes read so far, stopping at
/// the blank line. Returns `None` when no complete request line is present.
pub fn parse_head(bytes: &[u8]) -> Option<RequestHead> {
    let text = String::from_utf8_lossy(bytes);
    let head = text.split("\r\n\r\n").next().unwrap_or(&text);
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    if method.is_empty() || target.is_empty() {
        return None;
    }
    let host = lines
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("host")
                .then(|| value.trim().to_ascii_lowercase())
        })
        .map(|h| h.split(':').next().unwrap_or(&h).to_string());
    Some(RequestHead {
        method,
        target,
        host,
        raw: head.to_string(),
    })
}

/// The fixed reply the callback listeners send: a short 200 so a client that
/// waits for a response is not left hanging. It carries no useful content.
pub fn ok_response() -> &'static [u8] {
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
}

/// A 401 reply for the polling API when the secret is missing or wrong.
pub fn unauthorized_response() -> &'static [u8] {
    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
}

/// A 404 reply for the polling API on any path but the interactions path.
pub fn not_found_response() -> &'static [u8] {
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
}

/// A 200 reply carrying a page: its MAC on the first line, the JSON after.
pub fn page_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A 200 reply carrying a JSON body, for the polling API.
pub fn json_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_method_target_and_host() {
        let req = b"GET /ping HTTP/1.1\r\nHost: Abc.oob.example:8080\r\nAccept: */*\r\n\r\n";
        let head = parse_head(req).unwrap();
        assert_eq!(head.method, "GET");
        assert_eq!(head.target, "/ping");
        assert_eq!(head.host.as_deref(), Some("abc.oob.example"));
        assert!(head.raw.contains("Accept: */*"));
    }

    #[test]
    fn a_request_without_a_host_header_still_parses() {
        let head = parse_head(b"POST /x HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(head.method, "POST");
        assert_eq!(head.host, None);
    }

    #[test]
    fn an_empty_buffer_is_rejected() {
        assert!(parse_head(b"").is_none());
    }
}
