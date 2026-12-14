// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use tokio::io::{AsyncRead, AsyncReadExt};

/// Hard caps on what one message may use (SR-06).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Request line or status line plus every header line.
    pub max_head_bytes: usize,
    pub max_headers: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_head_bytes: 64 * 1024,
            max_headers: 128,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("the message head is larger than {0} bytes")]
    HeadTooLarge(usize),
    #[error("the message has more than {0} headers")]
    TooManyHeaders(usize),
    #[error("a line ends in a bare line feed")]
    BareLineFeed,
    #[error("a header uses obsolete line folding")]
    LineFolding,
    #[error("the request line is malformed")]
    RequestLine,
    #[error("the status line is malformed")]
    StatusLine,
    #[error("the HTTP version is not supported")]
    Version,
    #[error("a header line is malformed")]
    HeaderLine,
    #[error("the message has conflicting or invalid Content-Length headers")]
    ContentLength,
    #[error("the message has both Content-Length and Transfer-Encoding")]
    LengthAndChunked,
    #[error("the transfer coding is not supported")]
    TransferEncoding,
    #[error("a chunk is malformed")]
    Chunk,
    #[error("the body is larger than {0} bytes")]
    BodyTooLarge(u64),
    #[error("the connection closed before the message ended")]
    Truncated,
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for ParseError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind().to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

impl Version {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }

    fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        match bytes {
            b"HTTP/1.1" => Ok(Self::Http11),
            b"HTTP/1.0" => Ok(Self::Http10),
            _ => Err(ParseError::Version),
        }
    }
}

/// One header as written: name and value bytes, value without surrounding
/// spaces. The name keeps its case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Header {
    #[must_use]
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }
}

/// The first value of a header, case-insensitively.
#[must_use]
pub fn header_value<'a>(headers: &'a [Header], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|h| h.is(name))
        .map(|h| h.value.as_slice())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    pub version: Version,
    pub headers: Vec<Header>,
    /// Exactly the bytes received, request line to the blank line inclusive.
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub version: Version,
    pub status: u16,
    pub reason: Vec<u8>,
    pub headers: Vec<Header>,
    pub raw: Vec<u8>,
}

/// RFC 9110 `tchar`.
#[must_use]
pub fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Splits a complete head into lines, refusing bare LF. Returns `None` if the
/// head is not complete yet.
fn head_end(buf: &[u8]) -> Result<Option<usize>, ParseError> {
    let mut start = 0;
    while let Some(offset) = buf[start..].iter().position(|&b| b == b'\n') {
        let at = start + offset;
        if at == 0 || buf[at - 1] != b'\r' {
            return Err(ParseError::BareLineFeed);
        }
        if at - start == 1 {
            // An empty line: the head ends here.
            return Ok(Some(at + 1));
        }
        start = at + 1;
    }
    Ok(None)
}

fn lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    // Every line ends in CRLF (checked by `head_end`); the last is empty.
    head.split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

fn parse_headers<'a>(
    lines: impl Iterator<Item = &'a [u8]>,
    limits: &Limits,
) -> Result<Vec<Header>, ParseError> {
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(ParseError::LineFolding);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(ParseError::HeaderLine)?;
        let name = &line[..colon];
        if !is_token(name) {
            return Err(ParseError::HeaderLine);
        }
        let value = line[colon + 1..].trim_ascii();
        if value.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(ParseError::HeaderLine);
        }
        if headers.len() == limits.max_headers {
            return Err(ParseError::TooManyHeaders(limits.max_headers));
        }
        headers.push(Header {
            name: name.to_vec(),
            value: value.to_vec(),
        });
    }
    Ok(headers)
}

/// Parses a request head from the start of `buf`. `Ok(None)` means more bytes
/// are needed; the second value is the head's length.
pub fn parse_request_head(
    buf: &[u8],
    limits: &Limits,
) -> Result<Option<(RequestHead, usize)>, ParseError> {
    let Some(end) = head_end(buf)? else {
        if buf.len() > limits.max_head_bytes {
            return Err(ParseError::HeadTooLarge(limits.max_head_bytes));
        }
        return Ok(None);
    };
    if end > limits.max_head_bytes {
        return Err(ParseError::HeadTooLarge(limits.max_head_bytes));
    }
    let raw = &buf[..end];
    let mut lines = lines(raw);
    let first = lines.next().ok_or(ParseError::RequestLine)?;
    let mut parts = first.split(|&b| b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ParseError::RequestLine);
    };
    if !is_token(method) || target.is_empty() || target.iter().any(|&b| b <= b' ' || b == 0x7f) {
        return Err(ParseError::RequestLine);
    }
    let version = Version::parse(version)?;
    let headers = parse_headers(lines, limits)?;
    Ok(Some((
        RequestHead {
            method: String::from_utf8_lossy(method).into_owned(),
            target: String::from_utf8_lossy(target).into_owned(),
            version,
            headers,
            raw: raw.to_vec(),
        },
        end,
    )))
}

/// Parses a response head from the start of `buf`, as `parse_request_head`.
pub fn parse_response_head(
    buf: &[u8],
    limits: &Limits,
) -> Result<Option<(ResponseHead, usize)>, ParseError> {
    let Some(end) = head_end(buf)? else {
        if buf.len() > limits.max_head_bytes {
            return Err(ParseError::HeadTooLarge(limits.max_head_bytes));
        }
        return Ok(None);
    };
    if end > limits.max_head_bytes {
        return Err(ParseError::HeadTooLarge(limits.max_head_bytes));
    }
    let raw = &buf[..end];
    let mut lines = lines(raw);
    let first = lines.next().ok_or(ParseError::StatusLine)?;
    let mut parts = first.splitn(3, |&b| b == b' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err(ParseError::StatusLine);
    };
    let reason = parts.next().unwrap_or_default();
    let version = Version::parse(version)?;
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return Err(ParseError::StatusLine);
    }
    let status = code.iter().fold(0u16, |n, &d| n * 10 + u16::from(d - b'0'));
    if status < 100 {
        return Err(ParseError::StatusLine);
    }
    let headers = parse_headers(lines, limits)?;
    Ok(Some((
        ResponseHead {
            version,
            status,
            reason: reason.to_vec(),
            headers,
            raw: raw.to_vec(),
        },
        end,
    )))
}

/// A buffered reader that hands out exact message bytes. Bytes read past the
/// end of a head stay buffered for the body or the next message.
#[derive(Debug)]
pub struct HeadReader<R> {
    inner: R,
    buffered: Vec<u8>,
}

impl<R: AsyncRead + Unpin> HeadReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buffered: Vec::new(),
        }
    }

    /// Reads at least one more byte. `Ok(false)` at end of stream.
    pub async fn fill(&mut self) -> Result<bool, ParseError> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.inner.read(&mut chunk).await?;
        self.buffered.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    #[must_use]
    pub fn buffered(&self) -> &[u8] {
        &self.buffered
    }

    /// Removes and returns the first `n` buffered bytes.
    pub fn take(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.buffered.len());
        self.buffered.drain(..n).collect()
    }

    /// The next request head, or `None` if the stream ended cleanly before one
    /// began.
    pub async fn request_head(
        &mut self,
        limits: &Limits,
    ) -> Result<Option<RequestHead>, ParseError> {
        loop {
            if let Some((head, used)) = parse_request_head(&self.buffered, limits)? {
                self.take(used);
                return Ok(Some(head));
            }
            if !self.fill().await? {
                return if self.buffered.is_empty() {
                    Ok(None)
                } else {
                    Err(ParseError::Truncated)
                };
            }
        }
    }

    pub async fn response_head(&mut self, limits: &Limits) -> Result<ResponseHead, ParseError> {
        loop {
            if let Some((head, used)) = parse_response_head(&self.buffered, limits)? {
                self.take(used);
                return Ok(head);
            }
            if !self.fill().await? {
                return Err(ParseError::Truncated);
            }
        }
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// The stream and whatever was read ahead of the caller.
    pub fn into_parts(self) -> (R, Vec<u8>) {
        (self.inner, self.buffered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(bytes: &[u8]) -> Result<Option<(RequestHead, usize)>, ParseError> {
        parse_request_head(bytes, &Limits::default())
    }

    #[test]
    fn a_request_keeps_its_exact_bytes_and_header_case() {
        let raw = b"POST /a?b=1 HTTP/1.1\r\nHoST: x.test\r\nX-Y:  z \r\n\r\nbody";
        let (head, used) = request(raw).unwrap().unwrap();
        assert_eq!(used, raw.len() - 4);
        assert_eq!(head.raw, &raw[..used]);
        assert_eq!(head.method, "POST");
        assert_eq!(head.target, "/a?b=1");
        assert_eq!(head.headers[0].name, b"HoST");
        assert_eq!(head.headers[1].value, b"z");
    }

    #[test]
    fn an_incomplete_head_asks_for_more() {
        assert_eq!(request(b"GET / HTTP/1.1\r\nHost: a\r\n").unwrap(), None);
    }

    #[test]
    fn smuggling_shapes_are_refused() {
        assert_eq!(
            request(b"GET / HTTP/1.1\nHost: a\r\n\r\n"),
            Err(ParseError::BareLineFeed)
        );
        assert_eq!(
            request(b"GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n"),
            Err(ParseError::LineFolding)
        );
        assert_eq!(
            request(b"GET / HTTP/1.1\r\nHost : a\r\n\r\n"),
            Err(ParseError::HeaderLine)
        );
        assert_eq!(
            request(b"GET  / HTTP/1.1\r\n\r\n"),
            Err(ParseError::RequestLine)
        );
        assert_eq!(request(b"GET / HTTP/2.0\r\n\r\n"), Err(ParseError::Version));
    }

    #[test]
    fn limits_hold() {
        let limits = Limits {
            max_head_bytes: 32,
            max_headers: 1,
        };
        let big = [b'a'; 64];
        assert_eq!(
            parse_request_head(&big, &limits),
            Err(ParseError::HeadTooLarge(32))
        );
        assert_eq!(
            parse_request_head(
                b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n",
                &Limits {
                    max_head_bytes: 1024,
                    max_headers: 1
                }
            ),
            Err(ParseError::TooManyHeaders(1))
        );
    }

    #[test]
    fn responses_parse() {
        let raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let (head, used) = parse_response_head(raw, &Limits::default())
            .unwrap()
            .unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(head.status, 404);
        assert_eq!(head.reason, b"Not Found");
        let (head, _) = parse_response_head(b"HTTP/1.1 204\r\n\r\n", &Limits::default())
            .unwrap()
            .unwrap();
        assert_eq!(head.status, 204);
        assert!(parse_response_head(b"HTTP/1.1 20x OK\r\n\r\n", &Limits::default()).is_err());
    }

    proptest::proptest! {
        #[test]
        fn parsing_arbitrary_bytes_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
            let _ = parse_request_head(&bytes, &Limits::default());
            let _ = parse_response_head(&bytes, &Limits::default());
        }
    }
}
