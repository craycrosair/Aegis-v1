// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::head::{HeadReader, Header, ParseError, RequestHead, ResponseHead};

/// How a body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Empty,
    Length(u64),
    Chunked,
    /// Until the server closes the connection (responses only).
    UntilClose,
}

fn content_length(headers: &[Header]) -> Result<Option<u64>, ParseError> {
    let mut found: Option<u64> = None;
    for header in headers.iter().filter(|h| h.is("content-length")) {
        let value = &header.value;
        if value.is_empty() || value.len() > 19 || !value.iter().all(u8::is_ascii_digit) {
            return Err(ParseError::ContentLength);
        }
        let n = value
            .iter()
            .fold(0u64, |n, &d| n * 10 + u64::from(d - b'0'));
        match found {
            Some(previous) if previous != n => return Err(ParseError::ContentLength),
            // Identical repeats are refused too: the proxy path is strict.
            Some(_) => return Err(ParseError::ContentLength),
            None => found = Some(n),
        }
    }
    Ok(found)
}

/// `Some(true)` if the final transfer coding is chunked, `Some(false)` if
/// there are codings and the last is not, `None` if there is no
/// Transfer-Encoding header.
fn chunked(headers: &[Header]) -> Result<Option<bool>, ParseError> {
    let mut codings: Vec<Vec<u8>> = Vec::new();
    for header in headers.iter().filter(|h| h.is("transfer-encoding")) {
        for coding in header.value.split(|&b| b == b',') {
            let coding = coding.trim_ascii();
            if coding.is_empty() {
                return Err(ParseError::TransferEncoding);
            }
            codings.push(coding.to_ascii_lowercase());
        }
    }
    if codings.is_empty() {
        return Ok(None);
    }
    let chunked_at: Vec<usize> = codings
        .iter()
        .enumerate()
        .filter(|(_, c)| c.as_slice() == b"chunked")
        .map(|(i, _)| i)
        .collect();
    match chunked_at.as_slice() {
        [] => Ok(Some(false)),
        [only] if *only == codings.len() - 1 => Ok(Some(true)),
        // Chunked twice, or not last.
        _ => Err(ParseError::TransferEncoding),
    }
}

/// The body framing of a request. Strict: Content-Length with
/// Transfer-Encoding, repeated lengths, and any final coding other than
/// chunked are refused.
pub fn request_framing(head: &RequestHead) -> Result<Framing, ParseError> {
    let length = content_length(&head.headers)?;
    match (chunked(&head.headers)?, length) {
        (Some(_), Some(_)) => Err(ParseError::LengthAndChunked),
        (Some(true), None) => Ok(Framing::Chunked),
        (Some(false), None) => Err(ParseError::TransferEncoding),
        (None, Some(0) | None) => Ok(Framing::Empty),
        (None, Some(n)) => Ok(Framing::Length(n)),
    }
}

/// The body framing of a response to `method`.
pub fn response_framing(head: &ResponseHead, method: &str) -> Result<Framing, ParseError> {
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&head.status)
        || head.status == 204
        || head.status == 304
    {
        return Ok(Framing::Empty);
    }
    let length = content_length(&head.headers)?;
    match (chunked(&head.headers)?, length) {
        (Some(_), Some(_)) => Err(ParseError::LengthAndChunked),
        (Some(true), None) => Ok(Framing::Chunked),
        (Some(false), None) | (None, None) => Ok(Framing::UntilClose),
        (None, Some(0)) => Ok(Framing::Empty),
        (None, Some(n)) => Ok(Framing::Length(n)),
    }
}

/// The decoded body (transfer coding removed, content coding kept) as far as
/// `keep` allows, its full size, and optionally the exact bytes received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BodyCapture {
    pub data: Vec<u8>,
    pub size: u64,
    pub truncated: bool,
    /// The exact bytes as received, chunk framing included, when asked for.
    pub raw: Option<Vec<u8>>,
    keep: usize,
}

impl BodyCapture {
    /// Keeps up to `keep` decoded bytes.
    #[must_use]
    pub fn new(keep: usize) -> Self {
        Self {
            keep,
            ..Self::default()
        }
    }

    /// Also keeps every raw byte (for a request that may be held and edited).
    #[must_use]
    pub fn with_raw(mut self) -> Self {
        self.raw = Some(Vec::new());
        self
    }

    /// Adds decoded bytes.
    pub fn push(&mut self, bytes: &[u8]) {
        self.size += bytes.len() as u64;
        let room = self.keep.saturating_sub(self.data.len());
        if bytes.len() > room {
            self.truncated = true;
        }
        self.data.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }
}

async fn emit<W: AsyncWrite + Unpin>(
    out: &mut Option<&mut W>,
    capture: &mut BodyCapture,
    raw: &[u8],
) -> Result<(), ParseError> {
    if let Some(keep) = capture.raw.as_mut() {
        keep.extend_from_slice(raw);
    }
    if let Some(out) = out.as_mut() {
        out.write_all(raw).await?;
    }
    Ok(())
}

/// Copies one body from `reader` to `out` (if any) exactly as received, while
/// `capture` keeps the decoded bytes. Fails past `max_body` decoded bytes.
pub async fn copy_body<R, W>(
    reader: &mut HeadReader<R>,
    framing: Framing,
    mut out: Option<&mut W>,
    capture: &mut BodyCapture,
    max_body: u64,
) -> Result<(), ParseError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        Framing::Empty => Ok(()),
        Framing::Length(n) => {
            if n > max_body {
                return Err(ParseError::BodyTooLarge(max_body));
            }
            let mut left = n;
            while left > 0 {
                if reader.buffered().is_empty() && !reader.fill().await? {
                    return Err(ParseError::Truncated);
                }
                let take = usize::try_from(left)
                    .unwrap_or(usize::MAX)
                    .min(reader.buffered().len());
                let bytes = reader.take(take);
                capture.push(&bytes);
                emit(&mut out, capture, &bytes).await?;
                left -= bytes.len() as u64;
            }
            Ok(())
        }
        Framing::UntilClose => loop {
            if reader.buffered().is_empty() && !reader.fill().await? {
                return Ok(());
            }
            let bytes = reader.take(reader.buffered().len());
            capture.push(&bytes);
            if capture.size > max_body {
                return Err(ParseError::BodyTooLarge(max_body));
            }
            emit(&mut out, capture, &bytes).await?;
        },
        Framing::Chunked => copy_chunked(reader, out, capture, max_body).await,
    }
}

/// A line ending in CRLF from the buffer, at most `max` bytes.
async fn line<R: AsyncRead + Unpin>(
    reader: &mut HeadReader<R>,
    max: usize,
) -> Result<Vec<u8>, ParseError> {
    loop {
        if let Some(at) = reader.buffered().iter().position(|&b| b == b'\n') {
            if at == 0 || reader.buffered()[at - 1] != b'\r' {
                return Err(ParseError::BareLineFeed);
            }
            return Ok(reader.take(at + 1));
        }
        if reader.buffered().len() > max {
            return Err(ParseError::Chunk);
        }
        if !reader.fill().await? {
            return Err(ParseError::Truncated);
        }
    }
}

async fn copy_chunked<R, W>(
    reader: &mut HeadReader<R>,
    mut out: Option<&mut W>,
    capture: &mut BodyCapture,
    max_body: u64,
) -> Result<(), ParseError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    const MAX_LINE: usize = 4096;
    loop {
        let size_line = line(reader, MAX_LINE).await?;
        emit(&mut out, capture, &size_line).await?;
        let text = &size_line[..size_line.len() - 2];
        let digits = text
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii_end();
        if digits.is_empty() || digits.len() > 15 || !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(ParseError::Chunk);
        }
        let size = digits.iter().fold(0u64, |n, &d| {
            n * 16 + u64::from(char::from(d).to_digit(16).unwrap_or(0))
        });
        if size == 0 {
            // Trailers, then the empty line.
            loop {
                let trailer = line(reader, MAX_LINE).await?;
                emit(&mut out, capture, &trailer).await?;
                if trailer.len() == 2 {
                    return Ok(());
                }
            }
        }
        if capture.size + size > max_body {
            return Err(ParseError::BodyTooLarge(max_body));
        }
        let mut left = size;
        while left > 0 {
            if reader.buffered().is_empty() && !reader.fill().await? {
                return Err(ParseError::Truncated);
            }
            let take = usize::try_from(left)
                .unwrap_or(usize::MAX)
                .min(reader.buffered().len());
            let bytes = reader.take(take);
            capture.push(&bytes);
            emit(&mut out, capture, &bytes).await?;
            left -= bytes.len() as u64;
        }
        let end = line(reader, MAX_LINE).await?;
        if end != b"\r\n" {
            return Err(ParseError::Chunk);
        }
        emit(&mut out, capture, &end).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::head::{Limits, parse_request_head, parse_response_head};

    fn req(raw: &[u8]) -> RequestHead {
        parse_request_head(raw, &Limits::default())
            .unwrap()
            .unwrap()
            .0
    }

    #[test]
    fn request_framing_is_strict() {
        assert_eq!(
            request_framing(&req(b"GET / HTTP/1.1\r\n\r\n")),
            Ok(Framing::Empty)
        );
        assert_eq!(
            request_framing(&req(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n")),
            Ok(Framing::Length(5))
        );
        assert_eq!(
            request_framing(&req(
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
            )),
            Ok(Framing::Chunked)
        );
        for bad in [
            &b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(
                request_framing(&req(bad)).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn response_framing_follows_the_method_and_status() {
        let head = |raw: &[u8]| {
            parse_response_head(raw, &Limits::default())
                .unwrap()
                .unwrap()
                .0
        };
        let ok = head(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n");
        assert_eq!(response_framing(&ok, "GET"), Ok(Framing::Length(3)));
        assert_eq!(response_framing(&ok, "HEAD"), Ok(Framing::Empty));
        let close = head(b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(response_framing(&close, "GET"), Ok(Framing::UntilClose));
        let none = head(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n");
        assert_eq!(response_framing(&none, "GET"), Ok(Framing::Empty));
    }

    #[tokio::test]
    async fn chunked_bodies_are_copied_exactly_and_captured_decoded() {
        let wire = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        let mut reader = HeadReader::new(&wire[..]);
        let mut out = Vec::new();
        let mut capture = BodyCapture::new(1024).with_raw();
        copy_body(
            &mut reader,
            Framing::Chunked,
            Some(&mut out),
            &mut capture,
            1 << 20,
        )
        .await
        .unwrap();
        assert_eq!(out, &wire[..wire.len() - 4]);
        assert_eq!(capture.raw.as_deref(), Some(&wire[..wire.len() - 4]));
        assert_eq!(capture.data, b"Wikipedia");
        assert_eq!(capture.size, 9);
        assert_eq!(reader.buffered(), b"NEXT");
    }

    #[tokio::test]
    async fn bad_chunks_and_oversized_bodies_fail() {
        for wire in [
            &b"zz\r\nab\r\n0\r\n\r\n"[..],
            b"2\r\nabX\r\n0\r\n\r\n",
            b"2\nab\r\n0\r\n\r\n",
        ] {
            let mut reader = HeadReader::new(wire);
            let mut capture = BodyCapture::new(16);
            let result = copy_body(
                &mut reader,
                Framing::Chunked,
                None::<&mut Vec<u8>>,
                &mut capture,
                1 << 20,
            )
            .await;
            assert!(result.is_err());
        }
        let mut reader = HeadReader::new(&b"0123456789"[..]);
        let mut capture = BodyCapture::new(4);
        assert_eq!(
            copy_body(
                &mut reader,
                Framing::Length(10),
                None::<&mut Vec<u8>>,
                &mut capture,
                5
            )
            .await,
            Err(ParseError::BodyTooLarge(5))
        );
    }

    #[tokio::test]
    async fn capture_is_truncated_at_its_limit_but_copy_is_complete() {
        let mut reader = HeadReader::new(&b"0123456789"[..]);
        let mut out = Vec::new();
        let mut capture = BodyCapture::new(4);
        copy_body(
            &mut reader,
            Framing::Length(10),
            Some(&mut out),
            &mut capture,
            100,
        )
        .await
        .unwrap();
        assert_eq!(out, b"0123456789");
        assert_eq!(capture.data, b"0123");
        assert!(capture.truncated);
        assert_eq!(capture.size, 10);
    }
}
