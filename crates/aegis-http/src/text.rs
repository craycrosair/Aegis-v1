// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The editable text form of a message: what Intercept and Repeater show and
//! take back. Unlike the proxy path this parse is lenient about line endings,
//! because people type into it; what it produces is still checked strictly
//! before it is sent.

use crate::head::{Header, is_token};

/// A message as edited: its first line, headers and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextMessage {
    pub first_line: Vec<u8>,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TextParseError {
    #[error("the message is empty")]
    Empty,
    #[error("header line {0} has no colon")]
    NoColon(usize),
    #[error("header line {0} has a name that is not a token")]
    BadName(usize),
    #[error("header line {0} contains a control character")]
    Control(usize),
    #[error("the first line contains a control character")]
    FirstLine,
}

fn split_line(input: &[u8]) -> (&[u8], &[u8]) {
    match input.iter().position(|&b| b == b'\n') {
        Some(at) => {
            let line = &input[..at];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            (line, &input[at + 1..])
        }
        None => (input, &[]),
    }
}

/// Parses a message typed or edited by a person. Lines may end in LF or
/// CRLF; the body is everything after the first empty line, kept as is.
pub fn parse_text_message(input: &[u8]) -> Result<TextMessage, TextParseError> {
    let (first_line, mut rest) = split_line(input);
    if first_line.trim_ascii().is_empty() {
        return Err(TextParseError::Empty);
    }
    if first_line
        .iter()
        .any(|&b| b < 0x20 && b != b'\t' || b == 0x7f)
    {
        return Err(TextParseError::FirstLine);
    }
    let mut headers = Vec::new();
    let mut number = 1;
    while !rest.is_empty() {
        let (line, after) = split_line(rest);
        rest = after;
        if line.is_empty() {
            break;
        }
        number += 1;
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(TextParseError::NoColon(number))?;
        let name = &line[..colon];
        if !is_token(name) {
            return Err(TextParseError::BadName(number));
        }
        let value = line[colon + 1..].trim_ascii();
        if value.iter().any(|&b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(TextParseError::Control(number));
        }
        headers.push(Header {
            name: name.to_vec(),
            value: value.to_vec(),
        });
    }
    Ok(TextMessage {
        first_line: first_line.to_vec(),
        headers,
        body: rest.to_vec(),
    })
}

impl TextMessage {
    /// The HTTP/1.1 bytes of this message with CRLF line endings. With
    /// `update_length`, an existing Content-Length is set to the body's size
    /// (one is added when the body is not empty and there is no
    /// Transfer-Encoding).
    #[must_use]
    pub fn to_http1(&self, update_length: bool) -> Vec<u8> {
        let mut headers = self.headers.clone();
        if update_length {
            let size = self.body.len().to_string().into_bytes();
            let chunked = headers.iter().any(|h| h.is("transfer-encoding"));
            let mut found = false;
            for header in headers.iter_mut().filter(|h| h.is("content-length")) {
                header.value.clone_from(&size);
                found = true;
            }
            if !found && !chunked && !self.body.is_empty() {
                headers.push(Header {
                    name: b"Content-Length".to_vec(),
                    value: size,
                });
            }
        }
        let mut out = self.first_line.clone();
        out.extend_from_slice(b"\r\n");
        for header in &headers {
            out.extend_from_slice(&header.name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(&header.value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }

    /// The first line split on spaces into exactly three parts, for a
    /// request line (`method target version`) or status line.
    #[must_use]
    pub fn first_line_parts(&self) -> Option<(&[u8], &[u8], &[u8])> {
        let mut parts = self.first_line.splitn(3, |&b| b == b' ');
        let a = parts.next()?;
        let b = parts.next()?;
        let c = parts.next()?;
        (!a.is_empty() && !b.is_empty()).then_some((a, b, c))
    }
}

/// Text for showing bytes to a person: valid UTF-8 is kept, invalid bytes
/// become `\xNN`, and control characters (other than tab, CR and LF) and
/// bidirectional overrides become visible escapes, so a message cannot hide
/// or reorder what is on screen.
#[must_use]
pub fn escape_for_display(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\t' | '\r' | '\n' => out.push(c),
                c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
                '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                    out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
                }
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient_line_endings_and_body_kept_exactly() {
        let msg =
            parse_text_message(b"POST /a HTTP/1.1\nHost: x\r\nX-A:  1 \n\nbody\nline").unwrap();
        assert_eq!(msg.first_line, b"POST /a HTTP/1.1");
        assert_eq!(msg.headers.len(), 2);
        assert_eq!(msg.headers[1].value, b"1");
        assert_eq!(msg.body, b"body\nline");
        assert_eq!(msg.first_line_parts().unwrap().0, b"POST");
    }

    #[test]
    fn to_http1_updates_length() {
        let msg = parse_text_message(b"POST / HTTP/1.1\nContent-Length: 1\n\nabcd").unwrap();
        assert_eq!(
            msg.to_http1(true),
            b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nabcd"
        );
        assert_eq!(
            msg.to_http1(false),
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nabcd"
        );
        let msg = parse_text_message(b"POST / HTTP/1.1\nHost: h\n\nab").unwrap();
        assert!(msg.to_http1(true).ends_with(b"Content-Length: 2\r\n\r\nab"));
    }

    #[test]
    fn bad_headers_are_refused() {
        assert_eq!(parse_text_message(b""), Err(TextParseError::Empty));
        assert_eq!(
            parse_text_message(b"GET / HTTP/1.1\nnocolon\n\n"),
            Err(TextParseError::NoColon(2))
        );
        assert_eq!(
            parse_text_message(b"GET / HTTP/1.1\nBad Name: x\n\n"),
            Err(TextParseError::BadName(2))
        );
        assert_eq!(
            parse_text_message(b"GET / HTTP/1.1\nA: \x01\n\n"),
            Err(TextParseError::Control(2))
        );
    }

    #[test]
    fn display_escapes_controls_bidi_and_invalid_bytes() {
        assert_eq!(escape_for_display(b"a\x1bb\xffc\n"), "a\\u{1b}b\\xffc\n");
        assert_eq!(escape_for_display("x\u{202e}y".as_bytes()), "x\\u{202e}y");
    }
}
