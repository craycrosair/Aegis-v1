// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Active scan checks. Unlike the passive checks, these send crafted requests
//! and read the answer, so the caller runs them through the scope gate and
//! records each send. This module only builds the probes and reads the
//! results; it does no I/O.
//!
//! The checks are conservative and high-signal: a unique marker to spot input
//! reflected into HTML without encoding, a single quote to spot a database
//! error, and a known origin in redirect parameters to spot an open redirect.
//! Each probe carries a per-point unique id so a reflection cannot be confused
//! with text the page already held.

use crate::reflect::{self, Place, Risk};
use aegis_model::{
    ScanConfidence, ScanInsertionPoints, ScanPoint, ScanPointKind, ScanSeverity, ScanTier,
};

/// Most query parameters one request is probed at, so a request with a huge
/// query does not expand without bound.
pub const MAX_INSERTION_POINTS: usize = 30;

/// Parameter names that commonly carry a redirect target.
const REDIRECT_NAMES: &[&str] = &[
    "url",
    "uri",
    "next",
    "redirect",
    "redirect_uri",
    "redir",
    "return",
    "returnurl",
    "return_url",
    "dest",
    "destination",
    "continue",
    "callback",
    "forward",
    "go",
    "target",
];

/// The harmless origin an open-redirect probe tries to send the response to.
/// It is on a reserved example domain, so following it reaches nothing.
const REDIRECT_PROBE: &str = "https://aegis-redirect.example/";
const REDIRECT_HOST: &str = "aegis-redirect.example";

/// Whether an answer without a `Location` shows that it read an open-redirect
/// probe's address and did not go there: the address stands in the page's
/// text, and in no header, link, script or other place that could still act
/// on it.
#[must_use]
pub fn redirect_probe_refused(response_head: &[u8], html: &[u8]) -> bool {
    let head = String::from_utf8_lossy(response_head).to_ascii_lowercase();
    let html = String::from_utf8_lossy(html).to_ascii_lowercase();
    !head.contains(REDIRECT_HOST) && crate::reflect::only_in_text(&html, REDIRECT_HOST)
}

/// Two primes whose product is distinctive enough that seeing it next to the
/// probe marker is a strong sign the value was evaluated, not just reflected.
/// Template engines and shell arithmetic use different products so a hit tells
/// server-side template injection apart from command injection.
const SSTI_A: u32 = 73;
const SSTI_B: u32 = 137; // 73 * 137 = 10001
const CMDI_A: u32 = 91;
const CMDI_B: u32 = 101; // 91 * 101 = 9191

/// A traversal payload that climbs well past any web root to a readable file,
/// percent-encoded on the way out like every other value.
const TRAVERSAL_UNIX: &str = "../../../../../../../../etc/passwd";

/// The thorough tier's traversal for Windows hosts, and the marker that tells
/// the check which file to look for.
const TRAVERSAL_WINDOWS: &str = "..\\..\\..\\..\\..\\..\\..\\..\\windows\\win.ini";
const WIN_INI: &str = "win.ini";

/// The thorough tier's further database-error payloads: a trailing
/// backslash (escapes the closing quote in MySQL-style strings) and a quote
/// that also closes a bracket.
const SQL_THOROUGH: &[&str] = &["aegis\\", "aegis')"];

/// Database error signatures, matched case-insensitively against the body.
const SQL_ERRORS: &[&str] = &[
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query()",
    "sqlstate",
    "sqlite3::",
    "sqlite error",
    "org.hibernate",
    "odbc sql server driver",
    "ora-01756",
    "ora-00933",
    "mysql_fetch",
    "psql: error",
    "npgsql.",
];

/// Every active check, for listing what the scanner can raise.
#[cfg(test)]
pub(crate) const ALL_CHECKS: &[Check] = &[
    Check::ReflectedHtml,
    Check::SqlError,
    Check::OpenRedirect,
    Check::Ssti,
    Check::PathTraversal,
    Check::CommandInjection,
    Check::HeaderInjection,
    Check::OobSsrf,
    Check::OobCommand,
];

/// The kind of active check a probe belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    ReflectedHtml,
    SqlError,
    OpenRedirect,
    Ssti,
    PathTraversal,
    CommandInjection,
    HeaderInjection,
    /// A URL to a Collaborator payload host: a callback means the server
    /// fetched or looked up a URL it was given (blind SSRF).
    OobSsrf,
    /// A shell lookup of a Collaborator payload host: a callback means the
    /// value reached a shell (blind command injection).
    OobCommand,
}

impl Check {
    pub fn kind(self) -> &'static str {
        match self {
            Check::ReflectedHtml => "reflected-input",
            Check::SqlError => "sql-error",
            Check::OpenRedirect => "open-redirect",
            Check::Ssti => "template-injection",
            Check::PathTraversal => "path-traversal",
            Check::CommandInjection => "command-injection",
            Check::HeaderInjection => "header-injection",
            Check::OobSsrf => "ssrf-oob",
            Check::OobCommand => "command-injection-oob",
        }
    }
}

/// Where in the request a point lives. Query and form-body values are both
/// name/value parameters; the others are the C2 insertion points (0.12.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    Query,
    Body,
    /// A request header's value.
    Header,
    /// One cookie's value in the `Cookie` header.
    Cookie,
    /// A string value in a JSON body, named by its path (`$.user.name`).
    Json,
    /// One segment of the URL path, named by its position from 1.
    PathSegment,
    /// A field of a `multipart/form-data` body (not a file).
    Multipart,
    /// A number in a JSON body, named by its path; a payload replaces it as a
    /// JSON string.
    JsonNumber,
    /// Element text or an attribute value in an XML body, named by its path
    /// (`/order/item/@id`).
    Xml,
}

/// One input in a request, with the byte range of its raw value so a probe
/// can replace just that span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point {
    pub name: String,
    pub location: Where,
    value_start: usize,
    value_end: usize,
}

impl Point {
    /// The point as the store keys an issue: parameters (query or body) are
    /// one kind, since most frameworks read them through one lookup.
    #[must_use]
    pub fn scan_point(&self) -> ScanPoint {
        let kind = match self.location {
            Where::Query | Where::Body | Where::Multipart => ScanPointKind::Param,
            Where::Header => ScanPointKind::Header,
            Where::Cookie => ScanPointKind::Cookie,
            Where::Json | Where::JsonNumber => ScanPointKind::Json,
            Where::PathSegment => ScanPointKind::PathSegment,
            Where::Xml => ScanPointKind::Xml,
        };
        ScanPoint {
            kind,
            name: self.name.clone(),
        }
    }

    /// How a finding names the point: the parameter name alone, as before,
    /// or the kind of input and its name.
    #[must_use]
    pub fn label(&self) -> String {
        match self.location {
            Where::Query | Where::Body | Where::Multipart => self.name.clone(),
            Where::Header => format!("header {}", self.name),
            Where::Cookie => format!("cookie {}", self.name),
            Where::Json | Where::JsonNumber => format!("JSON value {}", self.name),
            Where::PathSegment => format!("path segment {}", self.name),
            Where::Xml => format!("XML value {}", self.name),
        }
    }
}

/// A request to send and how to read its answer.
#[derive(Debug, Clone)]
pub struct Probe {
    pub check: Check,
    /// The point as findings name it ([`Point::label`]).
    pub point: String,
    /// The point as the store keys an issue.
    pub target: ScanPoint,
    /// The request bytes to send.
    pub request: Vec<u8>,
    /// The unique marker a reflection check looks for, when it has one.
    pub marker: String,
}

/// What a check concluded about one response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub severity: ScanSeverity,
    pub confidence: ScanConfidence,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    pub evidence: Option<String>,
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// The byte range of the request target (the second word of the request line).
fn target_span(request: &[u8]) -> Option<(usize, usize)> {
    let line_end = request.iter().position(|&b| b == b'\r' || b == b'\n')?;
    let line = &request[..line_end];
    let first_sp = line.iter().position(|&b| b == b' ')?;
    let rest = &line[first_sp + 1..];
    let second_sp = rest.iter().position(|&b| b == b' ')?;
    Some((first_sp + 1, first_sp + 1 + second_sp))
}

/// The byte offset where the head ends and the body begins, if there is a body.
fn body_start(request: &[u8]) -> Option<usize> {
    request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| request.windows(2).position(|w| w == b"\n\n").map(|i| i + 2))
        .filter(|&at| at < request.len())
}

/// Reads a header value from the request head, matched case-insensitively.
fn request_header<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    head.split(|&b| b == b'\n').skip(1).find_map(|line| {
        let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// Parses `name=value&name=value` pairs inside a slice that begins at byte
/// `base` of the request, appending a point for each value's byte range and
/// stopping at the overall point cap.
fn parse_pairs(base: usize, slice: &[u8], location: Where, points: &mut Vec<Point>) {
    let mut i = 0usize;
    for pair in slice.split(|&b| b == b'&') {
        let pair_len = pair.len();
        if !pair.is_empty()
            && let Some(eq) = pair.iter().position(|&b| b == b'=')
        {
            points.push(Point {
                name: String::from_utf8_lossy(&pair[..eq]).into_owned(),
                location,
                value_start: base + i + eq + 1,
                value_end: base + i + pair_len,
            });
        }
        i += pair_len + 1; // step past the '&'
        if points.len() >= MAX_INSERTION_POINTS {
            break;
        }
    }
}

/// Headers that frame, route or authorise the connection, never used as an
/// insertion point: a payload there could change where or how the request
/// goes rather than what the application reads. `Cookie` has its own points.
const NOT_HEADER_POINTS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "cookie",
];

/// The insertion points of a request: every query parameter, and — for a
/// form-urlencoded body — every body parameter too, each with the byte range
/// of its value.
pub fn insertion_points(request: &[u8]) -> Vec<Point> {
    insertion_points_for(request, &ScanInsertionPoints::default())
}

/// The insertion points of a request that `which` chooses, at most
/// [`MAX_INSERTION_POINTS`]: parameters first, then JSON values, cookies,
/// headers and path segments.
pub fn insertion_points_for(request: &[u8], which: &ScanInsertionPoints) -> Vec<Point> {
    let mut points = Vec::new();
    let head_end = body_start(request).unwrap_or(request.len());
    let head = &request[..head_end];
    // A body sent in chunks carries each chunk's size: a payload of another
    // length would leave the sizes wrong and the request malformed, so such a
    // body offers no points at all, whatever its type.
    let body_start = |request: &[u8]| {
        if is_chunked(head) {
            None
        } else {
            body_start(request)
        }
    };
    if which.params {
        if let Some((start, end)) = target_span(request)
            && let Some(q) = request[start..end].iter().position(|&b| b == b'?')
        {
            let query_start = start + q + 1;
            parse_pairs(
                query_start,
                &request[query_start..end],
                Where::Query,
                &mut points,
            );
        }
        if points.len() < MAX_INSERTION_POINTS
            && let Some(bs) = body_start(request)
            && request_header(head, "content-type").is_some_and(|v| {
                v.to_ascii_lowercase()
                    .contains("application/x-www-form-urlencoded")
            })
        {
            parse_pairs(bs, &request[bs..], Where::Body, &mut points);
        }
        if points.len() < MAX_INSERTION_POINTS
            && let Some(bs) = body_start(request)
            && let Some(boundary) =
                request_header(head, "content-type").and_then(multipart_boundary)
        {
            multipart_points(bs, &request[bs..], &boundary, &mut points);
        }
    }
    if which.json
        && points.len() < MAX_INSERTION_POINTS
        && let Some(bs) = body_start(request)
        && request_header(head, "content-type").is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("application/json") || v.contains("+json")
        })
    {
        json_points(bs, &request[bs..], &mut points);
    }
    if which.xml
        && points.len() < MAX_INSERTION_POINTS
        && let Some(bs) = body_start(request)
        && request_header(head, "content-type").is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("/xml") || v.contains("+xml")
        })
    {
        xml_points(bs, &request[bs..], &mut points);
    }
    if which.cookies {
        for (line_start, line) in head_lines(head) {
            if points.len() >= MAX_INSERTION_POINTS {
                break;
            }
            let Some((name, value_at)) = header_value_at(line) else {
                continue;
            };
            if !name.eq_ignore_ascii_case("cookie") {
                continue;
            }
            let value_start = line_start + value_at;
            let value = &request[value_start..line_start + line.len()];
            let mut i = 0usize;
            for pair in value.split(|&b| b == b';') {
                let len = pair.len();
                let lead = pair.iter().take_while(|b| **b == b' ').count();
                if let Some(eq) = pair.iter().position(|&b| b == b'=') {
                    let name = String::from_utf8_lossy(&pair[lead..eq]).into_owned();
                    let end = pair.len() - pair.iter().rev().take_while(|b| **b == b' ').count();
                    if !name.is_empty() && eq < end {
                        points.push(Point {
                            name,
                            location: Where::Cookie,
                            value_start: value_start + i + eq + 1,
                            value_end: value_start + i + end,
                        });
                    }
                }
                i += len + 1;
                if points.len() >= MAX_INSERTION_POINTS {
                    break;
                }
            }
        }
    }
    if which.headers {
        for (line_start, line) in head_lines(head) {
            if points.len() >= MAX_INSERTION_POINTS {
                break;
            }
            let Some((name, value_at)) = header_value_at(line) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if NOT_HEADER_POINTS.contains(&lower.as_str()) || name.starts_with(':') {
                continue;
            }
            points.push(Point {
                name: name.to_owned(),
                location: Where::Header,
                value_start: line_start + value_at,
                value_end: line_start + line.len(),
            });
        }
    }
    if which.path_segments
        && let Some((start, end)) = target_span(request)
        && request.get(start) == Some(&b'/')
    {
        // Origin-form targets only: an absolute-form target's authority is
        // never a point.
        let path_end = request[start..end]
            .iter()
            .position(|&b| b == b'?' || b == b'#')
            .map_or(end, |p| start + p);
        let mut at = start + 1;
        let mut n = 0usize;
        for segment in request[start + 1..path_end].split(|&b| b == b'/') {
            if !segment.is_empty() && points.len() < MAX_INSERTION_POINTS {
                n += 1;
                points.push(Point {
                    name: n.to_string(),
                    location: Where::PathSegment,
                    value_start: at,
                    value_end: at + segment.len(),
                });
            } else if !segment.is_empty() {
                break;
            }
            at += segment.len() + 1;
        }
    }
    points.truncate(MAX_INSERTION_POINTS);
    points
}

/// The header lines of a head (the start line skipped), each with the byte
/// offset it starts at and without its line ending.
fn head_lines(head: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    for (i, raw) in head.split(|&b| b == b'\n').enumerate() {
        let len = raw.len();
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if i > 0 && !line.is_empty() {
            out.push((at, line));
        }
        at += len + 1;
    }
    out
}

/// A header line's name and the offset of its value (after the colon and
/// any spaces), when the line is a header with a non-empty value.
fn header_value_at(line: &[u8]) -> Option<(&str, usize)> {
    let colon = line.iter().position(|&b| b == b':')?;
    let name = std::str::from_utf8(&line[..colon]).ok()?.trim();
    let lead = line[colon + 1..]
        .iter()
        .take_while(|b| **b == b' ' || **b == b'\t')
        .count();
    let at = colon + 1 + lead;
    (!name.is_empty() && at < line.len()).then_some((name, at))
}

/// Appends a point for each string value in a JSON body that begins at byte
/// `base` of the request, named by its path. Anything that is not well-formed
/// JSON gives no points.
fn json_points(base: usize, body: &[u8], points: &mut Vec<Point>) {
    let mut found = Vec::new();
    let mut walk = JsonWalk {
        bytes: body,
        at: 0,
        found: &mut found,
    };
    walk.skip_ws();
    if walk.value("$", 0).is_none() {
        return;
    }
    walk.skip_ws();
    if walk.at != body.len() {
        return;
    }
    for (path, start, end, number) in found {
        if points.len() >= MAX_INSERTION_POINTS {
            break;
        }
        points.push(Point {
            name: path,
            location: if number {
                Where::JsonNumber
            } else {
                Where::Json
            },
            value_start: base + start,
            value_end: base + end,
        });
    }
}

/// A small JSON reader that records where each string value's characters
/// lie (between its quotes) and the path that leads to it.
struct JsonWalk<'a, 'b> {
    bytes: &'a [u8],
    at: usize,
    /// Path, value span and whether the value is a number (a string's span
    /// is between its quotes).
    found: &'b mut Vec<(String, usize, usize, bool)>,
}

/// Deepest nesting read; deeper bodies give no points.
const MAX_JSON_DEPTH: usize = 32;

impl JsonWalk<'_, '_> {
    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.at += 1;
        }
    }

    fn eat(&mut self, b: u8) -> Option<()> {
        (self.bytes.get(self.at) == Some(&b)).then(|| self.at += 1)
    }

    /// A string's content span, after its opening quote.
    fn string(&mut self) -> Option<(usize, usize)> {
        self.eat(b'"')?;
        let start = self.at;
        loop {
            match *self.bytes.get(self.at)? {
                b'"' => {
                    let end = self.at;
                    self.at += 1;
                    return Some((start, end));
                }
                b'\\' => self.at += 2,
                c if c < 0x20 => return None,
                _ => self.at += 1,
            }
        }
    }

    fn value(&mut self, path: &str, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        match *self.bytes.get(self.at)? {
            b'"' => {
                let (start, end) = self.string()?;
                self.found.push((path.to_owned(), start, end, false));
                Some(())
            }
            b'{' => {
                self.at += 1;
                self.skip_ws();
                if self.eat(b'}').is_some() {
                    return Some(());
                }
                loop {
                    self.skip_ws();
                    let (ks, ke) = self.string()?;
                    let key = String::from_utf8_lossy(&self.bytes[ks..ke]).into_owned();
                    self.skip_ws();
                    self.eat(b':')?;
                    self.skip_ws();
                    self.value(&format!("{path}.{key}"), depth + 1)?;
                    self.skip_ws();
                    if self.eat(b',').is_none() {
                        return self.eat(b'}');
                    }
                }
            }
            b'[' => {
                self.at += 1;
                self.skip_ws();
                if self.eat(b']').is_some() {
                    return Some(());
                }
                let mut i = 0usize;
                loop {
                    self.skip_ws();
                    self.value(&format!("{path}[{i}]"), depth + 1)?;
                    i += 1;
                    self.skip_ws();
                    if self.eat(b',').is_none() {
                        return self.eat(b']');
                    }
                }
            }
            _ => {
                // A number, true, false or null: read to the next delimiter.
                // Numbers are points (a payload replaces one as a string);
                // true, false and null are not.
                let start = self.at;
                while self
                    .bytes
                    .get(self.at)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
                {
                    self.at += 1;
                }
                let token = &self.bytes[start..self.at];
                let numeric = token.iter().any(u8::is_ascii_digit)
                    && token.iter().all(|b| {
                        b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E')
                    });
                match token {
                    b"" => None,
                    b"true" | b"false" | b"null" => Some(()),
                    _ if numeric => {
                        self.found.push((path.to_owned(), start, self.at, true));
                        Some(())
                    }
                    _ => None,
                }
            }
        }
    }
}

/// True when the request's body is sent with a transfer coding (chunked):
/// any `Transfer-Encoding` other than `identity`.
fn is_chunked(head: &[u8]) -> bool {
    head_lines(head).into_iter().any(|(_, line)| {
        header_value_at(line).is_some_and(|(name, at)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && !String::from_utf8_lossy(&line[at..])
                    .trim()
                    .eq_ignore_ascii_case("identity")
        })
    })
}

/// The parameters of a `Content-Disposition` value, each name lower-cased,
/// with quoted values unquoted (a `;` inside quotes is part of the value).
fn disposition_params(value: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = value;
    // Skip the disposition type (form-data).
    match rest.find(';') {
        Some(at) => rest = &rest[at + 1..],
        None => return out,
    }
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return out;
        }
        let Some(eq) = rest.find('=') else {
            return out;
        };
        let name = rest[..eq].trim().to_ascii_lowercase();
        rest = rest[eq + 1..].trim_start();
        let mut value = String::new();
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut chars = quoted.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, next)) = chars.next() {
                            value.push(next);
                        }
                    }
                    '"' => {
                        end = Some(i + 1);
                        break;
                    }
                    c => value.push(c),
                }
            }
            let Some(end) = end else {
                return out;
            };
            rest = &quoted[end..];
            rest = rest.trim_start();
            rest = rest.strip_prefix(';').unwrap_or(rest);
        } else {
            let end = rest.find(';').unwrap_or(rest.len());
            value.push_str(rest[..end].trim());
            rest = rest.get(end + 1..).unwrap_or("");
        }
        out.push((name, value));
    }
}

/// The boundary of a `multipart/form-data` content type, if it is one.
fn multipart_boundary(content_type: &str) -> Option<String> {
    if !content_type
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        return None;
    }
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"').to_owned())
            .filter(|b| !b.is_empty() && b.len() <= 200)
    })
}

/// Appends a point for each form field of a multipart body that begins at
/// byte `base` of the request. File parts (with a `filename`) are left
/// alone. A body that does not follow its boundary gives no further points.
fn multipart_points(base: usize, body: &[u8], boundary: &str, points: &mut Vec<Point>) {
    let delimiter = format!("--{boundary}");
    let d = delimiter.as_bytes();
    // A delimiter counts only at the start of a line, as a server reads it;
    // the same characters inside a value are part of the value.
    let find = |from: usize| {
        let mut from = from;
        loop {
            let p = body
                .get(from..)
                .and_then(|rest| rest.windows(d.len()).position(|w| w == d))
                .map(|p| from + p)?;
            if p == 0 || (p >= 2 && &body[p - 2..p] == b"\r\n") {
                return Some(p);
            }
            from = p + 1;
        }
    };
    let Some(mut at) = find(0) else {
        return;
    };
    while points.len() < MAX_INSERTION_POINTS {
        let after = at + d.len();
        if body.get(after..after + 2) == Some(b"--") {
            return;
        }
        // The part starts after the delimiter's line break.
        let Some(part_start) = body
            .get(after..)
            .and_then(|r| r.windows(2).position(|w| w == b"\r\n"))
            .map(|p| after + p + 2)
        else {
            return;
        };
        let Some(next) = find(part_start) else {
            return;
        };
        // The part's value ends at the line break before the next delimiter.
        let part_end = next.saturating_sub(2).max(part_start);
        let part = &body[part_start..part_end];
        if let Some(blank) = part.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&part[..blank]);
            let disposition = headers.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-disposition")
                    .then(|| v.to_owned())
            });
            if let Some(disposition) = disposition {
                let params = disposition_params(&disposition);
                // A part with any file name (plain or RFC 5987 `filename*`)
                // is an upload: its bytes are never a point.
                let file = params
                    .iter()
                    .any(|(k, _)| k == "filename" || k == "filename*");
                let name = params
                    .iter()
                    .find(|(k, v)| k == "name" && !v.is_empty())
                    .map(|(_, v)| v.clone());
                if !file && let Some(name) = name {
                    points.push(Point {
                        name,
                        location: Where::Multipart,
                        value_start: base + part_start + blank + 4,
                        value_end: base + part_end,
                    });
                }
            }
        }
        at = next;
    }
}

/// Deepest XML nesting read; deeper bodies give no points.
const MAX_XML_DEPTH: usize = 32;

/// Appends a point for each element text and attribute value of an XML body
/// that begins at byte `base`, named by its path. A body with a document
/// type declaration gives no points: entity definitions can change what a
/// value means, and Aegis does not resolve them. A body that is not
/// well-nested gives none either.
fn xml_points(base: usize, body: &[u8], points: &mut Vec<Point>) {
    let Ok(text) = std::str::from_utf8(body) else {
        return;
    };
    if text.to_ascii_lowercase().contains("<!doctype") {
        return;
    }
    let mut stack: Vec<String> = Vec::new();
    let mut found: Vec<(String, usize, usize)> = Vec::new();
    let mut at = 0usize;
    while at < text.len() {
        let rest = &text[at..];
        if !rest.starts_with('<') {
            // Text up to the next tag, trimmed; a point inside an element.
            let end = rest.find('<').map_or(text.len(), |p| at + p);
            let run = &text[at..end];
            let lead = run.len() - run.trim_start().len();
            let trimmed = run.trim();
            if !trimmed.is_empty() && !stack.is_empty() {
                found.push((
                    format!("/{}", stack.join("/")),
                    at + lead,
                    at + lead + trimmed.len(),
                ));
            }
            at = end;
            continue;
        }
        let past = |close: &str| rest.find(close).map(|p| at + p + close.len());
        if rest.starts_with("<?") {
            let Some(next) = past("?>") else { return };
            at = next;
        } else if rest.starts_with("<!--") {
            let Some(next) = past("-->") else { return };
            at = next;
        } else if rest.starts_with("<![CDATA[") {
            let Some(next) = past("]]>") else { return };
            at = next;
        } else if rest.starts_with("<!") {
            // Any other declaration (an entity or element declaration outside
            // a document type) is not ordinary content: no points.
            return;
        } else if rest.starts_with("</") {
            let Some(next) = past(">") else { return };
            let name = rest[2..next - at - 1].trim();
            if stack.pop().as_deref() != Some(name) {
                return;
            }
            at = next;
        } else {
            // A start tag: its name, then attributes written name="value".
            let Some(close) = rest.find('>') else { return };
            let inner = &rest[1..close];
            let self_closing = inner.ends_with('/');
            let tag = inner.strip_suffix('/').unwrap_or(inner);
            let name_len = tag.find(char::is_whitespace).unwrap_or(tag.len());
            let name = &tag[..name_len];
            if name.is_empty() || stack.len() >= MAX_XML_DEPTH {
                return;
            }
            let mut path = format!("/{}", stack.join("/"));
            if !stack.is_empty() {
                path.push('/');
            }
            path.push_str(name);
            let mut i = name_len;
            while let Some(eq) = tag[i..].find('=') {
                let attr = tag[i..i + eq].trim();
                let after_eq = i + eq + 1;
                let Some(q) = tag[after_eq..]
                    .find(|c: char| !c.is_whitespace())
                    .map(|p| after_eq + p)
                else {
                    return;
                };
                let quote = tag.as_bytes()[q];
                if quote != b'"' && quote != b'\'' {
                    return;
                }
                let Some(end) = tag[q + 1..].find(char::from(quote)).map(|p| q + 1 + p) else {
                    return;
                };
                // A namespace declaration names a namespace, not a value the
                // application reads: changing it only breaks the document.
                let namespace = attr == "xmlns" || attr.starts_with("xmlns:");
                if !attr.is_empty() && !namespace {
                    // The tag text starts one byte after `at`, past the '<'.
                    found.push((format!("{path}/@{attr}"), at + 1 + q + 1, at + 1 + end));
                }
                i = end + 1;
            }
            if !self_closing {
                stack.push(name.to_owned());
            }
            at += close + 1;
        }
    }
    if !stack.is_empty() {
        return;
    }
    for (path, start, end) in found {
        if points.len() >= MAX_INSERTION_POINTS {
            break;
        }
        points.push(Point {
            name: path,
            location: Where::Xml,
            value_start: base + start,
            value_end: base + end,
        });
    }
}

/// Text or an attribute value for `raw` in XML: the five special characters
/// as entities and control characters as character references, so the
/// document stays well-formed.
fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 => out.push_str(&format!("&#x{:x};", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// A multipart field value for `raw`: as written, since a part may hold any
/// bytes, except that line breaks are percent-encoded so no payload can
/// start a line that reads as a boundary.
fn multipart_safe(raw: &str) -> String {
    raw.replace('\r', "%0D").replace('\n', "%0A")
}

/// A JSON string's content for `raw`: quotes, backslashes and control
/// characters escaped, so the body stays well-formed JSON.
fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for c in raw.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// A header value for `raw`: as written, except bytes that would end or
/// corrupt the header line, percent-encoded.
fn header_safe(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b < 0x20 || b == 0x7f {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Replaces a point's value with `raw`, encoded for where the point is.
fn place(request: &[u8], point: &Point, raw: &str) -> Vec<u8> {
    let value = match point.location {
        Where::Query | Where::Body | Where::Cookie | Where::PathSegment => percent_encode(raw),
        Where::Header => header_safe(raw),
        Where::Json => json_escape(raw),
        Where::JsonNumber => format!("\"{}\"", json_escape(raw)),
        Where::Xml => xml_escape(raw),
        Where::Multipart => multipart_safe(raw),
    };
    let mut out = Vec::with_capacity(request.len() + value.len());
    out.extend_from_slice(&request[..point.value_start]);
    out.extend_from_slice(value.as_bytes());
    out.extend_from_slice(&request[point.value_end..]);
    out
}

/// The out-of-band checks, and the value each places for a payload host.
/// Nothing in the response decides these; a callback to the host does.
#[must_use]
pub fn oob_values(host: &str) -> [(Check, String); 2] {
    // The command payload never writes the host literally: only a shell
    // joins the token's two halves, so a filter, log pipeline or link
    // scanner that resolves names it finds cannot produce the lookup.
    let (token, domain) = host.split_once('.').unwrap_or((host, ""));
    let half = token
        .char_indices()
        .nth(token.chars().count() / 2)
        .map_or(token.len(), |(i, _)| i);
    let (front, back) = token.split_at(half);
    [
        (Check::OobSsrf, format!("http://{host}/")),
        // Inside $( ) the lookup runs wherever the value is substituted into
        // an unquoted shell command, and its output is discarded.
        (
            Check::OobCommand,
            format!("$(nslookup {front}$(echo {back}).{domain})"),
        ),
    ]
}

/// A copy of `request` with `point`'s value replaced by `raw`, percent-encoded.
#[must_use]
pub fn with_value(request: &[u8], point: &Point, raw: &str) -> Vec<u8> {
    place(request, point, raw)
}

/// Builds the probes for one request. `seq` makes each reflection marker unique
/// across the whole run.
pub fn probes(request: &[u8], seq: &mut u64) -> Vec<Probe> {
    probes_at(request, &insertion_points(request), ScanTier::Normal, seq)
}

/// Checks a light scan keeps: those read from how the value comes back,
/// with one request each and nothing evaluated on the server.
const LIGHT_CHECKS: &[Check] = &[
    Check::ReflectedHtml,
    Check::SqlError,
    Check::OpenRedirect,
    Check::HeaderInjection,
];

/// Builds the probes for the given points of one request, as many as the
/// tier asks for.
pub fn probes_at(request: &[u8], points: &[Point], tier: ScanTier, seq: &mut u64) -> Vec<Probe> {
    let mut out = probes_normal(request, points, seq);
    match tier {
        ScanTier::Light => out.retain(|p| LIGHT_CHECKS.contains(&p.check)),
        ScanTier::Normal => {}
        ScanTier::Thorough => {
            for point in points {
                for value in SQL_THOROUGH {
                    out.push(Probe {
                        check: Check::SqlError,
                        point: point.label(),
                        target: point.scan_point(),
                        request: place(request, point, value),
                        marker: String::new(),
                    });
                }
                out.push(Probe {
                    check: Check::PathTraversal,
                    point: point.label(),
                    target: point.scan_point(),
                    request: place(request, point, TRAVERSAL_WINDOWS),
                    marker: WIN_INI.to_owned(),
                });
            }
        }
    }
    out
}

fn probes_normal(request: &[u8], points: &[Point], seq: &mut u64) -> Vec<Probe> {
    let mut out = Vec::new();
    for point in points {
        let id = *seq;
        *seq += 1;
        let marker = format!("aegz{id}");
        // Reflected HTML: the marker plus the characters that would break out
        // of an HTML attribute or element, to see whether they come back raw.
        let reflected_value = reflect::payload(&marker);
        out.push(Probe {
            check: Check::ReflectedHtml,
            point: point.label(),
            target: point.scan_point(),
            request: place(request, point, &reflected_value),
            marker: marker.clone(),
        });
        // SQL error: a single quote.
        out.push(Probe {
            check: Check::SqlError,
            point: point.label(),
            target: point.scan_point(),
            request: place(request, point, "aegis'\""),
            marker: String::new(),
        });
        // Template injection: a small arithmetic expression in several template
        // syntaxes. If any engine evaluates it, the product appears in the body.
        let ssti = format!(
            "{marker}${{{SSTI_A}*{SSTI_B}}}{{{{{SSTI_A}*{SSTI_B}}}}}#{{{SSTI_A}*{SSTI_B}}}"
        );
        out.push(Probe {
            check: Check::Ssti,
            point: point.label(),
            target: point.scan_point(),
            request: place(request, point, &ssti),
            marker: marker.clone(),
        });
        // Command injection, time-free: shell arithmetic in a substitution. If
        // the value reaches a shell unquoted, the product appears in the body.
        let cmdi = format!("{marker}$(({CMDI_A}*{CMDI_B}))");
        out.push(Probe {
            check: Check::CommandInjection,
            point: point.label(),
            target: point.scan_point(),
            request: place(request, point, &cmdi),
            marker: marker.clone(),
        });
        // Header injection: a CRLF and a marked header in the value. place()
        // percent-encodes it to %0D%0A..., so a server that writes the decoded
        // value into a response header lets our header appear in the answer.
        let crlf = format!("{marker}\r\naegiscrlf-{marker}: 1");
        out.push(Probe {
            check: Check::HeaderInjection,
            point: point.label(),
            target: point.scan_point(),
            request: place(request, point, &crlf),
            marker: marker.clone(),
        });
        // Path traversal: climb to a file every Unix host has and read it back.
        out.push(Probe {
            check: Check::PathTraversal,
            point: point.label(),
            target: point.scan_point(),
            request: place(request, point, TRAVERSAL_UNIX),
            marker: String::new(),
        });
        if REDIRECT_NAMES.contains(&point.name.to_ascii_lowercase().as_str()) {
            out.push(Probe {
                check: Check::OpenRedirect,
                point: point.label(),
                target: point.scan_point(),
                request: place(request, point, REDIRECT_PROBE),
                marker: String::new(),
            });
        }
    }
    out
}

fn snippet(haystack: &str, at: usize) -> String {
    // Whole characters: a cut inside one would give no text at all (E-19).
    let start = haystack.floor_char_boundary(at.saturating_sub(24));
    let end = haystack.ceil_char_boundary(at + 48);
    haystack[start..end].replace(['\n', '\r'], " ")
}

fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    head.split(|&b| b == b'\n').skip(1).find_map(|line| {
        let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn is_html(head: &[u8]) -> bool {
    header(head, "content-type").is_some_and(|v| v.to_ascii_lowercase().contains("text/html"))
}

/// Finds `needle` close after an occurrence of `marker`, within `window` bytes
/// of the marker's end. Returns the index of the needle. This confirms the
/// response carried our marked input *and* an evaluated result beside it,
/// rather than the needle turning up somewhere unrelated in the page.
fn near(body: &str, marker: &str, needle: &str, window: usize) -> Option<usize> {
    for (m, _) in body.match_indices(marker) {
        let from = m + marker.len();
        let to = body.ceil_char_boundary(from + window);
        if let Some(rel) = body[from..to].find(needle) {
            return Some(from + rel);
        }
    }
    None
}

/// True when a line of the body looks like a Unix `/etc/passwd`: a name field
/// followed later by `:0:0:` (root's uid and gid).
/// True when the body holds a Windows `win.ini`: both of its standard
/// sections, whatever their case.
fn looks_like_win_ini(body: &str) -> Option<usize> {
    let lower = body.to_ascii_lowercase();
    let fonts = lower.find("[fonts]")?;
    lower.contains("[extensions]").then_some(fonts)
}

fn looks_like_passwd(body: &str) -> Option<usize> {
    body.lines().find_map(|line| {
        (line.contains(":0:0:") && line.starts_with("root:")).then(|| body.find(line).unwrap_or(0))
    })
}

/// Reads one probe's response. `status` and the heads/body are the sent
/// request's answer; the body is already content-decoded.
pub fn detect(
    probe: &Probe,
    status: Option<u16>,
    response_head: &[u8],
    response_body: &[u8],
) -> Option<Hit> {
    match probe.check {
        Check::ReflectedHtml => {
            if !is_html(response_head) {
                return None;
            }
            let body = String::from_utf8_lossy(response_body);
            let (found, risk) = reflect::worst(&body, &probe.marker)?;
            let evidence = Some(snippet(&body, found.at));
            let (place, unchanged) = (found.place_name(), found.unchanged());
            let point = &probe.point;
            let (severity, confidence, title, detail) = match risk {
                Risk::BreaksOut => (
                    ScanSeverity::High,
                    ScanConfidence::Firm,
                    "Input reflected into HTML without encoding",
                    if found.place == Place::Script {
                        format!(
                            "The value of `{point}` came back in {place} of an HTML response. What \
                             stands there runs as code, whichever characters are encoded, so a \
                             crafted value could run script (cross-site scripting)."
                        )
                    } else {
                        format!(
                            "The value of `{point}` came back in {place} of an HTML response with \
                             {unchanged} unchanged. That is enough to leave that place, so a \
                             crafted value could add markup or script (cross-site scripting)."
                        )
                    },
                ),
                Risk::Likely => (
                    ScanSeverity::Medium,
                    ScanConfidence::Tentative,
                    "Input reflected where script may run",
                    format!(
                        "The value of `{point}` came back in {place} of an HTML response. {}. \
                         Check by hand whether a crafted value runs there (cross-site scripting).",
                        found.concern()
                    ),
                ),
                // The value came back and was not shown to leave where it
                // stands. Worth a look: reflection points are where XSS tends
                // to hide. Firm says that the answer shows it held, and a
                // rescan goes by that (RX-1).
                Risk::Unclear | Risk::Held => {
                    let how = if risk == Risk::Unclear {
                        "The answer does not show whether a crafted value could leave it, and"
                    } else if unchanged.is_empty() {
                        "The characters that could break out of it were encoded or removed, but"
                    } else {
                        &format!(
                            "Of the characters that could break out, {unchanged} came back \
                             unchanged, which is not enough there, but"
                        )
                    };
                    (
                        ScanSeverity::Info,
                        if risk == Risk::Held {
                            ScanConfidence::Firm
                        } else {
                            ScanConfidence::Tentative
                        },
                        "Input reflected into the HTML response",
                        format!(
                            "The value of `{point}` came back in {place} of an HTML response. \
                             {how} reflected values are worth reviewing for cross-site scripting \
                             in other contexts (attributes, script blocks, event handlers)."
                        ),
                    )
                }
            };
            Some(Hit {
                severity,
                confidence,
                title: title.to_string(),
                detail,
                remediation: if risk >= Risk::Likely {
                    "Encode user input for the context it is placed in (element text, attribute \
                     value, script or URL), put quotes around attribute values, and set a \
                     Content-Security-Policy."
                } else {
                    "Confirm the value is encoded for every context it is placed in, and set a \
                     Content-Security-Policy."
                }
                .to_string(),
                evidence,
            })
        }
        Check::SqlError => {
            let body = String::from_utf8_lossy(response_body).to_ascii_lowercase();
            let hit = SQL_ERRORS.iter().find(|sig| body.contains(**sig))?;
            Some(Hit {
                severity: ScanSeverity::High,
                confidence: ScanConfidence::Firm,
                title: "Database error triggered by a single quote".to_string(),
                detail: format!(
                    "Adding a quote to `{}` made the response show a database error, a strong \
                     sign the value reaches an SQL query unparameterised (SQL injection).",
                    probe.point
                ),
                remediation:
                    "Use parameterised queries or prepared statements; never build SQL by \
                     joining strings with user input."
                        .to_string(),
                evidence: Some((*hit).to_string()),
            })
        }
        Check::OpenRedirect => {
            let status = status?;
            if !(300..400).contains(&status) {
                return None;
            }
            let location = header(response_head, "location")?;
            let points_out = location.starts_with(REDIRECT_PROBE)
                || location.starts_with("//aegis-redirect.example")
                || location == "https://aegis-redirect.example";
            points_out.then(|| Hit {
                severity: ScanSeverity::Medium,
                confidence: ScanConfidence::Firm,
                title: "Open redirect".to_string(),
                detail: format!(
                    "Setting `{}` to an outside address made the response redirect there, so the \
                     page can send a user to any site (useful for phishing).",
                    probe.point
                ),
                remediation:
                    "Allow redirects only to a known list of paths or hosts; do not redirect to a \
                     location taken straight from the request."
                        .to_string(),
                evidence: Some(format!("Location: {location}")),
            })
        }
        Check::Ssti => {
            let body = String::from_utf8_lossy(response_body);
            // The arithmetic evaluated to its product right where our marker
            // landed, so the value reached a template engine.
            let at = near(&body, &probe.marker, "10001", 32)?;
            Some(Hit {
                severity: ScanSeverity::High,
                confidence: ScanConfidence::Tentative,
                title: "Expression evaluated by a template engine".to_string(),
                detail: format!(
                    "A small arithmetic expression placed in `{}` came back as its result, a sign \
                     the value is rendered by a server-side template (template injection), which \
                     can lead to code execution.",
                    probe.point
                ),
                remediation:
                    "Do not put user input into template source; pass it as data to a fixed \
                     template, and sandbox the template engine."
                        .to_string(),
                evidence: Some(snippet(&body, at)),
            })
        }
        Check::CommandInjection => {
            let body = String::from_utf8_lossy(response_body);
            // Shell arithmetic expanded to its product beside the marker, so the
            // value reached a shell.
            let at = near(&body, &probe.marker, "9191", 32)?;
            Some(Hit {
                severity: ScanSeverity::High,
                confidence: ScanConfidence::Tentative,
                title: "Shell expression expanded in the response".to_string(),
                detail: format!(
                    "A shell arithmetic expression in `{}` came back as its result, a sign the \
                     value reaches a system shell (command injection).",
                    probe.point
                ),
                remediation:
                    "Never pass user input to a shell; call programs with an argument list and no \
                     shell, and validate the input against a strict allow-list."
                        .to_string(),
                evidence: Some(snippet(&body, at)),
            })
        }
        Check::PathTraversal => {
            let body = String::from_utf8_lossy(response_body);
            let at = if probe.marker == WIN_INI {
                looks_like_win_ini(&body)?
            } else {
                looks_like_passwd(&body)?
            };
            Some(Hit {
                severity: ScanSeverity::High,
                confidence: ScanConfidence::Firm,
                title: "File read through a traversal path".to_string(),
                detail: format!(
                    "A climbing path in `{}` returned the contents of a system file, so the \
                     parameter chooses which file is read (path traversal).",
                    probe.point
                ),
                remediation:
                    "Resolve the final path and check it stays inside an allowed directory; reject \
                     any input containing path separators or `..`."
                        .to_string(),
                evidence: Some(snippet(&body, at)),
            })
        }
        Check::HeaderInjection => {
            let needle = format!("aegiscrlf-{}", probe.marker);
            // Our injected header name appears as its own response header line
            // (skipping the status line), so the CRLF created a new header.
            let injected = response_head.split(|&b| b == b'\n').skip(1).any(|line| {
                std::str::from_utf8(line)
                    .ok()
                    .and_then(|l| l.trim_end_matches('\r').split_once(':'))
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(&needle))
            });
            injected.then(|| Hit {
                severity: ScanSeverity::High,
                confidence: ScanConfidence::Firm,
                title: "Response header injection (CRLF)".to_string(),
                detail: format!(
                    "A carriage return and line feed placed in `{}` added a new header to the \
                     response, so the value can set headers or split the response (CRLF \
                     injection).",
                    probe.point
                ),
                remediation:
                    "Reject carriage-return and line-feed characters in any value that reaches a \
                     response header, and use an HTTP library that rejects them."
                        .to_string(),
                evidence: Some(format!("{needle}: 1")),
            })
        }
        // Decided by callbacks, not by the response.
        Check::OobSsrf | Check::OobCommand => None,
    }
}

/// [`detect`], judged against the response the base request got before any
/// probe (`baseline`, content-decoded). A database error or a system file
/// that the page already showed was not caused by the probe, so it is not
/// reported: the confidence of those checks rests on the probe making the
/// difference. Checks keyed to a unique marker need no baseline.
pub fn detect_against(
    probe: &Probe,
    status: Option<u16>,
    response_head: &[u8],
    response_body: &[u8],
    baseline: Option<&[u8]>,
) -> Option<Hit> {
    let hit = detect(probe, status, response_head, response_body)?;
    let Some(base) = baseline else {
        return Some(hit);
    };
    let already = match probe.check {
        Check::SqlError => {
            let base = String::from_utf8_lossy(base).to_ascii_lowercase();
            SQL_ERRORS.iter().any(|sig| base.contains(*sig))
        }
        Check::PathTraversal => {
            let base = String::from_utf8_lossy(base);
            if probe.marker == WIN_INI {
                looks_like_win_ini(&base).is_some()
            } else {
                looks_like_passwd(&base).is_some()
            }
        }
        _ => false,
    };
    (!already).then_some(hit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insertion_points_are_the_query_values() {
        let req = b"GET /search?q=hi&lang=en HTTP/1.1\r\nHost: x\r\n\r\n";
        let points = insertion_points(req);
        assert_eq!(
            points.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["q", "lang"]
        );
        // The value span of q points at "hi".
        assert_eq!(&req[points[0].value_start..points[0].value_end], b"hi");
    }

    #[test]
    fn a_request_without_a_query_has_no_points() {
        assert!(insertion_points(b"GET /plain HTTP/1.1\r\n\r\n").is_empty());
    }

    #[test]
    fn probes_place_an_encoded_payload_in_one_point() {
        let req = b"GET /s?q=hi&x=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let ps = probes(req, &mut seq);
        // Reflected + sql + ssti + command-injection + header-injection +
        // traversal per point (no redirect names here) = 6, over two points = 12.
        assert_eq!(ps.len(), 12);
        let refl = &ps[0];
        let sent = String::from_utf8_lossy(&refl.request);
        // The payload is encoded and only the first value changed.
        assert!(sent.contains("q=aegz0%22%27%3C%3E"), "{sent}");
        assert!(sent.contains("&x=1"));
    }

    #[test]
    fn redirect_probe_only_for_redirect_named_points() {
        let req = b"GET /go?next=/home HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let kinds: Vec<Check> = probes(req, &mut seq).iter().map(|p| p.check).collect();
        assert!(kinds.contains(&Check::OpenRedirect));
    }

    #[test]
    fn reflected_breakout_is_detected_only_in_html() {
        let req = b"GET /s?q=hi HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::ReflectedHtml)
            .unwrap();
        let body = format!("<div>you said {}\"'<></div>", probe.marker);
        let html = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let hit = detect(&probe, Some(200), html, body.as_bytes()).unwrap();
        assert_eq!(hit.severity, ScanSeverity::High);
        assert_eq!(hit.confidence, ScanConfidence::Firm);
        // Encoded reflection downgrades to an informational hint, not High.
        let safe = format!("<div>{}&quot;&#39;&lt;&gt;</div>", probe.marker);
        let info = detect(&probe, Some(200), html, safe.as_bytes()).unwrap();
        assert_eq!(info.severity, ScanSeverity::Info);
        assert_eq!(info.confidence, ScanConfidence::Tentative, "cut short");
        let held = format!("<div>{}&quot;&#39;&lt;&gt; \\zqx</div>", probe.marker);
        let info = detect(&probe, Some(200), html, held.as_bytes()).unwrap();
        assert_eq!(info.severity, ScanSeverity::Info);
        assert_eq!(info.confidence, ScanConfidence::Firm, "shown to be held");
        // No reflection at all does not fire.
        let gone = b"<div>nothing here</div>";
        assert!(detect(&probe, Some(200), html, gone).is_none());
        // Not HTML does not fire, even with the marker present.
        let json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        assert!(detect(&probe, Some(200), json, body.as_bytes()).is_none());
    }

    /// E-19: the text beside the marker need not be ASCII.
    #[test]
    fn evaluated_input_is_found_beside_any_script() {
        let mut seq = 0;
        let sent = probes(b"GET /s?q=hi HTTP/1.1\r\nHost: x\r\n\r\n", &mut seq);
        let html = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        for (check, result) in [(Check::Ssti, "10001"), (Check::CommandInjection, "9191")] {
            let probe = sent.iter().find(|p| p.check == check).unwrap();
            for pad in ["", "a", "ab"] {
                let body = format!(
                    "<p>{pad}\u{3053}\u{3093}\u{306b}\u{3061}\u{306f}\u{3055}\u{3093}\u{3067}\u{3059}{}{result}\u{3055}\u{3093}\u{3053}\u{3093}\u{306b}\u{3061}\u{306f}\u{3067}\u{3059}\u{3055}\u{3093}\u{3067}\u{3059}\u{3053}\u{3093}</p>",
                    probe.marker
                );
                let hit = detect(probe, Some(200), html, body.as_bytes()).unwrap();
                assert!(hit.evidence.unwrap().contains(result));
            }
        }
    }

    #[test]
    fn sql_error_signature_is_detected() {
        let req = b"GET /s?id=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::SqlError)
            .unwrap();
        let head = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\n";
        let body = b"You have an error in your SQL syntax near ''";
        assert!(detect(&probe, Some(500), head, body).is_some());
    }

    #[test]
    fn header_injection_probe_is_percent_encoded_crlf() {
        let req = b"GET /r?next=/home HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::HeaderInjection)
            .unwrap();
        let sent = String::from_utf8_lossy(&probe.request);
        // The CRLF reaches the wire percent-encoded as part of the value.
        assert!(sent.contains("%0D%0A"), "{sent}");
        // The only raw CRLFs are the request's own line terminators: the head
        // ends with exactly one blank line and there is no body after it.
        assert!(sent.ends_with("\r\n\r\n"), "{sent}");
        assert_eq!(
            probe
                .request
                .windows(4)
                .filter(|w| *w == b"\r\n\r\n")
                .count(),
            1
        );
    }

    #[test]
    fn header_injection_fires_only_when_the_header_lands() {
        let req = b"GET /r?next=/home HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::HeaderInjection)
            .unwrap();
        // A server that wrote the decoded value into a response header: our
        // marked header now appears on its own line.
        let injected = format!(
            "HTTP/1.1 302 Found\r\nLocation: /home\r\naegiscrlf-{}: 1\r\n\r\n",
            probe.marker
        );
        let hit = detect(&probe, Some(302), injected.as_bytes(), b"").unwrap();
        assert_eq!(hit.severity, ScanSeverity::High);
        assert_eq!(hit.confidence, ScanConfidence::Firm);
        // A server that kept the value out of its headers does not fire, even
        // when the raw marker is echoed in the body.
        let safe = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let body = format!("you asked for aegiscrlf-{}: 1", probe.marker);
        assert!(detect(&probe, Some(200), safe, body.as_bytes()).is_none());
    }

    #[test]
    fn open_redirect_is_detected_from_the_location_header() {
        let req = b"GET /go?next=/home HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::OpenRedirect)
            .unwrap();
        let head = b"HTTP/1.1 302 Found\r\nLocation: https://aegis-redirect.example/\r\n\r\n";
        assert!(detect(&probe, Some(302), head, b"").is_some());
        // A redirect that stays on the site does not fire.
        let safe = b"HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n";
        assert!(detect(&probe, Some(302), safe, b"").is_none());
    }

    #[test]
    fn form_body_values_are_insertion_points() {
        let req = b"POST /login HTTP/1.1\r\nHost: x\r\n\
            Content-Type: application/x-www-form-urlencoded\r\n\
            Content-Length: 19\r\n\r\nuser=bob&pass=secret";
        let points = insertion_points(req);
        let names: Vec<_> = points.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["user", "pass"]);
        assert_eq!(points[0].location, Where::Body);
        assert_eq!(&req[points[1].value_start..points[1].value_end], b"secret");
    }

    #[test]
    fn a_json_body_has_no_form_points() {
        let req = b"POST /api HTTP/1.1\r\nHost: x\r\n\
            Content-Type: application/json\r\n\r\n{\"a\":1}";
        // Its one value is a JSON number, never a form pair.
        let points = insertion_points(req);
        assert_eq!(names(&points), [(Where::JsonNumber, "$.a".to_owned())]);
    }

    #[test]
    fn query_and_form_points_combine() {
        let req = b"POST /s?page=2 HTTP/1.1\r\nHost: x\r\n\
            Content-Type: application/x-www-form-urlencoded\r\n\r\nq=hi";
        let names: Vec<_> = insertion_points(req)
            .iter()
            .map(|p| (p.name.clone(), p.location))
            .collect();
        assert_eq!(
            names,
            [
                ("page".to_string(), Where::Query),
                ("q".to_string(), Where::Body)
            ]
        );
    }

    #[test]
    fn ssti_fires_when_the_product_lands_by_the_marker() {
        let req = b"GET /s?name=x HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::Ssti)
            .unwrap();
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        // The engine evaluated the first syntax; the product sits by the marker.
        let hit_body = format!("Hello {}10001{{{{73*137}}}}", probe.marker);
        let hit = detect(&probe, Some(200), head, hit_body.as_bytes()).unwrap();
        assert_eq!(hit.confidence, ScanConfidence::Tentative);
        // Nothing evaluated: the literal came back, no product by the marker.
        let safe = format!("Hello {}${{73*137}}", probe.marker);
        assert!(detect(&probe, Some(200), head, safe.as_bytes()).is_none());
        // The product far from the marker (a coincidental 10001) does not fire.
        let far = format!(
            "{} ....................................... 10001",
            probe.marker
        );
        assert!(detect(&probe, Some(200), head, far.as_bytes()).is_none());
    }

    #[test]
    fn command_injection_fires_on_the_expanded_product() {
        let req = b"GET /s?host=x HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::CommandInjection)
            .unwrap();
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        let hit_body = format!("ping {}9191", probe.marker);
        assert!(detect(&probe, Some(200), head, hit_body.as_bytes()).is_some());
        // The unexpanded expression returning does not fire.
        let safe = format!("ping {}$((91*101))", probe.marker);
        assert!(detect(&probe, Some(200), head, safe.as_bytes()).is_none());
    }

    #[test]
    fn path_traversal_fires_on_a_passwd_line() {
        let req = b"GET /read?file=a HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::PathTraversal)
            .unwrap();
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        let body =
            b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin";
        assert!(detect(&probe, Some(200), head, body).is_some());
        // An ordinary page does not fire.
        assert!(detect(&probe, Some(200), head, b"file not found").is_none());
    }

    #[test]
    fn traversal_probe_climbs_to_passwd() {
        let req = b"GET /read?file=a HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut seq = 0;
        let probe = probes(req, &mut seq)
            .into_iter()
            .find(|p| p.check == Check::PathTraversal)
            .unwrap();
        let sent = String::from_utf8_lossy(&probe.request);
        // The climbing path is percent-encoded into the value.
        assert!(sent.contains("file=..%2F..%2F"), "{sent}");
        assert!(sent.contains("etc%2Fpasswd"), "{sent}");
    }

    #[test]
    fn out_of_band_values_carry_the_payload_host_and_are_percent_encoded() {
        let request = b"GET /fetch?url=x&q=1 HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let points = insertion_points(request);
        let values = oob_values("tokenab.cb.example.org");
        assert_eq!(
            values[0],
            (Check::OobSsrf, "http://tokenab.cb.example.org/".to_owned())
        );
        // The command payload holds the host only as a shell would join it.
        assert_eq!(values[1].1, "$(nslookup tok$(echo enab).cb.example.org)");
        assert!(!values[1].1.contains("tokenab"));
        let sent = with_value(request, &points[0], &values[1].1);
        let text = String::from_utf8(sent).unwrap();
        assert!(
            text.starts_with(
                "GET /fetch?url=%24%28nslookup%20tok%24%28echo%20enab%29.cb.example.org%29&q=1 "
            ),
            "{text}"
        );
        assert_eq!(Check::OobCommand.kind(), "command-injection-oob");
    }

    #[test]
    fn an_error_or_file_the_page_already_showed_is_not_blamed_on_the_probe() {
        let req = b"GET /item?id=1 HTTP/1.1\r\nHost: lab.test\r\n\r\n";
        let mut seq = 0;
        let all = probes(req, &mut seq);
        let sql = all.iter().find(|p| p.check == Check::SqlError).unwrap();
        let trav = all
            .iter()
            .find(|p| p.check == Check::PathTraversal)
            .unwrap();
        let html = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let err = b"<p>SQLSTATE[42000]: syntax error</p>";
        let passwd = b"root:x:0:0:root:/root:/bin/bash\n";
        // The probe made the difference: reported.
        assert!(detect_against(sql, Some(500), html, err, Some(b"<p>ok</p>")).is_some());
        assert!(detect_against(trav, Some(200), html, passwd, Some(b"<p>ok</p>")).is_some());
        // The page showed it anyway: not reported.
        assert!(detect_against(sql, Some(500), html, err, Some(err)).is_none());
        assert!(detect_against(trav, Some(200), html, passwd, Some(passwd)).is_none());
        // Without a recorded response the check stands on the probe alone.
        assert!(detect_against(sql, Some(500), html, err, None).is_some());
    }

    fn all() -> ScanInsertionPoints {
        ScanInsertionPoints {
            params: true,
            json: true,
            xml: true,
            cookies: true,
            headers: true,
            path_segments: true,
        }
    }

    fn names(points: &[Point]) -> Vec<(Where, String)> {
        points
            .iter()
            .map(|p| (p.location, p.name.clone()))
            .collect()
    }

    #[test]
    fn c2_points_cover_headers_cookies_json_and_path_but_never_routing() {
        let req = b"POST /api/v1/users?x=1 HTTP/1.1\r\nHost: lab.test\r\n\
User-Agent: ua\r\nCookie: sid=abc; theme=dark\r\nContent-Type: application/json\r\n\
Content-Length: 41\r\n\r\n{\"user\":{\"name\":\"amy\",\"age\":3},\"t\":[\"a\"]}";
        let points = insertion_points_for(req, &all());
        assert_eq!(
            names(&points),
            [
                (Where::Query, "x".to_owned()),
                (Where::Json, "$.user.name".to_owned()),
                (Where::JsonNumber, "$.user.age".to_owned()),
                (Where::Json, "$.t[0]".to_owned()),
                (Where::Cookie, "sid".to_owned()),
                (Where::Cookie, "theme".to_owned()),
                (Where::Header, "User-Agent".to_owned()),
                (Where::Header, "Content-Type".to_owned()),
                (Where::PathSegment, "1".to_owned()),
                (Where::PathSegment, "2".to_owned()),
                (Where::PathSegment, "3".to_owned()),
            ]
        );
        // Each span is exactly the value it names.
        let text =
            |p: &Point| String::from_utf8_lossy(&req[p.value_start..p.value_end]).into_owned();
        let got: Vec<_> = points.iter().map(text).collect();
        assert_eq!(
            got,
            [
                "1",
                "amy",
                "3",
                "a",
                "abc",
                "dark",
                "ua",
                "application/json",
                "api",
                "v1",
                "users"
            ]
        );
        // Host, Cookie as a whole and framing headers are never points.
        assert!(!points.iter().any(|p| {
            p.location == Where::Header
                && ["host", "cookie", "content-length"]
                    .contains(&p.name.to_ascii_lowercase().as_str())
        }));
        // The default is parameters, JSON and XML values.
        assert_eq!(
            names(&insertion_points(req)),
            [
                (Where::Query, "x".to_owned()),
                (Where::Json, "$.user.name".to_owned()),
                (Where::JsonNumber, "$.user.age".to_owned()),
                (Where::Json, "$.t[0]".to_owned()),
            ]
        );
    }

    #[test]
    fn c2_payloads_keep_each_part_of_the_request_well_formed() {
        let req = b"POST /a/b HTTP/1.1\r\nHost: lab.test\r\nX-Id: 7\r\nCookie: sid=abc\r\n\
Content-Type: application/json\r\n\r\n{\"q\":\"hi\"}";
        let points = insertion_points_for(req, &all());
        let find = |w: Where| points.iter().find(|p| p.location == w).unwrap();
        let payload = "x\"\\</a>\r\nInjected: 1";
        // JSON: escaped so the body still parses and holds the payload.
        let sent = with_value(req, find(Where::Json), payload);
        let body = &sent[sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..];
        assert_eq!(body, br#"{"q":"x\"\\</a>\u000d\u000aInjected: 1"}"#);
        // And the reader takes it back as one string value at the same path.
        let again = insertion_points_for(&sent, &all());
        assert!(
            again
                .iter()
                .any(|p| p.location == Where::Json && p.name == "$.q")
        );
        // Header: no line break gets through.
        let sent = with_value(req, find(Where::Header), payload);
        let head = String::from_utf8_lossy(&sent);
        assert!(!head.contains("\r\nInjected: 1"), "{head}");
        assert!(
            head.contains("X-Id: x\"\\</a>%0D%0AInjected: 1\r\n"),
            "{head}"
        );
        // Cookie and path: encoded so the value stays one cookie, one segment.
        let sent = with_value(req, find(Where::Cookie), "a; b=c");
        assert!(String::from_utf8_lossy(&sent).contains("Cookie: sid=a%3B%20b%3Dc\r\n"));
        let sent = with_value(req, find(Where::PathSegment), "../x");
        assert!(sent.starts_with(b"POST /..%2Fx/b HTTP/1.1\r\n"));
        // The host line is untouched by every probe of every point.
        let mut seq = 0;
        for probe in probes_at(req, &points, ScanTier::Normal, &mut seq) {
            assert!(
                probe.request.starts_with(b"POST /")
                    && String::from_utf8_lossy(&probe.request).contains("\r\nHost: lab.test\r\n"),
                "{}",
                String::from_utf8_lossy(&probe.request)
            );
        }
    }

    #[test]
    fn malformed_json_and_absolute_targets_give_no_such_points() {
        let req =
            b"POST http://lab.test/a HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"q\":";
        let points = insertion_points_for(req, &all());
        assert!(
            !points
                .iter()
                .any(|p| matches!(p.location, Where::Json | Where::PathSegment)),
            "{points:?}"
        );
    }

    #[test]
    fn probe_labels_and_issue_points_name_the_input() {
        let req = b"GET / HTTP/1.1\r\nHost: lab.test\r\nCookie: sid=1\r\n\r\n";
        let points = insertion_points_for(req, &all());
        let mut seq = 0;
        let probes = probes_at(req, &points, ScanTier::Normal, &mut seq);
        let cookie = probes.iter().find(|p| p.point == "cookie sid").unwrap();
        assert_eq!(cookie.target.kind, ScanPointKind::Cookie);
        assert_eq!(cookie.target.name, "sid");
    }

    fn body_of(request: &[u8]) -> &[u8] {
        &request[request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..]
    }

    #[test]
    fn c2_json_numbers_become_strings_holding_the_payload() {
        let req = b"POST /a HTTP/1.1\r\nHost: lab.test\r\nContent-Type: application/json\r\n\r\n\
{\"id\":-12.5e3,\"ok\":true,\"n\":null,\"list\":[1, 2]}";
        let points = insertion_points_for(req, &all());
        let numbers: Vec<_> = points
            .iter()
            .filter(|p| p.location == Where::JsonNumber)
            .map(|p| {
                (
                    p.name.clone(),
                    String::from_utf8_lossy(&req[p.value_start..p.value_end]).into_owned(),
                )
            })
            .collect();
        // Numbers are points; booleans and null are not.
        assert_eq!(
            numbers,
            [
                ("$.id".to_owned(), "-12.5e3".to_owned()),
                ("$.list[0]".to_owned(), "1".to_owned()),
                ("$.list[1]".to_owned(), "2".to_owned()),
            ]
        );
        let id = points.iter().find(|p| p.name == "$.id").unwrap();
        let sent = with_value(req, id, "aegis'\"");
        assert_eq!(
            body_of(&sent),
            br#"{"id":"aegis'\"","ok":true,"n":null,"list":[1, 2]}"#
        );
        // Read again, the same path is now a string point: the body still parses.
        let again = insertion_points_for(&sent, &all());
        assert!(
            again
                .iter()
                .any(|p| p.location == Where::Json && p.name == "$.id")
        );
        let probe = probes_at(req, std::slice::from_ref(id), ScanTier::Normal, &mut 0)
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(probe.target.kind, ScanPointKind::Json);
        assert_eq!(probe.point, "JSON value $.id");
    }

    #[test]
    fn c2_multipart_fields_are_points_and_files_are_not() {
        let req = b"POST /up HTTP/1.1\r\nHost: lab.test\r\n\
Content-Type: multipart/form-data; boundary=\"XyZ\"\r\n\r\n\
--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nholiday\r\n\
--XyZ\r\nContent-Disposition: form-data; name=\"pic\"; filename=\"a.png\"\r\n\
Content-Type: image/png\r\n\r\nPNGDATA\r\n\
--XyZ\r\ncontent-disposition: form-data; name=note\r\n\r\ntwo\r\nlines\r\n\
--XyZ--\r\n";
        let points = insertion_points_for(req, &all());
        let parts: Vec<_> = points
            .iter()
            .filter(|p| p.location == Where::Multipart)
            .map(|p| {
                (
                    p.name.clone(),
                    String::from_utf8_lossy(&req[p.value_start..p.value_end]).into_owned(),
                )
            })
            .collect();
        assert_eq!(
            parts,
            [
                ("title".to_owned(), "holiday".to_owned()),
                ("note".to_owned(), "two\r\nlines".to_owned()),
            ]
        );
        // A payload cannot start a new line, so it cannot forge a boundary.
        let title = points.iter().find(|p| p.name == "title").unwrap();
        let sent = with_value(req, title, "x\r\n--XyZ--\r\n");
        let text = String::from_utf8_lossy(&sent);
        assert!(
            text.contains("\r\n\r\nx%0D%0A--XyZ--%0D%0A\r\n--XyZ\r\n"),
            "{text}"
        );
        // The rewritten body has the same fields, the file left as it was.
        let again: Vec<_> = insertion_points_for(&sent, &all())
            .into_iter()
            .filter(|p| p.location == Where::Multipart)
            .map(|p| p.name)
            .collect();
        assert_eq!(again, ["title", "note"]);
        assert!(text.contains("PNGDATA"));
        assert_eq!(title.label(), "title");
        assert_eq!(title.scan_point().kind, ScanPointKind::Param);
        // Fields are parameters: off with parameters, and absent without a boundary.
        let off = ScanInsertionPoints {
            params: false,
            ..all()
        };
        assert!(
            !insertion_points_for(req, &off)
                .iter()
                .any(|p| p.location == Where::Multipart)
        );
        let no_boundary = b"POST /up HTTP/1.1\r\nContent-Type: multipart/form-data\r\n\r\n\
--XyZ\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nv\r\n--XyZ--\r\n";
        assert!(
            !insertion_points_for(no_boundary, &all())
                .iter()
                .any(|p| p.location == Where::Multipart)
        );
    }

    #[test]
    fn c2_xml_text_and_attributes_are_points() {
        let req =
            b"POST /x HTTP/1.1\r\nHost: lab.test\r\nContent-Type: text/xml; charset=utf-8\r\n\r\n\
<?xml version=\"1.0\"?>\n<!-- note --><order id='7' kind=\"web\">\n  <item sku=\"a1\"/>\n\
  <name> Amy </name><raw><![CDATA[<b>]]></raw></order>";
        let points = insertion_points_for(req, &all());
        let got: Vec<_> = points
            .iter()
            .filter(|p| p.location == Where::Xml)
            .map(|p| {
                (
                    p.name.clone(),
                    String::from_utf8_lossy(&req[p.value_start..p.value_end]).into_owned(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("/order/@id".to_owned(), "7".to_owned()),
                ("/order/@kind".to_owned(), "web".to_owned()),
                ("/order/item/@sku".to_owned(), "a1".to_owned()),
                ("/order/name".to_owned(), "Amy".to_owned()),
            ]
        );
        let name = points.iter().find(|p| p.name == "/order/name").unwrap();
        assert_eq!(name.label(), "XML value /order/name");
        assert_eq!(name.scan_point().kind, ScanPointKind::Xml);
        // A payload with markup stays text: escaped, the document still nests.
        let sent = with_value(req, name, "</name><evil x=\"1\">&\r");
        let text = String::from_utf8_lossy(&sent);
        assert!(
            text.contains("<name> &lt;/name&gt;&lt;evil x=&quot;1&quot;&gt;&amp;&#xd; </name>"),
            "{text}"
        );
        let again = insertion_points_for(&sent, &all());
        assert!(again.iter().any(|p| p.name == "/order/name"));
        assert_eq!(again.len(), points.len());
        let attr = points.iter().find(|p| p.name == "/order/@kind").unwrap();
        let sent = with_value(req, attr, "a' b=\"c");
        assert!(
            String::from_utf8_lossy(&sent).contains("kind=\"a&apos; b=&quot;c\""),
            "{}",
            String::from_utf8_lossy(&sent)
        );
    }

    #[test]
    fn c2_xml_with_declarations_or_bad_nesting_gives_no_points() {
        let head =
            "POST /x HTTP/1.1\r\nHost: lab.test\r\nContent-Type: application/soap+xml\r\n\r\n";
        let xml_only = ScanInsertionPoints {
            params: false,
            json: false,
            xml: true,
            cookies: false,
            headers: false,
            path_segments: false,
        };
        for body in [
            "<!DOCTYPE r [<!ENTITY e \"x\">]><r>&e;</r>",
            "<!doctype r><r>v</r>",
            "<!ENTITY e \"x\"><r>v</r>",
            "<r><a>v</r></a>",
            "<r><a>v</a>",
            "<r a=v>t</r>",
            "<r>unclosed <!-- comment",
        ] {
            let req = format!("{head}{body}");
            assert!(
                insertion_points_for(req.as_bytes(), &xml_only).is_empty(),
                "{body}"
            );
        }
        // Deeper than the limit gives none either.
        let deep = format!(
            "{head}{}v{}",
            "<a>".repeat(MAX_XML_DEPTH + 1),
            "</a>".repeat(MAX_XML_DEPTH + 1)
        );
        assert!(insertion_points_for(deep.as_bytes(), &xml_only).is_empty());
        // XML values are off when not chosen.
        let ok = format!("{head}<r>v</r>");
        let off = ScanInsertionPoints {
            xml: false,
            ..xml_only
        };
        assert!(insertion_points_for(ok.as_bytes(), &off).is_empty());
        assert_eq!(insertion_points_for(ok.as_bytes(), &xml_only).len(), 1);
    }

    #[test]
    fn scan_tiers_choose_how_many_payloads_each_point_gets() {
        let req = b"GET /p?q=1 HTTP/1.1\r\nHost: lab.test\r\n\r\n";
        let points = insertion_points(req);
        let checks = |tier| {
            probes_at(req, &points, tier, &mut 0)
                .into_iter()
                .map(|p| (p.check, String::from_utf8_lossy(&p.request).into_owned()))
                .collect::<Vec<_>>()
        };
        let light = checks(ScanTier::Light);
        let normal = checks(ScanTier::Normal);
        let thorough = checks(ScanTier::Thorough);
        // Light keeps only the checks read from how the value comes back.
        assert!(light.iter().all(|(c, _)| LIGHT_CHECKS.contains(c)));
        assert!(!light.iter().any(|(c, _)| matches!(
            c,
            Check::Ssti | Check::CommandInjection | Check::PathTraversal
        )));
        assert!(light.len() < normal.len());
        // Normal is what an unnamed tier sends.
        assert_eq!(
            normal.len(),
            probes(req, &mut 0).len(),
            "probes() is the normal tier"
        );
        // Thorough adds payloads, and only adds.
        assert_eq!(thorough.len(), normal.len() + SQL_THOROUGH.len() + 1);
        assert!(normal.iter().all(|n| thorough.contains(n)));
        assert!(
            thorough
                .iter()
                .any(|(c, r)| *c == Check::SqlError && r.contains("q=aegis%5C "))
        );
        assert!(
            thorough
                .iter()
                .any(|(c, r)| *c == Check::PathTraversal && r.contains("windows%5Cwin.ini"))
        );
    }

    #[test]
    fn a_windows_traversal_probe_looks_for_win_ini_not_passwd() {
        let req = b"GET /f?name=a HTTP/1.1\r\nHost: lab.test\r\n\r\n";
        let points = insertion_points(req);
        let probe = probes_at(req, &points, ScanTier::Thorough, &mut 0)
            .into_iter()
            .find(|p| p.check == Check::PathTraversal && p.marker == WIN_INI)
            .unwrap();
        let ini = b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n";
        let hit = detect(&probe, Some(200), b"HTTP/1.1 200 OK\r\n\r\n", ini).unwrap();
        assert_eq!(hit.severity, ScanSeverity::High);
        assert!(hit.evidence.unwrap().contains("[fonts]"));
        // One section alone, or a passwd file, is not a win.ini.
        assert!(detect(&probe, Some(200), b"HTTP/1.1 200 OK\r\n\r\n", b"[fonts]").is_none());
        assert!(
            detect(
                &probe,
                Some(200),
                b"HTTP/1.1 200 OK\r\n\r\n",
                b"root:x:0:0:root:/root:/bin/bash"
            )
            .is_none()
        );
        // A page that already showed a win.ini is no proof.
        assert!(
            detect_against(
                &probe,
                Some(200),
                b"HTTP/1.1 200 OK\r\n\r\n",
                ini,
                Some(ini)
            )
            .is_none()
        );
    }

    /// Review S-2: a chunked body offers no points, whatever its type, since
    /// a payload of another length would leave the chunk sizes wrong.
    #[test]
    fn a_chunked_body_offers_no_points() {
        let multipart = b"POST /up HTTP/1.1\r\nHost: lab.test\r\n\
Content-Type: multipart/form-data; boundary=XyZ\r\nTransfer-Encoding: chunked\r\n\r\n\
3a\r\n--XyZ\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nv\r\n--XyZ--\r\n\r\n0\r\n\r\n";
        let form = b"POST /f HTTP/1.1\r\nHost: lab.test\r\n\
Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: Chunked\r\n\r\n\
3\r\na=1\r\n0\r\n\r\n";
        for req in [&multipart[..], &form[..]] {
            let points = insertion_points_for(req, &all());
            assert!(
                !points
                    .iter()
                    .any(|p| matches!(p.location, Where::Body | Where::Multipart)),
                "{points:?}"
            );
        }
        // Query and header points of the same request are still offered.
        let req = b"POST /f?q=1 HTTP/1.1\r\nHost: lab.test\r\n\
Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n\
3\r\na=1\r\n0\r\n\r\n";
        assert!(
            insertion_points_for(req, &all())
                .iter()
                .any(|p| p.location == Where::Query)
        );
    }

    /// Review S-3: an RFC 5987 file name marks an upload; a quoted name may
    /// hold a `;`.
    #[test]
    fn multipart_file_names_in_any_form_and_quoted_names_are_read_right() {
        let req = b"POST /up HTTP/1.1\r\nHost: lab.test\r\n\
Content-Type: multipart/form-data; boundary=XyZ\r\n\r\n\
--XyZ\r\nContent-Disposition: form-data; name=\"pic\"; filename*=UTF-8''a%20b.png\r\n\r\nPNG\r\n\
--XyZ\r\nContent-Disposition: form-data; name=\"a;b\"\r\n\r\nv1\r\n\
--XyZ\r\nContent-Disposition: form-data; name=\"q\\\"x\"\r\n\r\nv2\r\n\
--XyZ--\r\n";
        let names: Vec<_> = insertion_points_for(req, &all())
            .into_iter()
            .filter(|p| p.location == Where::Multipart)
            .map(|p| p.name)
            .collect();
        assert_eq!(names, ["a;b", "q\"x"]);
    }

    /// Review S-4: namespace declarations are not points.
    #[test]
    fn xml_namespace_declarations_are_not_points() {
        let req =
            b"POST /x HTTP/1.1\r\nHost: lab.test\r\nContent-Type: application/soap+xml\r\n\r\n\
<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns=\"urn:a\" id=\"7\">\
<s:Body>v</s:Body></s:Envelope>";
        let names: Vec<_> = insertion_points_for(req, &all())
            .into_iter()
            .filter(|p| p.location == Where::Xml)
            .map(|p| p.name)
            .collect();
        assert_eq!(names, ["/s:Envelope/@id", "/s:Envelope/s:Body"]);
    }
}
