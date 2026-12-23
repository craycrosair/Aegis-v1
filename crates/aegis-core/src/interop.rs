// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Traffic and findings in other tools' formats (research work package B5,
//! ADR-0024): HAR 1.2 and Burp's saved-items XML into and out of history, and
//! findings as Burp's issues XML for tools such as DefectDojo.
//!
//! Parsing and writing here are pure: no file, network or store access. The
//! engine methods at the end read and write the project database. Nothing is
//! ever sent to a target by an import.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use aegis_http::decode_content;
use aegis_model::{ErrorCode, HistoryImportReport, ProjectId, ScanIssue, Scheme};
use aegis_store::{CapturedBody, CapturedRequest, CapturedResponse, ExchangeSource, ProjectDb};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use quick_xml::Reader;
use quick_xml::events::Event;
use serde_json::{Value, json};

use crate::capture::header;
use crate::live::blocking;
use crate::oob::visible;
use crate::{Aegis, Result, error, from_store};

/// Largest import accepted, in bytes of text.
pub(crate) const MAX_IMPORT_BYTES: usize = 256 * 1024 * 1024;
/// Most entries one import records.
pub(crate) const MAX_IMPORT_ENTRIES: usize = 50_000;
/// Most exchanges one export writes.
pub(crate) const MAX_EXPORT_ENTRIES: usize = 50_000;
/// Largest decoded body written into a HAR export.
const HAR_DECODE_LIMIT: usize = 64 * 1024 * 1024;
/// Most warnings an import reports; the rest are counted.
const MAX_WARNINGS: usize = 50;

/// One exchange read from another tool's file, as wire-format bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) scheme: Scheme,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) http_version: String,
    /// Request head (request line and headers, ending in a blank line).
    pub(crate) request_head: Vec<u8>,
    pub(crate) request_body: Vec<u8>,
    pub(crate) status: Option<u16>,
    pub(crate) response_head: Option<Vec<u8>>,
    pub(crate) response_body: Vec<u8>,
    pub(crate) started_at_ms: Option<i64>,
    pub(crate) duration_ms: Option<i64>,
    pub(crate) remote_ip: Option<String>,
    pub(crate) note: Option<String>,
}

/// What a parser read, and what it had to leave out or change.
#[derive(Debug, Default)]
pub(crate) struct Parsed {
    pub(crate) entries: Vec<Entry>,
    pub(crate) skipped: u32,
    pub(crate) warnings: Vec<String>,
}

impl Parsed {
    fn warn(&mut self, message: String) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(message);
        }
    }
}

/// The formats history can be imported from or exported to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Har,
    BurpItems,
}

impl Format {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "har" => Some(Self::Har),
            "burp-xml" => Some(Self::BurpItems),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Har => "HAR",
            Self::BurpItems => "Burp saved items XML",
        }
    }
}

/// Guesses the format from the text itself.
pub(crate) fn detect(text: &str) -> Option<Format> {
    let start = text.trim_start_matches('\u{feff}').trim_start();
    if start.starts_with('{') {
        Some(Format::Har)
    } else if start.starts_with('<') {
        Some(Format::BurpItems)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// URLs and heads
// ---------------------------------------------------------------------------

/// Splits an absolute `http(s)` URL into scheme, host, port and origin-form
/// path (path and query, never the fragment).
pub(crate) fn split_url(url: &str) -> Option<(Scheme, String, u16, String)> {
    let has = |prefix: &str| {
        url.get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    };
    let (scheme, rest) = if has("https://") {
        (Scheme::Https, url.get(8..)?)
    } else if has("http://") {
        (Scheme::Http, url.get(7..)?)
    } else {
        return None;
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return None;
    }
    let default = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let end = v6.find(']')?;
        let host = &v6[..end];
        let port = match v6[end + 1..].strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => default,
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), p.parse().ok()?),
            None => (authority.to_owned(), default),
        }
    };
    if host.is_empty() {
        return None;
    }
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Some((scheme, host.to_ascii_lowercase(), port, path))
}

fn authority(scheme: Scheme, host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let default = matches!((scheme, port), (Scheme::Http, 80) | (Scheme::Https, 443));
    if default {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// The target of a CONNECT: the port is always named.
fn connect_target(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn url_of(scheme: Scheme, host: &str, port: u16, path: &str) -> String {
    let name = match scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    format!("{name}://{}{path}", authority(scheme, host, port))
}

/// `HTTP/2`, `h2` and `HTTP/2.0` all mean HTTP/2; anything else is kept.
fn normal_version(v: &str) -> String {
    match v.trim().to_ascii_lowercase().as_str() {
        "h2" | "http/2" | "http/2.0" => "HTTP/2".to_owned(),
        "h3" | "http/3" | "http/3.0" => "HTTP/3".to_owned(),
        "http/1.0" => "HTTP/1.0".to_owned(),
        "" | "http/1.1" | "unknown" => "HTTP/1.1".to_owned(),
        _ => v.trim().to_owned(),
    }
}

/// The headers of a raw head, without its first line.
fn head_lines(head: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(head);
    text.split("\r\n")
        .flat_map(|l| l.split('\n'))
        .skip(1)
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

fn first_line(head: &[u8]) -> String {
    let end = head
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(head.len());
    String::from_utf8_lossy(&head[..end]).into_owned()
}

/// Splits a raw message at the blank line that ends its head.
pub(crate) fn split_message(msg: &[u8]) -> (&[u8], &[u8]) {
    let at = msg
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| msg.windows(2).position(|w| w == b"\n\n").map(|i| i + 2));
    match at {
        Some(at) => msg.split_at(at),
        None => (msg, &[]),
    }
}

// ---------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parses an ISO 8601 date-time (`2026-12-15T10:00:00.123+05:30` or `…Z`)
/// into Unix milliseconds.
pub(crate) fn parse_iso8601(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    let mut ms = 0i64;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        let mut scaled = frac[..digits].to_owned();
        scaled.truncate(3);
        while scaled.len() < 3 {
            scaled.push('0');
        }
        ms = scaled.parse().ok()?;
        rest = &frac[digits..];
    }
    let offset_min = match rest {
        "" | "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let digits: String = rest[1..].chars().filter(char::is_ascii_digit).collect();
            if digits.len() != 4 {
                return None;
            }
            let oh: i64 = digits[..2].parse().ok()?;
            let om: i64 = digits[2..].parse().ok()?;
            sign * (oh * 60 + om)
        }
    };
    let days = days_from_civil(y, mo, d);
    let secs = days * 86_400 + h * 3600 + mi * 60 + se - offset_min * 60;
    Some(secs * 1000 + ms)
}

/// Formats Unix milliseconds as ISO 8601 in UTC.
pub(crate) fn format_iso8601(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let milli = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

// ---------------------------------------------------------------------------
// HAR 1.2
// ---------------------------------------------------------------------------

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn har_headers(v: &Value) -> Vec<(String, String)> {
    v.get("headers")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|h| {
                    Some((
                        str_of(h, "name")?.to_owned(),
                        str_of(h, "value")?.to_owned(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Reads a HAR body: `text`, Base64-decoded when `encoding` says so.
fn har_text(content: &Value) -> std::result::Result<Vec<u8>, ()> {
    let Some(text) = str_of(content, "text") else {
        return Ok(Vec::new());
    };
    match str_of(content, "encoding") {
        Some(e) if e.eq_ignore_ascii_case("base64") => B64.decode(text.trim()).map_err(|_| ()),
        _ => Ok(text.as_bytes().to_vec()),
    }
}

/// Builds a head from a first line and headers, dropping HTTP/2 pseudo
/// headers and the framing headers named in `drop`, and adding `Host` and a
/// `Content-Length` matching `body_len` where needed.
fn build_head(
    first: &str,
    headers: &[(String, String)],
    host: Option<&str>,
    body_len: usize,
    drop: &[&str],
) -> Vec<u8> {
    let mut out = format!("{first}\r\n");
    let mut has_host = false;
    let mut has_length = false;
    let mut chunked = false;
    for (name, value) in headers {
        if name.starts_with(':') {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if drop.contains(&lower.as_str()) {
            continue;
        }
        if lower == "host" {
            has_host = true;
        }
        if lower == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            // The file holds the body without chunk framing; send its length.
            chunked = true;
            continue;
        }
        if lower == "content-length" {
            has_length = true;
            let _ = write!(out, "{name}: {body_len}\r\n");
            continue;
        }
        let _ = write!(out, "{name}: {value}\r\n");
    }
    if let (false, Some(host)) = (has_host, host) {
        out = out.replacen("\r\n", &format!("\r\nHost: {host}\r\n"), 1);
    }
    if !has_length && (body_len > 0 || chunked) {
        let _ = write!(out, "Content-Length: {body_len}\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Parses a HAR 1.2 log.
pub(crate) fn parse_har(text: &str) -> std::result::Result<Parsed, String> {
    let root: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("not a HAR file: {e}"))?;
    let entries = root
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(Value::as_array)
        .ok_or_else(|| "not a HAR file: it has no log.entries list".to_owned())?;
    let mut parsed = Parsed::default();
    for (i, e) in entries.iter().enumerate() {
        if parsed.entries.len() >= MAX_IMPORT_ENTRIES {
            parsed.skipped += 1;
            continue;
        }
        let n = i + 1;
        let Some(req) = e.get("request") else {
            parsed.skipped += 1;
            parsed.warn(format!("Entry {n} has no request and was skipped."));
            continue;
        };
        let url = str_of(req, "url").unwrap_or_default();
        let Some((scheme, host, port, path)) = split_url(url) else {
            parsed.skipped += 1;
            parsed.warn(format!(
                "Entry {n}: {url:?} is not an http or https URL; skipped."
            ));
            continue;
        };
        let method = str_of(req, "method").unwrap_or("GET").to_owned();
        // A CONNECT asks for a host and port and has no path; its URL here is
        // the origin alone.
        let (path, target) = if method == "CONNECT" {
            (String::new(), connect_target(&host, port))
        } else {
            (path.clone(), path)
        };
        let version = normal_version(str_of(req, "httpVersion").unwrap_or(""));
        let request_body = match req.get("postData") {
            Some(post) => match har_text(post) {
                Ok(b) => b,
                Err(()) => {
                    parsed.skipped += 1;
                    parsed.warn(format!(
                        "Entry {n}: its request body is not valid Base64; skipped."
                    ));
                    continue;
                }
            },
            None => Vec::new(),
        };
        let request_head = build_head(
            &format!("{method} {target} HTTP/1.1"),
            &har_headers(req),
            Some(&authority(scheme, &host, port)),
            request_body.len(),
            &[],
        );

        let mut note = vec!["imported from HAR".to_owned()];
        let (status, response_head, response_body) = match e.get("response") {
            Some(resp) => {
                let status = resp
                    .get("status")
                    .and_then(Value::as_u64)
                    .and_then(|s| u16::try_from(s).ok())
                    .filter(|&s| s > 0);
                match status {
                    None => (None, None, Vec::new()),
                    Some(status) => {
                        let content = resp.get("content").cloned().unwrap_or(Value::Null);
                        let body = match har_text(&content) {
                            Ok(b) => b,
                            Err(()) => {
                                note.push("response body not valid Base64; left out".to_owned());
                                Vec::new()
                            }
                        };
                        let headers = har_headers(resp);
                        let encoded = headers
                            .iter()
                            .any(|(n, _)| n.eq_ignore_ascii_case("content-encoding"));
                        if encoded {
                            note.push(
                                "Content-Encoding removed: HAR holds the decoded response body"
                                    .to_owned(),
                            );
                        }
                        let reason = str_of(resp, "statusText").unwrap_or("");
                        let first = format!("HTTP/1.1 {status} {reason}");
                        let head = build_head(
                            first.trim_end(),
                            &headers,
                            None,
                            body.len(),
                            &["content-encoding"],
                        );
                        (Some(status), Some(head), body)
                    }
                }
            }
            None => (None, None, Vec::new()),
        };
        if version != "HTTP/1.1" {
            note.push(format!("recorded over {version}; stored in HTTP/1.1 form"));
        }
        parsed.entries.push(Entry {
            scheme,
            host,
            port,
            method,
            path,
            http_version: version,
            request_head,
            request_body,
            status,
            response_head,
            response_body,
            started_at_ms: str_of(e, "startedDateTime").and_then(parse_iso8601),
            duration_ms: e
                .get("time")
                .and_then(Value::as_f64)
                .filter(|t| t.is_finite() && *t >= 0.0)
                .map(|t| t.round() as i64),
            remote_ip: str_of(e, "serverIPAddress")
                .filter(|s| !s.is_empty())
                .map(|s| s.trim_matches(['[', ']']).to_owned()),
            note: Some(note.join("; ")),
        });
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// Burp saved items XML
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RawItem {
    fields: BTreeMap<String, String>,
    base64: BTreeMap<String, bool>,
    host_ip: Option<String>,
}

fn entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let n = name.strip_prefix('#')?;
            let code = match n.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => n.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

/// Restores CRLF line ends in a message head whose lines end in bare LF,
/// leaving the body untouched.
fn crlf_head(msg: &[u8]) -> Vec<u8> {
    if msg.windows(4).any(|w| w == b"\r\n\r\n") {
        return msg.to_vec();
    }
    let (head, body) = split_message(msg);
    let mut out = Vec::with_capacity(msg.len() + 32);
    for (i, &b) in head.iter().enumerate() {
        if b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out.extend_from_slice(body);
    out
}

/// Parses Burp's "Save items" XML (`<items><item>…</item></items>`).
pub(crate) fn parse_burp_items(text: &str) -> std::result::Result<Parsed, String> {
    let mut reader = Reader::from_str(text.trim_start_matches('\u{feff}'));
    let mut parsed = Parsed::default();
    let mut item: Option<RawItem> = None;
    let mut field: Option<String> = None;
    let mut value = String::new();
    let mut saw_items = false;
    let mut count = 0usize;
    loop {
        let event = reader
            .read_event()
            .map_err(|e| format!("not valid XML at byte {}: {e}", reader.buffer_position()))?;
        match event {
            Event::Start(e) => {
                let name = e.name().as_ref().to_owned();
                match (name.as_str(), item.is_some()) {
                    ("items", false) => saw_items = true,
                    ("item", false) => item = Some(RawItem::default()),
                    (_, true) if field.is_none() => {
                        if let Some(it) = item.as_mut() {
                            for attr in e.attributes().flatten() {
                                let key = attr.key.as_ref();
                                let val = attr
                                    .normalized_value(quick_xml::XmlVersion::default())
                                    .map(|v| v.into_owned())
                                    .unwrap_or_default();
                                if key == "base64" {
                                    it.base64.insert(name.clone(), val == "true");
                                } else if key == "ip" && name == "host" && !val.is_empty() {
                                    it.host_ip = Some(val);
                                }
                            }
                        }
                        field = Some(name);
                        value.clear();
                    }
                    _ => {}
                }
            }
            Event::Text(t) if field.is_some() => {
                value.push_str(&t);
            }
            Event::CData(t) if field.is_some() => {
                value.push_str(&t);
            }
            Event::GeneralRef(r) if field.is_some() => {
                let name = r.to_string();
                match entity(&name) {
                    Some(c) => value.push(c),
                    None => return Err(format!("unknown XML entity &{name};")),
                }
            }
            Event::End(e) => {
                let name = e.name().as_ref().to_owned();
                if field.as_deref() == Some(name.as_str()) {
                    if let Some(it) = item.as_mut() {
                        it.fields.insert(name, std::mem::take(&mut value));
                    }
                    field = None;
                } else if name == "item"
                    && let Some(it) = item.take()
                {
                    count += 1;
                    if parsed.entries.len() >= MAX_IMPORT_ENTRIES {
                        parsed.skipped += 1;
                    } else {
                        burp_item(it, count, &mut parsed);
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !saw_items {
        return Err("not Burp saved items: the root element is not <items>".to_owned());
    }
    Ok(parsed)
}

fn burp_item(it: RawItem, n: usize, parsed: &mut Parsed) {
    let get = |k: &str| it.fields.get(k).map(String::as_str).unwrap_or("");
    let bytes = |k: &str| -> std::result::Result<Vec<u8>, ()> {
        let raw = get(k);
        if it.base64.get(k).copied().unwrap_or(false) {
            let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
            B64.decode(cleaned).map_err(|_| ())
        } else {
            // XML readers may turn CRLF into LF; HTTP heads need CRLF back.
            Ok(crlf_head(raw.as_bytes()))
        }
    };
    let url = get("url");
    let from_url = split_url(url);
    let scheme = match get("protocol").to_ascii_lowercase().as_str() {
        "https" => Scheme::Https,
        "http" => Scheme::Http,
        _ => match &from_url {
            Some((s, ..)) => *s,
            None => {
                parsed.skipped += 1;
                parsed.warn(format!("Item {n} has no protocol or URL; skipped."));
                return;
            }
        },
    };
    let host = match get("host").trim() {
        "" => match &from_url {
            Some((_, h, ..)) => h.clone(),
            None => {
                parsed.skipped += 1;
                parsed.warn(format!("Item {n} has no host; skipped."));
                return;
            }
        },
        h => h.to_ascii_lowercase(),
    };
    let port = match get("port").trim().parse::<u16>() {
        Ok(p) => p,
        Err(_) => match &from_url {
            Some((_, _, p, _)) => *p,
            None => match scheme {
                Scheme::Http => 80,
                Scheme::Https => 443,
            },
        },
    };
    let Ok(request) = bytes("request") else {
        parsed.skipped += 1;
        parsed.warn(format!(
            "Item {n}: its request is not valid Base64; skipped."
        ));
        return;
    };
    if request.is_empty() {
        parsed.skipped += 1;
        parsed.warn(format!("Item {n} has no request; skipped."));
        return;
    }
    let (head, body) = split_message(&request);
    let line = first_line(head);
    let mut parts = line.split_whitespace();
    let method = match get("method").trim() {
        "" => parts.next().unwrap_or("GET").to_owned(),
        m => m.to_owned(),
    };
    let version = normal_version(line.split_whitespace().nth(2).unwrap_or("HTTP/1.1"));
    let path = match get("path") {
        _ if method == "CONNECT" => String::new(),
        "" => from_url
            .as_ref()
            .map_or_else(|| "/".to_owned(), |u| u.3.clone()),
        p => p.to_owned(),
    };
    let mut note = vec!["imported from Burp saved items".to_owned()];
    let (status, response_head, response_body) = match bytes("response") {
        Ok(resp) if !resp.is_empty() => {
            let (h, b) = split_message(&resp);
            let status = first_line(h)
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .or_else(|| get("status").trim().parse().ok());
            (status, Some(h.to_vec()), b.to_vec())
        }
        Ok(_) => (None, None, Vec::new()),
        Err(()) => {
            note.push("response not valid Base64; left out".to_owned());
            (None, None, Vec::new())
        }
    };
    let comment = get("comment").trim();
    if !comment.is_empty() {
        note.push(format!("Burp comment: {comment}"));
    }
    parsed.entries.push(Entry {
        scheme,
        host,
        port,
        method,
        path,
        http_version: version,
        request_head: head.to_vec(),
        request_body: body.to_vec(),
        status,
        response_head,
        response_body,
        started_at_ms: None,
        duration_ms: None,
        remote_ip: it.host_ip.clone(),
        note: Some(note.join("; ")),
    });
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

/// One stored exchange, as an export reads it.
#[derive(Debug, Clone)]
pub(crate) struct Stored {
    pub(crate) scheme: Scheme,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) http_version: String,
    pub(crate) started_at_ms: i64,
    pub(crate) duration_ms: Option<i64>,
    pub(crate) remote_ip: Option<String>,
    pub(crate) status: Option<u16>,
    pub(crate) mime: Option<String>,
    pub(crate) request_head: Vec<u8>,
    pub(crate) request_body: Vec<u8>,
    pub(crate) response_head: Option<Vec<u8>>,
    pub(crate) response_body: Vec<u8>,
    pub(crate) comment: Option<String>,
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // XML 1.0 cannot carry most control characters at all.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

/// CDATA cannot hold `]]>`; split it across two sections.
fn cdata(s: &str) -> String {
    format!("<![CDATA[{}]]>", xml_escape_cdata(s))
}

fn xml_escape_cdata(s: &str) -> String {
    s.chars()
        .map(|c| {
            if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect::<String>()
        .replace("]]>", "]]]]><![CDATA[>")
}

/// Writes Burp's saved-items XML, Base64 for every message so bytes survive.
pub(crate) fn write_burp_items(items: &[Stored], export_time: &str) -> String {
    let mut out = String::from("<?xml version=\"1.0\"?>\n");
    let _ = writeln!(out, "<items exportTime=\"{}\">", xml_escape(export_time));
    for s in items {
        let url = url_of(s.scheme, &s.host, s.port, &s.path);
        let mut request = s.request_head.clone();
        request.extend_from_slice(&s.request_body);
        let response = s.response_head.as_ref().map(|h| {
            let mut r = h.clone();
            r.extend_from_slice(&s.response_body);
            r
        });
        let ext = s
            .path
            .split(['?', '#'])
            .next()
            .and_then(|p| p.rsplit('/').next())
            .and_then(|f| f.rsplit_once('.').map(|(_, e)| e))
            .unwrap_or("null");
        out.push_str("  <item>\n");
        let _ = writeln!(
            out,
            "    <time>{}</time>",
            xml_escape(&format_iso8601(s.started_at_ms))
        );
        let _ = writeln!(out, "    <url>{}</url>", cdata(&url));
        let _ = writeln!(
            out,
            "    <host ip=\"{}\">{}</host>",
            xml_escape(s.remote_ip.as_deref().unwrap_or("")),
            xml_escape(&s.host)
        );
        let _ = writeln!(out, "    <port>{}</port>", s.port);
        let _ = writeln!(
            out,
            "    <protocol>{}</protocol>",
            match s.scheme {
                Scheme::Http => "http",
                Scheme::Https => "https",
            }
        );
        let _ = writeln!(out, "    <method>{}</method>", cdata(&s.method));
        let _ = writeln!(out, "    <path>{}</path>", cdata(&s.path));
        let _ = writeln!(out, "    <extension>{}</extension>", xml_escape(ext));
        let _ = writeln!(
            out,
            "    <request base64=\"true\">{}</request>",
            cdata(&B64.encode(&request))
        );
        let _ = writeln!(
            out,
            "    <status>{}</status>",
            s.status.map(|v| v.to_string()).unwrap_or_default()
        );
        let len = response.as_ref().map_or(0, Vec::len);
        let _ = writeln!(out, "    <responselength>{len}</responselength>");
        let _ = writeln!(
            out,
            "    <mimetype>{}</mimetype>",
            xml_escape(s.mime.as_deref().unwrap_or(""))
        );
        match &response {
            Some(r) => {
                let _ = writeln!(
                    out,
                    "    <response base64=\"true\">{}</response>",
                    cdata(&B64.encode(r))
                );
            }
            None => out.push_str("    <response base64=\"true\"></response>\n"),
        }
        let _ = writeln!(
            out,
            "    <comment>{}</comment>",
            xml_escape(s.comment.as_deref().unwrap_or(""))
        );
        out.push_str("  </item>\n");
    }
    out.push_str("</items>\n");
    out
}

fn har_header_list(head: &[u8]) -> Value {
    Value::Array(
        head_lines(head)
            .into_iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect(),
    )
}

fn har_query(path: &str) -> Value {
    let query = path.split_once('?').map_or("", |(_, q)| q);
    let query = query.split('#').next().unwrap_or(query);
    Value::Array(
        query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (n, v) = p.split_once('=').unwrap_or((p, ""));
                json!({ "name": n, "value": v })
            })
            .collect(),
    )
}

/// Text when the bytes are UTF-8, Base64 otherwise, as HAR's `content` holds it.
fn har_content(bytes: &[u8]) -> (String, Option<&'static str>) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (s.to_owned(), None),
        Err(_) => (B64.encode(bytes), Some("base64")),
    }
}

/// Writes a HAR 1.2 log. Response bodies are decoded from their
/// Content-Encoding, as HAR expects; request bodies are written as sent.
pub(crate) fn write_har(items: &[Stored], version: &str) -> String {
    let mut entries = Vec::with_capacity(items.len());
    for s in items {
        let url = url_of(s.scheme, &s.host, s.port, &s.path);
        let req_headers = har_header_list(&s.request_head);
        let mut request = json!({
            "method": s.method,
            "url": url,
            "httpVersion": s.http_version,
            "cookies": [],
            "headers": req_headers,
            "queryString": har_query(&s.path),
            "headersSize": s.request_head.len(),
            "bodySize": s.request_body.len(),
        });
        if !s.request_body.is_empty() {
            let mime = header(&s.request_head, "content-type")
                .map(|v| String::from_utf8_lossy(&v).into_owned())
                .unwrap_or_default();
            let (text, encoding) = har_content(&s.request_body);
            let mut post = json!({ "mimeType": mime, "text": text });
            if let Some(enc) = encoding {
                post["encoding"] = json!(enc);
            }
            request["postData"] = post;
        }
        let response = match &s.response_head {
            Some(head) => {
                let coding = header(head, "content-encoding");
                let decoded = decode_content(coding.as_deref(), &s.response_body, HAR_DECODE_LIMIT)
                    .ok()
                    .flatten();
                let body = decoded.as_deref().unwrap_or(&s.response_body);
                let (text, encoding) = har_content(body);
                let status_line = first_line(head);
                let reason = status_line.splitn(3, ' ').nth(2).unwrap_or("").to_owned();
                let mime = header(head, "content-type")
                    .map(|v| String::from_utf8_lossy(&v).into_owned())
                    .unwrap_or_default();
                let mut content = json!({ "size": body.len(), "mimeType": mime, "text": text });
                if let Some(enc) = encoding {
                    content["encoding"] = json!(enc);
                }
                if decoded.is_some() {
                    content["compression"] =
                        json!(s.response_body.len() as i64 - body.len() as i64);
                }
                let redirect = header(head, "location")
                    .map(|v| String::from_utf8_lossy(&v).into_owned())
                    .unwrap_or_default();
                json!({
                    "status": s.status.unwrap_or(0),
                    "statusText": reason,
                    "httpVersion": s.http_version,
                    "cookies": [],
                    "headers": har_header_list(head),
                    "content": content,
                    "redirectURL": redirect,
                    "headersSize": head.len(),
                    "bodySize": s.response_body.len(),
                })
            }
            None => json!({
                "status": 0,
                "statusText": "",
                "httpVersion": s.http_version,
                "cookies": [],
                "headers": [],
                "content": { "size": 0, "mimeType": "" },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": -1,
            }),
        };
        let time = s.duration_ms.unwrap_or(0).max(0);
        let mut entry = json!({
            "startedDateTime": format_iso8601(s.started_at_ms),
            "time": time,
            "request": request,
            "response": response,
            "cache": {},
            "timings": { "send": 0, "wait": time, "receive": 0 },
        });
        if let Some(ip) = &s.remote_ip {
            entry["serverIPAddress"] = json!(ip);
        }
        if let Some(c) = &s.comment {
            entry["comment"] = json!(c);
        }
        entries.push(entry);
    }
    let doc = json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "Aegis", "version": version },
            "entries": entries,
        }
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_owned())
}

/// Burp's issue type for an issue raised outside Burp's own checks
/// ("Extension generated issue"); Aegis findings carry this type so parsers
/// that key on it treat them as third-party issues.
const BURP_EXTERNAL_ISSUE_TYPE: u32 = 134_217_728;

/// One finding with the exchange that shows it, for the issues export.
#[derive(Debug, Clone)]
pub(crate) struct IssueEvidence {
    pub(crate) issue: ScanIssue,
    /// Every kept sighting; Burp's format has no occurrences, so they are
    /// listed in the issue detail.
    pub(crate) occurrences: Vec<aegis_model::ScanOccurrence>,
    pub(crate) scheme: Option<Scheme>,
    pub(crate) port: Option<u16>,
    pub(crate) request: Option<Vec<u8>>,
    pub(crate) response: Option<Vec<u8>>,
}

/// Most sightings an issue lists in Burp's issue detail.
const BURP_OCCURRENCES: usize = 100;

fn point_word(k: aegis_model::ScanPointKind) -> &'static str {
    use aegis_model::ScanPointKind;
    match k {
        ScanPointKind::Param => "parameter",
        ScanPointKind::Header => "header",
        ScanPointKind::Cookie => "cookie",
        ScanPointKind::Json => "JSON value",
        ScanPointKind::PathSegment => "path segment",
        ScanPointKind::Xml => "XML value",
    }
}

/// Writes findings in Burp's issues XML schema, one issue for each logical
/// issue, its sightings listed in the issue detail.
pub(crate) fn write_burp_issues(items: &[IssueEvidence], export_time: &str) -> String {
    use aegis_model::{ScanConfidence, ScanSeverity};
    let mut out = String::from("<?xml version=\"1.0\"?>\n");
    let _ = writeln!(out, "<issues exportTime=\"{}\">", xml_escape(export_time));
    for it in items {
        let f = &it.issue;
        let scheme = it.scheme.or(f.scheme).unwrap_or(Scheme::Https);
        let port = it.port.or(f.port).unwrap_or(match scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        });
        let origin = url_of(scheme, &f.host, port, "");
        let severity = match f.severity {
            ScanSeverity::High => "High",
            ScanSeverity::Medium => "Medium",
            ScanSeverity::Low => "Low",
            ScanSeverity::Info => "Information",
        };
        let confidence = match f.confidence {
            ScanConfidence::Certain => "Certain",
            ScanConfidence::Firm => "Firm",
            ScanConfidence::Tentative => "Tentative",
        };
        out.push_str("  <issue>\n");
        let _ = writeln!(out, "    <serialNumber>{}</serialNumber>", f.id);
        let _ = writeln!(out, "    <type>{BURP_EXTERNAL_ISSUE_TYPE}</type>");
        let _ = writeln!(out, "    <name>{}</name>", xml_escape(&visible(&f.title)));
        let _ = writeln!(out, "    <host ip=\"\">{}</host>", xml_escape(&origin));
        // Burp keys an issue on a path. An origin-wide issue (empty path) is
        // placed at its strongest sighting's path, or the root.
        let path = if f.path.is_empty() {
            it.occurrences.first().map_or_else(
                || "/".to_owned(),
                |o| aegis_store::normalise_path(&o.target),
            )
        } else {
            f.path.clone()
        };
        let location = match &f.point {
            Some(p) => format!("{path} [{} {}]", point_word(p.kind), p.name),
            None => path.clone(),
        };
        let _ = writeln!(out, "    <path>{}</path>", cdata(&visible(&path)));
        let _ = writeln!(
            out,
            "    <location>{}</location>",
            cdata(&visible(&location))
        );
        let _ = writeln!(out, "    <severity>{severity}</severity>");
        let _ = writeln!(out, "    <confidence>{confidence}</confidence>");
        // The background and remediation background describe the kind of
        // issue; what was seen here goes in the detail fields below.
        let about = aegis_proxy::issue_type(&f.kind);
        let _ = writeln!(
            out,
            "    <issueBackground>{}</issueBackground>",
            cdata(&visible(about.map_or(f.detail.as_str(), |t| t.background)))
        );
        let _ = writeln!(
            out,
            "    <remediationBackground>{}</remediationBackground>",
            cdata(&visible(
                about.map_or(f.remediation.as_str(), |t| t.remediation)
            ))
        );
        if let Some(cwe) = about.and_then(|t| t.cwe) {
            let _ = writeln!(
                out,
                "    <vulnerabilityClassifications>{}</vulnerabilityClassifications>",
                cdata(&format!(
                    "<ul><li><a href=\"{}\">CWE-{cwe}</a></li></ul>",
                    aegis_proxy::cwe_url(cwe)
                ))
            );
        }
        // Burp's format has no field for what became of an issue, so the
        // state leads the detail in one plain line.
        let mut detail = String::new();
        if let Some(at) = f.dismissed_at {
            let _ = writeln!(
                detail,
                "Dismissed by the tester {}.",
                crate::report::format_utc(at)
            );
        }
        if let Some(at) = f.fixed_at {
            let _ = writeln!(
                detail,
                "Marked as fixed by the tester {}.",
                crate::report::format_utc(at)
            );
        }
        if let Some(at) = f.retest_clean_at {
            let _ = writeln!(
                detail,
                "Not found in last scan ({}): an active scan sent this check to this place again and its answers showed it is gone.",
                crate::report::format_utc(at)
            );
        }
        if let Some(why) = &f.retest_note {
            let _ = writeln!(detail, "Not re-tested by the last scan: {why}.");
        }
        if f.retest_unproven {
            let _ = writeln!(detail, "{}", crate::report::UNPROVEN);
        }
        if about.is_some() {
            let _ = writeln!(detail, "{}", f.detail);
        }
        match &f.evidence {
            Some(ev) => {
                let _ = write!(detail, "Aegis check: {}. Evidence", f.kind);
                if let Some(ex) = f.evidence_exchange_id {
                    let _ = write!(detail, " (exchange {ex})");
                }
                let _ = write!(detail, ": {ev}");
            }
            None => {
                let _ = write!(detail, "Aegis check: {}.", f.kind);
            }
        }
        if f.evidence_deleted {
            detail.push_str(
                "\nThe exchange with this evidence was deleted from history. The request shown is \
                 the recorded one that the scan started from.",
            );
        }
        let total = u64::from(f.occurrences) + u64::from(f.occurrences_dropped);
        let _ = write!(
            detail,
            "\nSeen {total} time{}:",
            if total == 1 { "" } else { "s" }
        );
        for o in it.occurrences.iter().take(BURP_OCCURRENCES) {
            let _ = write!(detail, "\n- {}", crate::scan::mask_target(&o.target));
            if let Some(ex) = o.exchange_id {
                let _ = write!(detail, " (exchange {ex}");
                if let Some(probe) = o.evidence_exchange_id {
                    let _ = write!(detail, ", evidence in exchange {probe}");
                }
                detail.push(')');
            }
        }
        let listed = it.occurrences.len().min(BURP_OCCURRENCES) as u64;
        if total > listed {
            let _ = write!(detail, "\n- and {} more", total - listed);
        }
        let _ = writeln!(
            out,
            "    <issueDetail>{}</issueDetail>",
            cdata(&visible(&detail))
        );
        if about.is_some() {
            let _ = writeln!(
                out,
                "    <remediationDetail>{}</remediationDetail>",
                cdata(&visible(&f.remediation))
            );
        }
        if let Some(req) = &it.request {
            let req = &crate::scan::mask_request_line(req);
            out.push_str("    <requestresponse>\n");
            let _ = writeln!(
                out,
                "      <request method=\"{}\" base64=\"true\">{}</request>",
                xml_escape(first_line(req).split_whitespace().next().unwrap_or("")),
                cdata(&B64.encode(req))
            );
            if let Some(resp) = &it.response {
                let _ = writeln!(
                    out,
                    "      <response base64=\"true\">{}</response>",
                    cdata(&B64.encode(resp))
                );
            }
            out.push_str("      <responseRedirected>false</responseRedirected>\n");
            out.push_str("    </requestresponse>\n");
        }
        out.push_str("  </issue>\n");
    }
    out.push_str("</issues>\n");
    out
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn body(data: Vec<u8>) -> Option<CapturedBody> {
    if data.is_empty() {
        return None;
    }
    let size = data.len() as u64;
    Some(CapturedBody {
        data,
        size,
        truncated: false,
    })
}

/// How much of an imported body can be found by text search.
const MAX_SEARCH_BODY: usize = 1024 * 1024;

fn search_text(url: &str, head: &[u8], body: &[u8]) -> String {
    let mut text = String::from(url);
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(head));
    let part = &body[..body.len().min(MAX_SEARCH_BODY)];
    let readable = match std::str::from_utf8(part) {
        Ok(b) => Some(b),
        // Only the cut is inside a character: everything before it is text
        // (T-21).
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&part[..e.valid_up_to()]).ok(),
        Err(_) => None,
    };
    if let Some(b) = readable {
        text.push('\n');
        text.push_str(b);
    }
    text
}

impl Aegis {
    /// Records the exchanges of a HAR or Burp saved-items file in history as
    /// imported traffic. Each is marked in or out of scope by the project's
    /// current rules. Nothing is sent.
    pub async fn history_import(
        &self,
        id: &ProjectId,
        format: Option<String>,
        text: String,
    ) -> Result<HistoryImportReport> {
        let this = self.clone();
        let owned = id.clone();
        let result = async move {
            if text.len() > MAX_IMPORT_BYTES {
                return Err(error(
                    ErrorCode::LimitExceeded,
                    format!(
                        "the file is larger than {} MiB",
                        MAX_IMPORT_BYTES / (1024 * 1024)
                    ),
                ));
            }
            let format = match format.as_deref() {
                Some(name) => Format::parse(name).ok_or_else(|| {
                    error(
                        ErrorCode::InvalidInput,
                        format!("unknown import format: {name}"),
                    )
                })?,
                None => detect(&text).ok_or_else(|| {
                    error(
                        ErrorCode::InvalidInput,
                        "the file is neither HAR nor Burp XML",
                    )
                })?,
            };
            let parsed = blocking(move || {
                match format {
                    Format::Har => parse_har(&text),
                    Format::BurpItems => parse_burp_items(&text),
                }
                .map_err(|m| error(ErrorCode::InvalidInput, m))
            })
            .await?;
            // Decided on the path too: a rule can include or exclude one (T-6).
            let mut in_scope = this.scope_checker(&owned)?;
            let scoped: Vec<_> = parsed
                .entries
                .into_iter()
                .map(|e| {
                    let url = url_of(e.scheme, &e.host, e.port, crate::path_only(&e.path));
                    let allowed = in_scope(url);
                    (e, allowed)
                })
                .collect();
            let db = this.db(&owned)?;
            let imported_at = now_ms();
            let skipped = parsed.skipped;
            let warnings = parsed.warnings;
            blocking(move || {
                let mut imported = 0u32;
                let mut in_scope = 0u32;
                for (e, scope) in scoped {
                    let url = url_of(e.scheme, &e.host, e.port, &e.path);
                    let request = CapturedRequest {
                        source: ExchangeSource::Import,
                        started_at: e.started_at_ms.unwrap_or(imported_at),
                        scheme: e.scheme,
                        host: e.host.clone(),
                        port: e.port,
                        http_version: e.http_version.clone(),
                        method: e.method.clone(),
                        path: e.path.clone(),
                        search_text: search_text(&url, &e.request_head, &e.request_body),
                        head: e.request_head,
                        body: body(e.request_body),
                        in_scope: scope,
                        original: None,
                        note: e.note,
                    };
                    let exchange = db.begin_exchange(&request).map_err(from_store)?;
                    let response = match e.response_head {
                        Some(head) => {
                            let mime = header(&head, "content-type").and_then(|v| {
                                let t = String::from_utf8_lossy(&v).to_ascii_lowercase();
                                t.split(';').next().map(|m| m.trim().to_owned())
                            });
                            CapturedResponse {
                                duration_ms: e.duration_ms,
                                hold_ms: None,
                                upstream: None,
                                remote_ip: e.remote_ip,
                                http_version: Some(e.http_version),
                                status: e.status,
                                mime,
                                search_text: search_text("", &head, &e.response_body),
                                head: Some(head),
                                body: body(e.response_body),
                                original: None,
                                note: None,
                                error: None,
                            }
                        }
                        None => CapturedResponse {
                            duration_ms: e.duration_ms,
                            hold_ms: None,
                            upstream: None,
                            remote_ip: e.remote_ip,
                            http_version: None,
                            status: None,
                            mime: None,
                            head: None,
                            body: None,
                            original: None,
                            note: Some("the file holds no response".to_owned()),
                            error: None,
                            search_text: String::new(),
                        },
                    };
                    db.complete_exchange(exchange, &response)
                        .map_err(from_store)?;
                    imported += 1;
                    if scope {
                        in_scope += 1;
                    }
                }
                Ok(HistoryImportReport {
                    format: format.label().to_owned(),
                    imported,
                    in_scope,
                    skipped,
                    warnings,
                })
            })
            .await
        }
        .await;
        self.audited("history_import", Some(id), result)
    }

    /// Writes the named exchanges (or the whole history, up to the cap) as
    /// HAR or Burp saved-items XML.
    pub async fn history_export(
        &self,
        id: &ProjectId,
        exchange_ids: Option<Vec<i64>>,
        format: String,
    ) -> Result<String> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            let format = Format::parse(&format).ok_or_else(|| {
                error(
                    ErrorCode::InvalidInput,
                    format!("unknown export format: {format}"),
                )
            })?;
            let db = this.db(&owned)?;
            let ids = match exchange_ids {
                Some(mut v) => {
                    v.sort_unstable();
                    v.dedup();
                    if v.len() > MAX_EXPORT_ENTRIES {
                        return Err(error(
                            ErrorCode::LimitExceeded,
                            format!("export at most {MAX_EXPORT_ENTRIES} exchanges at once"),
                        ));
                    }
                    v
                }
                None => {
                    let filter = aegis_store::HistoryFilter::default();
                    let mut ids = Vec::new();
                    let mut cursor = None;
                    loop {
                        let page = db.history(&filter, cursor, 500).map_err(from_store)?;
                        ids.extend(page.entries.iter().map(|e| e.id));
                        match page.next {
                            Some(next) if ids.len() < MAX_EXPORT_ENTRIES => cursor = Some(next),
                            _ => break,
                        }
                    }
                    ids.truncate(MAX_EXPORT_ENTRIES);
                    ids.sort_unstable();
                    ids
                }
            };
            let mut items = Vec::with_capacity(ids.len());
            for ex in ids {
                let detail = match db.exchange_detail(ex) {
                    Ok(d) => d,
                    Err(aegis_store::StoreError::NotFound) => continue,
                    Err(e) => return Err(from_store(e)),
                };
                let e = &detail.entry;
                items.push(Stored {
                    scheme: e.scheme,
                    host: e.host.clone(),
                    port: e.port,
                    method: e.method.clone(),
                    path: e.path.clone(),
                    http_version: e.http_version.clone(),
                    started_at_ms: e.started_at,
                    duration_ms: e.duration_ms,
                    remote_ip: e.remote_ip.clone(),
                    status: e.status,
                    mime: e.mime.clone(),
                    request_head: detail.request_head.clone(),
                    request_body: detail
                        .request_body
                        .as_ref()
                        .map(|b| b.data.clone())
                        .unwrap_or_default(),
                    response_head: detail.response_head.clone(),
                    response_body: detail
                        .response_body
                        .as_ref()
                        .map(|b| b.data.clone())
                        .unwrap_or_default(),
                    comment: e.comment.clone().or_else(|| e.note.clone()),
                });
            }
            let when = format_iso8601(now_ms());
            Ok(match format {
                Format::Har => write_har(&items, env!("CARGO_PKG_VERSION")),
                Format::BurpItems => write_burp_items(&items, &when),
            })
        })
        .await;
        self.audited("history_export", Some(id), result)
    }
}

/// Every finding, with the request and response that show it, in Burp's
/// issues XML schema. For what an active scan found that is the probe, not
/// the recorded exchange the probe was made from.
pub(crate) fn burp_issues_xml(
    db: &ProjectDb,
    findings: Vec<crate::report::ReportIssue>,
) -> Result<String> {
    let mut items = Vec::with_capacity(findings.len());
    for crate::report::ReportIssue { issue, occurrences } in findings {
        let detail = match issue.evidence_exchange_id.or(issue.exchange_id) {
            Some(ex) => match db.exchange_detail(ex) {
                Ok(d) => Some(d),
                Err(aegis_store::StoreError::NotFound) => None,
                Err(e) => return Err(from_store(e)),
            },
            None => None,
        };
        let (scheme, port, request, response) = match detail {
            Some(d) => {
                let mut req = d.request_head.clone();
                if let Some(b) = &d.request_body {
                    req.extend_from_slice(&b.data);
                }
                let resp = d.response_head.as_ref().map(|h| {
                    let mut r = h.clone();
                    if let Some(b) = &d.response_body {
                        r.extend_from_slice(&b.data);
                    }
                    r
                });
                (Some(d.entry.scheme), Some(d.entry.port), Some(req), resp)
            }
            None => (None, None, None, None),
        };
        items.push(IssueEvidence {
            issue,
            occurrences,
            scheme,
            port,
            request,
            response,
        });
    }
    Ok(write_burp_issues(&items, &format_iso8601(now_ms())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_split_into_origin_and_path() {
        assert_eq!(
            split_url("https://Lab.Test/a/b?x=1#frag"),
            Some((Scheme::Https, "lab.test".into(), 443, "/a/b?x=1".into()))
        );
        assert_eq!(
            split_url("http://lab.test:8080"),
            Some((Scheme::Http, "lab.test".into(), 8080, "/".into()))
        );
        assert_eq!(
            split_url("http://[::1]:9000/p"),
            Some((Scheme::Http, "::1".into(), 9000, "/p".into()))
        );
        assert_eq!(split_url("http://lab.test?q=1").unwrap().3, "/?q=1");
        assert_eq!(split_url("HTTPS://lab.test/x").unwrap().0, Scheme::Https);
        assert_eq!(split_url("ftp://lab.test/"), None);
        assert_eq!(split_url("https://"), None);
    }

    #[test]
    fn iso_dates_round_trip() {
        assert_eq!(parse_iso8601("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601("1970-01-01T05:30:00.250+05:30"), Some(250));
        let ms = parse_iso8601("2026-12-15T15:05:18.123Z").unwrap();
        assert_eq!(format_iso8601(ms), "2026-12-15T15:05:18.123Z");
        assert_eq!(
            parse_iso8601("2024-02-29T23:59:59-0100")
                .map(format_iso8601)
                .as_deref(),
            Some("2024-03-01T00:59:59.000Z")
        );
        assert_eq!(parse_iso8601("15 Dec 2026"), None);
    }

    const HAR: &str = r#"{"log":{"version":"1.2","creator":{"name":"Firefox","version":"128"},"entries":[
      {"startedDateTime":"2026-12-15T10:00:00.000Z","time":42.4,"serverIPAddress":"10.0.0.5",
       "request":{"method":"POST","url":"https://lab.test/login?next=%2F","httpVersion":"HTTP/2",
         "headers":[{"name":":authority","value":"lab.test"},{"name":"content-type","value":"application/x-www-form-urlencoded"},{"name":"content-length","value":"99"}],
         "postData":{"mimeType":"application/x-www-form-urlencoded","text":"user=a&pass=b"}},
       "response":{"status":302,"statusText":"Found","httpVersion":"HTTP/2",
         "headers":[{"name":"location","value":"/"},{"name":"content-encoding","value":"gzip"}],
         "content":{"size":2,"mimeType":"text/html","text":"aGk=","encoding":"base64"}}},
      {"request":{"method":"GET","url":"wss://lab.test/socket","headers":[]},"response":{"status":101}},
      {"request":{"method":"GET","url":"http://lab.test:8080/","httpVersion":"HTTP/1.1","headers":[]},"response":{"status":0}}
    ]}}"#;

    #[test]
    fn har_entries_become_wire_messages() {
        let p = parse_har(HAR).unwrap();
        assert_eq!(p.entries.len(), 2);
        assert_eq!(p.skipped, 1, "the wss entry is skipped");
        let e = &p.entries[0];
        assert_eq!(
            (e.scheme, e.host.as_str(), e.port),
            (Scheme::Https, "lab.test", 443)
        );
        assert_eq!(e.path, "/login?next=%2F");
        assert_eq!(e.http_version, "HTTP/2");
        let head = String::from_utf8(e.request_head.clone()).unwrap();
        assert!(
            head.starts_with("POST /login?next=%2F HTTP/1.1\r\nHost: lab.test\r\n"),
            "{head}"
        );
        assert!(
            head.contains("content-length: 13\r\n"),
            "length follows the body: {head}"
        );
        assert!(!head.contains(":authority"));
        assert_eq!(e.request_body, b"user=a&pass=b");
        assert_eq!(e.status, Some(302));
        assert_eq!(e.response_body, b"hi");
        let rhead = String::from_utf8(e.response_head.clone().unwrap()).unwrap();
        assert!(rhead.starts_with("HTTP/1.1 302 Found\r\n"));
        assert!(
            !rhead.to_ascii_lowercase().contains("content-encoding"),
            "{rhead}"
        );
        assert!(rhead.contains("Content-Length: 2\r\n"));
        assert!(
            e.note
                .as_deref()
                .unwrap()
                .contains("Content-Encoding removed")
        );
        assert_eq!(e.duration_ms, Some(42));
        assert_eq!(e.remote_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.started_at_ms, parse_iso8601("2026-12-15T10:00:00Z"));
        // A request with no answer keeps no response.
        assert_eq!(p.entries[1].status, None);
        assert_eq!(p.entries[1].port, 8080);
    }

    #[test]
    fn har_that_is_not_har_is_refused() {
        assert!(parse_har("{\"log\":{}}").is_err());
        assert!(parse_har("<items/>").is_err());
    }

    fn stored() -> Stored {
        Stored {
            scheme: Scheme::Https,
            host: "lab.test".into(),
            port: 8443,
            method: "POST".into(),
            path: "/a.php?x=1".into(),
            http_version: "HTTP/1.1".into(),
            started_at_ms: 1_765_000_000_000,
            duration_ms: Some(7),
            remote_ip: Some("10.0.0.5".into()),
            status: Some(200),
            mime: Some("text/html".into()),
            request_head:
                b"POST /a.php?x=1 HTTP/1.1\r\nHost: lab.test:8443\r\nContent-Length: 5\r\n\r\n"
                    .to_vec(),
            request_body: vec![0xff, 0x00, b']', b']', b'>'],
            response_head: Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_vec()),
            response_body: b"<b>ok & ]]> done</b>".to_vec(),
            comment: Some("note <1>".into()),
        }
    }

    #[test]
    fn burp_items_round_trip_byte_for_byte() {
        let s = stored();
        let xml = write_burp_items(std::slice::from_ref(&s), "2026-12-15T00:00:00.000Z");
        let p = parse_burp_items(&xml).unwrap();
        assert_eq!(p.entries.len(), 1, "{:?}", p.warnings);
        let e = &p.entries[0];
        assert_eq!(
            (e.scheme, e.host.as_str(), e.port),
            (Scheme::Https, "lab.test", 8443)
        );
        assert_eq!(e.method, "POST");
        assert_eq!(e.path, "/a.php?x=1");
        assert_eq!(e.request_head, s.request_head);
        assert_eq!(e.request_body, s.request_body);
        assert_eq!(e.response_head, s.response_head);
        assert_eq!(e.response_body, s.response_body);
        assert_eq!(e.status, Some(200));
        assert_eq!(e.remote_ip.as_deref(), Some("10.0.0.5"));
        assert!(
            e.note
                .as_deref()
                .unwrap()
                .contains("Burp comment: note <1>")
        );
    }

    #[test]
    fn burp_items_written_by_burp_parse() {
        // The shape Burp's "Save items" writes, with plain-text and Base64 fields.
        let xml = "<?xml version=\"1.0\"?>\n<!DOCTYPE items [\n<!ELEMENT items (item*)>\n]>\n\
            <items burpVersion=\"2026.11.3\" exportTime=\"Mon Dec 15 10:00:00 IST 2026\">\
            <item><time>Mon Dec 15 10:00:00 IST 2026</time>\
            <url><![CDATA[http://lab.test/s?q=a&b=c]]></url>\
            <host ip=\"127.0.0.1\">lab.test</host><port>80</port><protocol>http</protocol>\
            <method><![CDATA[GET]]></method><path><![CDATA[/s?q=a&b=c]]></path>\
            <extension>null</extension>\
            <request base64=\"false\"><![CDATA[GET /s?q=a&b=c HTTP/1.1\r\nHost: lab.test\r\n\r\n]]></request>\
            <status>404</status><responselength>0</responselength><mimetype></mimetype>\
            <response base64=\"true\"><![CDATA[SFRUUC8xLjEgNDA0IE5vdCBGb3VuZA0KDQo=]]></response>\
            <comment>a &amp; b</comment></item></items>";
        let p = parse_burp_items(xml).unwrap();
        assert_eq!(p.entries.len(), 1, "{:?}", p.warnings);
        let e = &p.entries[0];
        assert_eq!(e.scheme, Scheme::Http);
        assert_eq!(e.path, "/s?q=a&b=c");
        assert_eq!(e.status, Some(404));
        assert_eq!(
            e.request_head,
            b"GET /s?q=a&b=c HTTP/1.1\r\nHost: lab.test\r\n\r\n"
        );
        assert!(e.note.as_deref().unwrap().contains("a & b"));
    }

    #[test]
    fn burp_items_refuse_other_xml_and_bad_base64() {
        assert!(parse_burp_items("<issues></issues>").is_err());
        let bad = "<items><item><protocol>http</protocol><host>a</host>\
            <request base64=\"true\">!!!</request></item></items>";
        let p = parse_burp_items(bad).unwrap();
        assert_eq!(p.entries.len(), 0);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn har_export_reads_back_as_the_same_exchanges() {
        let mut s = stored();
        s.request_body = b"x=1".to_vec();
        s.request_head =
            b"POST /a.php?x=1 HTTP/1.1\r\nHost: lab.test:8443\r\nContent-Length: 3\r\n\r\n"
                .to_vec();
        s.response_body = b"done".to_vec();
        let har = write_har(&[s.clone()], "0.11.0");
        let p = parse_har(&har).unwrap();
        assert_eq!(p.entries.len(), 1);
        let e = &p.entries[0];
        assert_eq!(
            (e.host.as_str(), e.port, e.path.as_str()),
            ("lab.test", 8443, "/a.php?x=1")
        );
        assert_eq!(e.request_body, b"x=1");
        assert_eq!(e.response_body, b"done");
        assert_eq!(e.started_at_ms, Some(s.started_at_ms));
        let v: Value = serde_json::from_str(&har).unwrap();
        assert_eq!(v["log"]["creator"]["name"], "Aegis");
        assert_eq!(
            v["log"]["entries"][0]["request"]["queryString"][0]["name"],
            "x"
        );
    }

    #[test]
    fn har_export_decodes_gzip_and_base64s_binary() {
        let mut s = stored();
        s.response_head = Some(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec());
        // gzip of "hello"
        s.response_body = vec![
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0x07, 0x00, 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00, 0x00,
        ];
        let v: Value = serde_json::from_str(&write_har(&[s], "0")).unwrap();
        let content = &v["log"]["entries"][0]["response"]["content"];
        assert_eq!(content["text"], "hello");
        let req = &v["log"]["entries"][0]["request"]["postData"];
        assert_eq!(req["encoding"], "base64");
    }

    #[test]
    fn burp_issues_xml_has_burps_shape() {
        use aegis_model::{ScanConfidence, ScanSeverity};
        let issue = ScanIssue {
            id: 7,
            kind: "reflected-input".into(),
            severity: ScanSeverity::High,
            confidence: ScanConfidence::Firm,
            title: "Input reflected <unencoded>".into(),
            detail: "d".into(),
            remediation: "r".into(),
            scheme: Some(Scheme::Http),
            host: "lab.test".into(),
            port: Some(8080),
            path: "/s".into(),
            point: Some(aegis_model::ScanPoint {
                kind: aegis_model::ScanPointKind::Param,
                name: "q".into(),
            }),
            exchange_id: Some(1),
            evidence: Some("aegz1\"'<>\u{202e}".into()),
            occurrences: 2,
            occurrences_dropped: 0,
            created_at: 0,
            last_seen_at: 0,
            retest_clean_at: None,
            retest_note: None,
            retest_unproven: false,
            fixed_at: None,
            dismissed_at: None,
            evidence_exchange_id: None,
            evidence_deleted: false,
        };
        let seen = |target: &str| aegis_model::ScanOccurrence {
            id: 1,
            issue_id: 7,
            exchange_id: Some(1),
            target: target.into(),
            severity: ScanSeverity::High,
            confidence: ScanConfidence::Firm,
            detail: "d".into(),
            evidence: None,
            first_seen_at: 0,
            last_seen_at: 0,
            evidence_exchange_id: None,
            evidence_deleted: false,
        };
        let xml = write_burp_issues(
            &[IssueEvidence {
                issue,
                occurrences: vec![seen("/s?q=1"), seen("/s?q=2")],
                scheme: Some(Scheme::Http),
                port: Some(8080),
                request: Some(b"GET /s?q=1 HTTP/1.1\r\n\r\n".to_vec()),
                response: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
            }],
            "t",
        );
        assert!(
            xml.contains("<host ip=\"\">http://lab.test:8080</host>"),
            "{xml}"
        );
        assert!(xml.contains("<severity>High</severity>"));
        assert!(xml.contains("<confidence>Firm</confidence>"));
        assert!(xml.contains("<name>Input reflected &lt;unencoded&gt;</name>"));
        assert!(xml.contains("<request method=\"GET\" base64=\"true\">"));
        // The kind's background, its CWE, and what was seen here apart.
        assert!(xml.contains("<issueBackground><![CDATA[A value from the request is written"));
        assert!(xml.contains("https://cwe.mitre.org/data/definitions/79.html\">CWE-79</a>"));
        assert!(xml.contains("<issueDetail><![CDATA[d\nAegis check: reflected-input."));
        assert!(xml.contains("<remediationDetail><![CDATA[r]]></remediationDetail>"));
        // One issue, its two sightings listed, hidden characters shown.
        assert_eq!(xml.matches("<issue>").count(), 1);
        assert!(xml.contains("<location><![CDATA[/s [parameter q]]]></location>"));
        assert!(xml.contains("Seen 2 times:\n- /s?q=1 (exchange 1)\n- /s?q=2 (exchange 1)"));
        assert!(!xml.contains('\u{202e}'));
        assert!(xml.contains("\\u{202E}"));
        // Well-formed: it parses as XML end to end.
        let mut r = Reader::from_str(&xml);
        loop {
            match r.read_event() {
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => panic!("not well-formed: {e}"),
            }
        }
    }

    #[test]
    fn detect_tells_json_from_xml() {
        assert_eq!(detect(" {\"log\":1}"), Some(Format::Har));
        assert_eq!(detect("\u{feff}<?xml"), Some(Format::BurpItems));
        assert_eq!(detect("GET /"), None);
    }

    #[test]
    fn a_body_cut_inside_a_character_is_still_searchable() {
        for lead in ["", "x"] {
            let body = format!("{lead}needle {}", "é".repeat(MAX_SEARCH_BODY / 2));
            let text = search_text("https://a.test/", b"", body.as_bytes());
            assert!(text.contains("needle"), "{lead:?}");
        }
        assert!(!search_text("u", b"", b"needle \xff\xff").contains("needle"));
    }
}
