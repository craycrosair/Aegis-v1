// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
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

use aegis_model::{ScanConfidence, ScanSeverity};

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

/// The kind of active check a probe belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    ReflectedHtml,
    SqlError,
    OpenRedirect,
}

impl Check {
    pub fn kind(self) -> &'static str {
        match self {
            Check::ReflectedHtml => "reflected-input",
            Check::SqlError => "sql-error",
            Check::OpenRedirect => "open-redirect",
        }
    }
}

/// One query parameter in a request, with the byte range of its raw value so a
/// probe can replace just that span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point {
    pub name: String,
    value_start: usize,
    value_end: usize,
}

/// A request to send and how to read its answer.
#[derive(Debug, Clone)]
pub struct Probe {
    pub check: Check,
    pub point: String,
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

/// The query parameters of a request, each with the byte range of its value.
pub fn insertion_points(request: &[u8]) -> Vec<Point> {
    let Some((start, end)) = target_span(request) else {
        return Vec::new();
    };
    let target = &request[start..end];
    let Some(q) = target.iter().position(|&b| b == b'?') else {
        return Vec::new();
    };
    let query_start = start + q + 1;
    let query = &request[query_start..end];
    let mut points = Vec::new();
    let mut i = 0usize;
    for pair in query.split(|&b| b == b'&') {
        let pair_len = pair.len();
        if !pair.is_empty() {
            let eq = pair.iter().position(|&b| b == b'=');
            if let Some(eq) = eq {
                let name = String::from_utf8_lossy(&pair[..eq]).into_owned();
                let value_start = query_start + i + eq + 1;
                let value_end = query_start + i + pair_len;
                points.push(Point {
                    name,
                    value_start,
                    value_end,
                });
            }
        }
        i += pair_len + 1; // step past the '&'
        if points.len() >= MAX_INSERTION_POINTS {
            break;
        }
    }
    points
}

/// Replaces a point's value with `raw`, percent-encoded.
fn place(request: &[u8], point: &Point, raw: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(request.len() + raw.len());
    out.extend_from_slice(&request[..point.value_start]);
    out.extend_from_slice(percent_encode(raw).as_bytes());
    out.extend_from_slice(&request[point.value_end..]);
    out
}

/// Builds the probes for one request. `seq` makes each reflection marker unique
/// across the whole run.
pub fn probes(request: &[u8], seq: &mut u64) -> Vec<Probe> {
    let points = insertion_points(request);
    let mut out = Vec::new();
    for point in &points {
        let id = *seq;
        *seq += 1;
        let marker = format!("aegz{id}");
        // Reflected HTML: the marker plus the characters that would break out
        // of an HTML attribute or element, to see whether they come back raw.
        let reflected_value = format!("{marker}\"'<>");
        out.push(Probe {
            check: Check::ReflectedHtml,
            point: point.name.clone(),
            request: place(request, point, &reflected_value),
            marker,
        });
        // SQL error: a single quote.
        out.push(Probe {
            check: Check::SqlError,
            point: point.name.clone(),
            request: place(request, point, "aegis'\""),
            marker: String::new(),
        });
        if REDIRECT_NAMES.contains(&point.name.to_ascii_lowercase().as_str()) {
            out.push(Probe {
                check: Check::OpenRedirect,
                point: point.name.clone(),
                request: place(request, point, REDIRECT_PROBE),
                marker: String::new(),
            });
        }
    }
    out
}

fn snippet(haystack: &str, at: usize) -> String {
    let start = at.saturating_sub(24);
    let end = (at + 48).min(haystack.len());
    haystack
        .get(start..end)
        .unwrap_or("")
        .replace(['\n', '\r'], " ")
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
            // The breakout characters reflected raw next to the marker mean the
            // input is placed into HTML without encoding.
            let raw = format!("{}\"'<>", probe.marker);
            let at = body.find(&raw)?;
            Some(Hit {
                severity: ScanSeverity::High,
                confidence: ScanConfidence::Firm,
                title: "Input reflected into HTML without encoding".to_string(),
                detail: format!(
                    "The value of `{}` came back in an HTML response with its quotes and angle \
                     brackets unchanged, so a crafted value could add markup or script \
                     (cross-site scripting).",
                    probe.point
                ),
                remediation:
                    "Encode user input for the HTML context it is placed in (element text, \
                     attribute value, script or URL), and set a Content-Security-Policy."
                        .to_string(),
                evidence: Some(snippet(&body, at)),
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
    }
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
        // Reflected + sql per point (no redirect names here) = 4.
        assert_eq!(ps.len(), 4);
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
        assert!(detect(&probe, Some(200), html, body.as_bytes()).is_some());
        // Encoded reflection does not fire.
        let safe = format!("<div>{}&quot;&#39;&lt;&gt;</div>", probe.marker);
        assert!(detect(&probe, Some(200), html, safe.as_bytes()).is_none());
        // Not HTML does not fire.
        let json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        assert!(detect(&probe, Some(200), json, body.as_bytes()).is_none());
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
}
