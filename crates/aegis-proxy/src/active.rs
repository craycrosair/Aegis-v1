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
/// percent-encoded the same way; the difference matters only to the caller,
/// which recomputes Content-Length when a body point changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    Query,
    Body,
}

/// One parameter in a request, with the byte range of its raw value so a probe
/// can replace just that span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point {
    pub name: String,
    pub location: Where,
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

/// The insertion points of a request: every query parameter, and — for a
/// form-urlencoded body — every body parameter too, each with the byte range
/// of its value.
pub fn insertion_points(request: &[u8]) -> Vec<Point> {
    let mut points = Vec::new();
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
        && request_header(&request[..bs], "content-type").is_some_and(|v| {
            v.to_ascii_lowercase()
                .contains("application/x-www-form-urlencoded")
        })
    {
        let body = &request[bs..];
        parse_pairs(bs, body, Where::Body, &mut points);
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
            marker: marker.clone(),
        });
        // SQL error: a single quote.
        out.push(Probe {
            check: Check::SqlError,
            point: point.name.clone(),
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
            point: point.name.clone(),
            request: place(request, point, &ssti),
            marker: marker.clone(),
        });
        // Command injection, time-free: shell arithmetic in a substitution. If
        // the value reaches a shell unquoted, the product appears in the body.
        let cmdi = format!("{marker}$(({CMDI_A}*{CMDI_B}))");
        out.push(Probe {
            check: Check::CommandInjection,
            point: point.name.clone(),
            request: place(request, point, &cmdi),
            marker: marker.clone(),
        });
        // Header injection: a CRLF and a marked header in the value. place()
        // percent-encodes it to %0D%0A..., so a server that writes the decoded
        // value into a response header lets our header appear in the answer.
        let crlf = format!("{marker}\r\naegiscrlf-{marker}: 1");
        out.push(Probe {
            check: Check::HeaderInjection,
            point: point.name.clone(),
            request: place(request, point, &crlf),
            marker: marker.clone(),
        });
        // Path traversal: climb to a file every Unix host has and read it back.
        out.push(Probe {
            check: Check::PathTraversal,
            point: point.name.clone(),
            request: place(request, point, TRAVERSAL_UNIX),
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

/// Finds `needle` close after an occurrence of `marker`, within `window` bytes
/// of the marker's end. Returns the index of the needle. This confirms the
/// response carried our marked input *and* an evaluated result beside it,
/// rather than the needle turning up somewhere unrelated in the page.
fn near(body: &str, marker: &str, needle: &str, window: usize) -> Option<usize> {
    for (m, _) in body.match_indices(marker) {
        let from = m + marker.len();
        let to = (from + window).min(body.len());
        if let Some(slice) = body.get(from..to)
            && let Some(rel) = slice.find(needle)
        {
            return Some(from + rel);
        }
    }
    None
}

/// True when a line of the body looks like a Unix `/etc/passwd`: a name field
/// followed later by `:0:0:` (root's uid and gid).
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
            // The breakout characters reflected raw next to the marker mean the
            // input is placed into HTML without encoding.
            let raw = format!("{}\"'<>", probe.marker);
            if let Some(at) = body.find(&raw) {
                return Some(Hit {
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
                });
            }
            // The breakout was encoded, but the marker still came back in HTML.
            // Worth a look: reflection points are where XSS tends to hide.
            let at = body.find(&probe.marker)?;
            Some(Hit {
                severity: ScanSeverity::Info,
                confidence: ScanConfidence::Tentative,
                title: "Input reflected into the HTML response".to_string(),
                detail: format!(
                    "The value of `{}` came back in an HTML response. The breakout characters were \
                     encoded here, but reflected values are worth reviewing for cross-site \
                     scripting in other contexts (attributes, script blocks, event handlers).",
                    probe.point
                ),
                remediation:
                    "Confirm the value is encoded for every context it is placed in, and set a \
                     Content-Security-Policy."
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
            let at = looks_like_passwd(&body)?;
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
        Check::PathTraversal => looks_like_passwd(&String::from_utf8_lossy(base)).is_some(),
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
        assert_eq!(info.confidence, ScanConfidence::Tentative);
        // No reflection at all does not fire.
        let gone = b"<div>nothing here</div>";
        assert!(detect(&probe, Some(200), html, gone).is_none());
        // Not HTML does not fire, even with the marker present.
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
        assert!(insertion_points(req).is_empty());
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
}
