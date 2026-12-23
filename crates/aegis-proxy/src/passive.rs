// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Passive scan checks: things a response says about itself, found without
//! sending anything of our own. Each check reads one exchange and reports
//! issues that need no probing to confirm — missing security headers, weak
//! cookie flags, version banners, cleartext password forms and the like.
//!
//! The checks are deliberately low on false positives: a check fires only when
//! the evidence is in the exchange itself.

use aegis_model::{ScanConfidence, ScanPoint, ScanPointKind, ScanSeverity};

/// Longest response body a passive check will read, so a huge download does
/// not stall a scan. HTML findings past this are missed, not guessed.
pub const MAX_PASSIVE_BODY: usize = 2 * 1024 * 1024;

/// One exchange laid out for the checks. Heads and bodies are the decoded
/// bytes; the body is already content-decoded by the caller.
#[derive(Debug, Clone, Copy)]
pub struct Observed<'a> {
    pub https: bool,
    pub host: &'a str,
    pub path: &'a str,
    pub status: Option<u16>,
    pub request_head: &'a [u8],
    pub response_head: &'a [u8],
    pub response_body: &'a [u8],
}

/// One passive issue. The location (host, path, exchange) is added by the
/// caller, which knows the exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    pub severity: ScanSeverity,
    pub confidence: ScanConfidence,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    pub evidence: Option<String>,
    /// The cookie, header or parameter the issue is about, when it is about
    /// one: two cookies with the same weakness are two issues.
    pub point: Option<ScanPoint>,
}

impl Finding {
    /// An error page that shows a database's message and no other error: what
    /// an SQL issue at the same place already says.
    #[must_use]
    pub fn is_database_error(&self) -> bool {
        self.kind == "error-disclosure"
            && self
                .evidence
                .as_deref()
                .is_some_and(|e| DATABASE_ERRORS.contains(&e))
    }

    fn at(mut self, kind: ScanPointKind, name: &str) -> Self {
        self.point = Some(ScanPoint {
            kind,
            name: name.to_owned(),
        });
        self
    }
}

/// Every header value for a name, in order, read case-insensitively. The head
/// is the raw start line and header lines; the first line is skipped.
fn headers<'a>(head: &'a [u8], name: &str) -> Vec<&'a str> {
    head.split(|&b| b == b'\n')
        .skip(1)
        .filter_map(|line| {
            let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
        .collect()
}

fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    headers(head, name).into_iter().next()
}

fn has(head: &[u8], name: &str) -> bool {
    header(head, name).is_some()
}

fn is_html(head: &[u8]) -> bool {
    header(head, "content-type").is_some_and(|v| v.to_ascii_lowercase().contains("text/html"))
}

/// The request target (the second token of the request line), which carries
/// the path and any query string.
fn request_target(head: &[u8]) -> Option<&str> {
    let line_end = head.iter().position(|&b| b == b'\n')?;
    let line = std::str::from_utf8(&head[..line_end])
        .ok()?
        .trim_end_matches('\r');
    line.split(' ').nth(1)
}

/// Query-parameter names that carry a session token or key: a value in the URL
/// under one of these names leaks through history, logs and the Referer header.
const URL_TOKEN_NAMES: &[&str] = &[
    "sessionid",
    "session_id",
    "sessiontoken",
    "sid",
    "jsessionid",
    "phpsessid",
    "aspsessionid",
    "token",
    "access_token",
    "auth",
    "auth_token",
    "apikey",
    "api_key",
];

fn body_lower(body: &[u8]) -> String {
    let end = body.len().min(MAX_PASSIVE_BODY);
    String::from_utf8_lossy(&body[..end]).to_ascii_lowercase()
}

/// Query-parameter names that carry a password.
const URL_PASSWORD_NAMES: &[&str] = &["password", "passwd", "passphrase"];

/// Values of a password-named parameter that are words or flags, not a
/// password (`/forgot?password=reset`).
const NOT_A_PASSWORD: &[&str] = &[
    "reset",
    "forgot",
    "forgotten",
    "change",
    "new",
    "update",
    "recover",
    "recovery",
    "true",
    "false",
    "yes",
    "no",
    "on",
    "off",
    "1",
    "0",
    "null",
    "none",
    "undefined",
    "show",
    "hide",
];

/// True when a password-named query value could be a password: not empty,
/// not a word or flag from [`NOT_A_PASSWORD`].
fn could_be_password(value: &str) -> bool {
    let v = value.trim();
    !v.is_empty() && !NOT_A_PASSWORD.iter().any(|w| v.eq_ignore_ascii_case(w))
}

/// Cookie names, or parts of names, that mark a session or login cookie, so a
/// request carrying one looks authenticated. Analytics and preference cookies
/// do not match.
const SESSION_COOKIE_PARTS: &[&str] = &["session", "sess", "auth", "token", "jwt", "login"];
const SESSION_COOKIE_NAMES: &[&str] = &["sid", "jsessionid", "phpsessid", "connect.sid"];

/// True when the request carries an Authorization header or a cookie named
/// like a session or login cookie.
fn looks_authenticated(request_head: &[u8]) -> bool {
    if header(request_head, "authorization").is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    headers(request_head, "cookie").iter().any(|line| {
        line.split(';').any(|pair| {
            let name = pair
                .split('=')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            // Anti-forgery cookies (csrftoken, XSRF-TOKEN, _csrf) are set
            // for anonymous visitors too: they say nothing of a login.
            let anti_forgery = name.contains("csrf") || name.contains("xsrf");
            !name.is_empty()
                && !anti_forgery
                && (SESSION_COOKIE_NAMES.contains(&name.as_str())
                    || SESSION_COOKIE_PARTS.iter().any(|part| name.contains(part)))
        })
    })
}

/// A private (RFC 1918) IPv4 address in `text`, standing alone: not part of a
/// longer dotted number such as a version string, and every octet in range.
fn private_ipv4(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Not inside a longer dotted number, and not after a letter, as in
        // a version string (v10.2.3.4).
        if !bytes[i].is_ascii_digit()
            || (i > 0
                && (bytes[i - 1].is_ascii_digit()
                    || bytes[i - 1] == b'.'
                    || bytes[i - 1].is_ascii_alphabetic()))
        {
            i += 1;
            continue;
        }
        let mut end = i;
        while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
            end += 1;
        }
        let candidate = text[i..end].trim_end_matches('.');
        // A letter, digit or hyphen right after means it is part of a name.
        let next = bytes.get(i + candidate.len()).copied();
        let joined = next.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
        // A range written as address/prefix (10.0.0.0/8) describes networks,
        // as code that lists private ranges does; it names no host.
        let range = next == Some(b'/')
            && bytes
                .get(i + candidate.len() + 1)
                .is_some_and(u8::is_ascii_digit);
        let joined = joined || range;
        let octets: Vec<&str> = candidate.split('.').collect();
        if !joined
            && octets.len() == 4
            && octets
                .iter()
                .all(|o| !o.is_empty() && o.len() <= 3 && !(o.len() > 1 && o.starts_with('0')))
        {
            let n: Vec<u16> = octets.iter().filter_map(|o| o.parse().ok()).collect();
            if n.len() == 4 && n.iter().all(|&v| v <= 255) {
                let private = n[0] == 10
                    || (n[0] == 172 && (16..=31).contains(&n[1]))
                    || (n[0] == 192 && n[1] == 168);
                if private {
                    return Some(candidate.to_owned());
                }
            }
        }
        i = end.max(i + 1);
    }
    None
}

/// The text of an HTML page without what sits in `<pre>`, `<code>`, `<kbd>`,
/// `<samp>` and `<textarea>` elements, where documentation and examples put
/// addresses on purpose. `lower` is the page in lower case.
fn outside_examples(lower: &str) -> String {
    let mut out = String::with_capacity(lower.len());
    let mut rest = lower;
    'scan: loop {
        let next = ["<pre", "<code", "<kbd", "<samp", "<textarea"]
            .iter()
            .filter_map(|tag| rest.find(tag).map(|at| (at, *tag)))
            .min_by_key(|(at, _)| *at);
        let Some((at, tag)) = next else {
            out.push_str(rest);
            break 'scan;
        };
        out.push_str(&rest[..at]);
        let close = format!("</{}", &tag[1..]);
        match rest[at..].find(&close) {
            Some(end) => rest = &rest[at + end + close.len()..],
            None => break 'scan,
        }
    }
    out
}

/// True when the host is itself a loopback or private address, or a name that
/// only a local network resolves: there a private address in a response tells
/// nothing new.
fn host_is_local(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".lan")
    {
        return true;
    }
    match h
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
    {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

/// Response headers that name the server's own network place, where a
/// private address is a disclosure rather than page content.
const ADDRESS_HEADERS: &[&str] = &[
    "x-backend-server",
    "x-server",
    "x-host",
    "x-forwarded-for",
    "x-real-ip",
    "via",
    "location",
    "content-location",
    "x-upstream",
    "x-served-by",
];

/// True when `prefix` appears in `text` followed by at least `min` characters
/// that all satisfy `ok` — used to match a credential by its fixed prefix and
/// the shape of the random part, without echoing the value.
fn token_after(text: &str, prefix: &str, min: usize, ok: fn(u8) -> bool) -> bool {
    text.match_indices(prefix).any(|(i, _)| {
        let rest = &text.as_bytes()[i + prefix.len()..];
        rest.len() >= min && rest[..min].iter().all(|&c| ok(c))
    })
}

fn alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

fn upper_digit(c: u8) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit()
}

fn key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// Looks for a leaked credential in the response body and returns a short label
/// for the kind found, never the secret itself. Only high-signal, prefix-
/// anchored patterns are used, so a match is almost never a mistake. A body
/// that is not valid UTF-8 (an image, say) is skipped.
fn leaked_secret(body: &[u8]) -> Option<&'static str> {
    let end = body.len().min(MAX_PASSIVE_BODY);
    let text = std::str::from_utf8(&body[..end]).ok()?;
    // A PEM private-key block. The opening marker is matched as two separate
    // substrings so this detection pattern is not itself a complete private-key
    // header (which a secret scanner would flag). This catches every variant:
    // RSA, EC, DSA, OpenSSH, PKCS#8 and encrypted.
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----") {
        return Some("a private key");
    }
    if token_after(text, "AKIA", 16, upper_digit) || token_after(text, "ASIA", 16, upper_digit) {
        return Some("an AWS access key id");
    }
    if token_after(text, "AIza", 35, key_char) {
        return Some("a Google API key");
    }
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if token_after(text, prefix, 36, alnum) {
            return Some("a GitHub token");
        }
    }
    if ["xoxb-", "xoxp-", "xoxa-", "xoxr-"]
        .iter()
        .any(|p| text.contains(p))
    {
        return Some("a Slack token");
    }
    if token_after(text, "sk_live_", 8, alnum) {
        return Some("a Stripe secret key");
    }
    None
}

fn finding(
    kind: &'static str,
    severity: ScanSeverity,
    confidence: ScanConfidence,
    title: &str,
    detail: &str,
    remediation: &str,
    evidence: Option<String>,
) -> Finding {
    Finding {
        kind,
        severity,
        confidence,
        title: title.to_string(),
        detail: detail.to_string(),
        remediation: remediation.to_string(),
        evidence,
        point: None,
    }
}

/// Signatures that only appear in an unhandled server error or stack trace,
/// chosen to be specific enough that an ordinary page does not carry them.
const ERROR_SIGNATURES: &[&str] = &[
    "traceback (most recent call last)",
    "java.lang.nullpointerexception",
    "org.apache.catalina",
    "fatal error: uncaught",
    "warning: include(",
];

/// Those of a database. They are looked for last, so an issue names one only
/// when the answer shows no other error.
const DATABASE_ERRORS: &[&str] = &[
    "you have an error in your sql syntax",
    "unclosed quotation mark after the character string",
    "microsoft ole db provider",
    "system.data.sqlclient.sqlexception",
];

/// The max-age, in seconds, below which an HSTS policy is treated as weak:
/// anything under thirty days leaves too wide a window.
const HSTS_WEAK_MAX_AGE: u64 = 2_592_000;

/// Checks of the request's own address. The scanner writes the values in its
/// probes itself, so they say nothing of a probe that the recorded request
/// does not already say.
const OWN_ADDRESS: &[&str] = &["session-token-in-url", "password-in-url"];

/// An issue that is the request's own value coming back, whoever wrote it.
const OWN_VALUE: &str = "cors-reflected-credentials";

/// What the answer to a probe says about itself that the answer to the
/// recorded request did not: a stack trace, say, or an error page without the
/// headers that every other page has. The rest is there without a probe, and
/// is found in the recorded traffic.
///
/// `placed` is the value the probe put into the request. An issue that is
/// there only because the answer repeats it is the scanner's, not the site's.
#[must_use]
pub fn scan_probe(recorded: &Observed, probe: &Observed, placed: &str) -> Vec<Finding> {
    let mut found = scan(probe);
    found.retain(|f| !OWN_ADDRESS.contains(&f.kind));
    if found.is_empty() {
        return found;
    }
    let known = scan(recorded);
    let news = |f: &Finding| {
        !known
            .iter()
            .any(|k| (k.kind, &k.point, &k.evidence) == (f.kind, &f.point, &f.evidence))
    };
    found.retain(news);
    if found.is_empty() || placed.is_empty() {
        return found;
    }
    // The same answer without the placed value: what it still shows is the
    // site's own, with the evidence that stands without the value.
    let read = probe.response_body.len().min(MAX_PASSIVE_BODY);
    let (head, body) = (
        without(probe.response_head, placed),
        without(&probe.response_body[..read], placed),
    );
    let own = scan(&Observed {
        response_head: &head,
        response_body: &body,
        ..*probe
    });
    found
        .into_iter()
        .filter_map(|f| {
            if f.kind == OWN_VALUE {
                return Some(f);
            }
            own.iter()
                .find(|o| (o.kind, &o.point) == (f.kind, &f.point))
                .cloned()
        })
        .filter(news)
        .collect()
}

/// `text` with a space wherever `value` stands in it, as it is or encoded for
/// a URL, HTML, JSON or a script. A slash at the end of the value may be
/// missing, as when a page writes an address its own way.
fn without(text: &[u8], value: &str) -> Vec<u8> {
    let trimmed = value.trim_end_matches('/');
    let value = if trimmed.is_empty() { value } else { trimmed }.as_bytes();
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(&first) = rest.first() {
        let end = value
            .iter()
            .try_fold(0, |at, &want| Some(at + written(&rest[at..], want)?));
        if let Some(end) = end.filter(|&end| end > 0) {
            out.push(b' ');
            rest = &rest[end..];
        } else {
            out.push(first);
            rest = &rest[1..];
        }
    }
    out
}

/// How many bytes at the start of `text` write the character `want`, in any
/// case and in the encodings a page may use; None when they write another.
fn written(text: &[u8], want: u8) -> Option<usize> {
    let hex = |digits: Option<&[u8]>| {
        let code = u32::from_str_radix(std::str::from_utf8(digits?).ok()?, 16).ok()?;
        (code == u32::from(want)).then_some(())
    };
    let encoded = match text.first()? {
        // `%2F`, and `%252F` when it was encoded twice.
        b'%' => {
            let twice = usize::from(text.starts_with(b"%25")) * 2;
            hex(text.get(1 + twice..3 + twice)).map(|()| 3 + twice)
        }
        b'\\' => match text.get(1)? {
            b'u' => hex(text.get(2..6)).map(|()| 6),
            b'x' => hex(text.get(2..4)).map(|()| 4),
            b'r' if want == b'\r' => Some(2),
            b'n' if want == b'\n' => Some(2),
            &c if c == want && !c.is_ascii_alphanumeric() => Some(2),
            _ => None,
        },
        b'+' if want == b' ' => Some(1),
        b'&' => entity(text, want),
        _ => None,
    };
    encoded.or_else(|| text[0].eq_ignore_ascii_case(&want).then_some(1))
}

/// The length of the HTML entity at the start of `text`, when it stands for
/// `want`. `&amp;lt;`, encoded twice, counts as `&lt;`.
fn entity(text: &[u8], want: u8) -> Option<usize> {
    let twice = if want != b'&' && text.starts_with(b"&amp;") {
        4
    } else {
        0
    };
    let name = text.get(1 + twice..)?;
    let len = name.iter().take(10).position(|&b| b == b';')?;
    let name = std::str::from_utf8(&name[..len]).ok()?.to_ascii_lowercase();
    let code = match name.as_str() {
        "amp" => u32::from(b'&'),
        "lt" => u32::from(b'<'),
        "gt" => u32::from(b'>'),
        "quot" => u32::from(b'"'),
        "apos" => u32::from(b'\''),
        "sol" => u32::from(b'/'),
        "bsol" => u32::from(b'\\'),
        "colon" => u32::from(b':'),
        "period" => u32::from(b'.'),
        "nbsp" => u32::from(b' '),
        n => {
            let n = n.strip_prefix('#')?;
            match n.strip_prefix('x') {
                Some(n) => u32::from_str_radix(n, 16).ok()?,
                None => n.parse().ok()?,
            }
        }
    };
    (code == u32::from(want)).then_some(1 + twice + len + 1)
}

/// Runs every passive check against one exchange.
pub fn scan(ob: &Observed) -> Vec<Finding> {
    let mut out = Vec::new();
    let html = is_html(ob.response_head);
    let ok = ob.status.is_some_and(|s| (200..400).contains(&s));
    let body = body_lower(ob.response_body);

    if ob.https {
        match header(ob.response_head, "strict-transport-security") {
            None => out.push(finding(
                "hsts-missing",
                ScanSeverity::Low,
                ScanConfidence::Firm,
                "Strict-Transport-Security not set",
                "The HTTPS response did not set Strict-Transport-Security, so a browser may be \
                 talked into using plain HTTP on a later visit.",
                "Send Strict-Transport-Security with a max-age of at least six months, and \
                 includeSubDomains where every subdomain is HTTPS.",
                None,
            )),
            Some(value) => {
                let max_age = value.to_ascii_lowercase().split(';').find_map(|p| {
                    p.trim()
                        .strip_prefix("max-age=")
                        .and_then(|n| n.trim().trim_matches('"').parse::<u64>().ok())
                });
                if max_age.is_none_or(|a| a < HSTS_WEAK_MAX_AGE) {
                    out.push(finding(
                        "hsts-weak",
                        ScanSeverity::Info,
                        ScanConfidence::Firm,
                        "Strict-Transport-Security max-age is short",
                        "The HSTS policy set a max-age under thirty days (or none at all), so the \
                         protection lapses soon after a visit and a later request may fall back \
                         to plain HTTP.",
                        "Set max-age to at least six months (15552000), and includeSubDomains \
                         where every subdomain is HTTPS.",
                        Some(format!("Strict-Transport-Security: {value}")),
                    ));
                }
            }
        }
    }

    if html && !has(ob.response_head, "x-content-type-options") {
        out.push(finding(
            "content-type-options-missing",
            ScanSeverity::Info,
            ScanConfidence::Firm,
            "X-Content-Type-Options not set",
            "The HTML response did not set X-Content-Type-Options: nosniff, so a browser may \
             guess the type of a response and treat it as something it is not.",
            "Send X-Content-Type-Options: nosniff on responses.",
            None,
        ));
    }

    if html && !has(ob.response_head, "content-security-policy") {
        out.push(finding(
            "csp-missing",
            ScanSeverity::Low,
            ScanConfidence::Firm,
            "Content-Security-Policy not set",
            "The HTML response set no Content-Security-Policy, the main defence that limits \
             where scripts and other content may load from.",
            "Add a Content-Security-Policy that names the sources the page needs and no others.",
            None,
        ));
    }

    if html && !has(ob.response_head, "referrer-policy") {
        out.push(finding(
            "referrer-policy-missing",
            ScanSeverity::Info,
            ScanConfidence::Firm,
            "Referrer-Policy not set",
            "The HTML response set no Referrer-Policy, so the browser's default may send the \
             full URL of this page to other sites in the Referer header, which can leak tokens \
             or identifiers that sit in the URL.",
            "Set Referrer-Policy (for example strict-origin-when-cross-origin or no-referrer).",
            None,
        ));
    }

    if !ob.response_body.is_empty() && !has(ob.response_head, "content-type") {
        out.push(finding(
            "content-type-missing",
            ScanSeverity::Info,
            ScanConfidence::Firm,
            "No Content-Type on a response with a body",
            "The response carried a body but named no Content-Type, so a browser has to guess \
             how to treat it, which can turn into a content-sniffing issue.",
            "Set an explicit Content-Type on every response that has a body.",
            None,
        ));
    }

    if html
        && !has(ob.response_head, "x-frame-options")
        // A browser enforces every policy that was sent, not the first alone.
        && !headers(ob.response_head, "content-security-policy")
            .iter()
            .any(|v| v.to_ascii_lowercase().contains("frame-ancestors"))
    {
        out.push(finding(
            "clickjacking",
            ScanSeverity::Medium,
            ScanConfidence::Firm,
            "No framing protection",
            "The HTML response set neither X-Frame-Options nor a Content-Security-Policy \
             frame-ancestors rule, so another site may frame this page and trick a user into \
             acting on it (clickjacking).",
            "Set Content-Security-Policy frame-ancestors (or X-Frame-Options: DENY or \
             SAMEORIGIN) to say who may frame the page.",
            None,
        ));
    }

    for cookie in headers(ob.response_head, "set-cookie") {
        let name = cookie.split('=').next().unwrap_or("").trim();
        let lower = cookie.to_ascii_lowercase();
        let attr = |a: &str| {
            lower
                .split(';')
                .any(|p| p.trim() == a || p.trim().starts_with(&format!("{a}=")))
        };
        if ob.https && !attr("secure") {
            out.push(finding(
                "cookie-no-secure",
                ScanSeverity::Medium,
                ScanConfidence::Firm,
                "Cookie set without Secure",
                "A cookie set over HTTPS had no Secure flag, so a browser may send it over plain \
                 HTTP where it can be read in transit.",
                "Add the Secure attribute to cookies.",
                Some(name.to_string()),
            )
            .at(ScanPointKind::Cookie, name));
        }
        if !attr("httponly") {
            out.push(finding(
                "cookie-no-httponly",
                ScanSeverity::Low,
                ScanConfidence::Firm,
                "Cookie set without HttpOnly",
                "A cookie had no HttpOnly flag, so page scripts can read it; if the cookie is a \
                 session token, a cross-site scripting flaw could steal it.",
                "Add the HttpOnly attribute to cookies that scripts do not need to read.",
                Some(name.to_string()),
            )
            .at(ScanPointKind::Cookie, name));
        }
        if !attr("samesite") {
            out.push(
                finding(
                    "cookie-no-samesite",
                    ScanSeverity::Info,
                    ScanConfidence::Firm,
                    "Cookie set without SameSite",
                    "A cookie set no SameSite attribute, so its default behaviour across sites \
                 depends on the browser.",
                    "Set SameSite (Lax or Strict) on cookies.",
                    Some(name.to_string()),
                )
                .at(ScanPointKind::Cookie, name),
            );
        }
        let samesite_none = lower.split(';').any(|p| {
            p.trim()
                .strip_prefix("samesite=")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("none"))
        });
        if samesite_none && !attr("secure") {
            out.push(
                finding(
                    "cookie-samesite-none-insecure",
                    ScanSeverity::Medium,
                    ScanConfidence::Firm,
                    "Cookie set with SameSite=None but no Secure",
                    "A cookie declared SameSite=None without the Secure flag. Browsers require \
                 Secure for SameSite=None, so the cookie is rejected, and without it the cookie \
                 could also travel over plain HTTP.",
                    "Add the Secure attribute to every cookie that sets SameSite=None.",
                    Some(name.to_string()),
                )
                .at(ScanPointKind::Cookie, name),
            );
        }
    }

    if !headers(ob.response_head, "set-cookie").is_empty()
        && header(ob.response_head, "cache-control").is_some_and(|v| {
            v.to_ascii_lowercase()
                .split(',')
                .any(|p| p.trim() == "public")
        })
    {
        out.push(finding(
            "cacheable-cookie",
            ScanSeverity::Medium,
            ScanConfidence::Firm,
            "Response sets a cookie and is publicly cacheable",
            "The response set a cookie while marking itself Cache-Control: public, so a shared \
             cache may store the response with its Set-Cookie and hand one user's cookie to \
             another.",
            "Mark responses that set cookies as Cache-Control: private, no-store.",
            None,
        ));
    }

    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ] {
        let mut values = headers(ob.response_head, name);
        values.retain(|v| v.chars().any(|c| c.is_ascii_digit()));
        if !values.is_empty() {
            out.push(
                finding(
                    "version-disclosure",
                    ScanSeverity::Info,
                    ScanConfidence::Firm,
                    "Software version disclosed",
                    "A response header named the server software and its version, which helps an \
                 attacker look up known weaknesses.",
                    "Remove or shorten the version in server banners where the platform allows it.",
                    Some(format!("{name}: {}", values.join(", "))),
                )
                .at(ScanPointKind::Header, name),
            );
        }
    }

    if !ob.https && html && body.contains("type=\"password\"") {
        out.push(finding(
            "cleartext-password",
            ScanSeverity::High,
            ScanConfidence::Firm,
            "Password field served over cleartext HTTP",
            "An HTML page served over plain HTTP held a password field, so the password is sent \
             without encryption and can be read in transit.",
            "Serve the page and post the form over HTTPS only.",
            None,
        ));
    }

    if ob.https && html && (body.contains("action=\"http://") || body.contains("action='http://")) {
        out.push(finding(
            "form-action-insecure",
            ScanSeverity::Medium,
            ScanConfidence::Firm,
            "Form on an HTTPS page posts to plain HTTP",
            "An HTML page served over HTTPS held a form whose action points at a plain-HTTP URL, \
             so whatever the user submits is sent unencrypted and can be read or changed in \
             transit.",
            "Point the form action at an HTTPS URL.",
            None,
        ));
    }

    if ok
        && html
        && (body.contains("<title>index of /")
            || body.contains(">index of /")
            || (body.contains("index of /") && body.contains("parent directory")))
    {
        out.push(finding(
            "directory-listing",
            ScanSeverity::Low,
            ScanConfidence::Firm,
            "Directory listing enabled",
            "The server returned an automatic listing of a directory's files, which can \
             expose files that were not meant to be found.",
            "Turn off automatic directory listings, or add an index file.",
            None,
        ));
    }

    if let Some(sig) = ERROR_SIGNATURES
        .iter()
        .chain(DATABASE_ERRORS)
        .find(|s| body.contains(**s))
    {
        out.push(finding(
            "error-disclosure",
            ScanSeverity::Medium,
            ScanConfidence::Firm,
            "Server error or stack trace in the response",
            "The response body carried an unhandled error or stack trace, which can reveal file \
             paths, library versions, SQL or internal details that help an attacker.",
            "Return a generic error page to clients and keep stack traces in server-side logs.",
            Some((*sig).to_string()),
        ));
    }

    if let Some(kind) = leaked_secret(ob.response_body) {
        out.push(finding(
            "secret-in-response",
            ScanSeverity::High,
            ScanConfidence::Firm,
            "Credential exposed in a response",
            "The response body carried what looks like a live credential, which anyone who can \
             read the response could take and reuse.",
            "Remove the credential from the response, and rotate it, since it has been exposed.",
            Some(format!("response contains what looks like {kind}")),
        ));
    }

    if let Some(origin) = header(ob.response_head, "access-control-allow-origin") {
        let credentials = header(ob.response_head, "access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let origin = origin.trim();
        let request_origin = header(ob.request_head, "origin").map(str::trim);
        if origin == "*" && credentials {
            out.push(finding(
                "cors-wildcard-credentials",
                ScanSeverity::High,
                ScanConfidence::Certain,
                "CORS allows any origin with credentials",
                "The response allowed any origin to read it while also allowing credentials. \
                 Browsers refuse this pair, but a server that sets it often reflects the \
                 request's Origin instead, which does let any site read the response with the \
                 user's cookies.",
                "Allow credentials only for an explicit list of trusted origins, never with a \
                 wildcard or a reflected Origin.",
                Some(format!("Access-Control-Allow-Origin: {origin}")),
            ));
        } else if credentials && origin.eq_ignore_ascii_case("null") {
            out.push(finding(
                "cors-null-credentials",
                ScanSeverity::High,
                ScanConfidence::Firm,
                "CORS allows the null origin with credentials",
                "The response allowed the null origin to read it with credentials. A sandboxed \
                 iframe or a redirect can present Origin: null, so any site can reach the \
                 response with the user's cookies.",
                "Never allow the null origin with credentials; list explicit trusted origins.",
                Some(format!("Access-Control-Allow-Origin: {origin}")),
            ));
        } else if credentials
            && request_origin.is_some_and(|o| !o.is_empty() && origin.eq_ignore_ascii_case(o))
        {
            out.push(finding(
                "cors-reflected-credentials",
                ScanSeverity::High,
                ScanConfidence::Certain,
                "CORS reflects the request Origin with credentials",
                "The response echoed the request's own Origin in Access-Control-Allow-Origin \
                 while allowing credentials, so any site a user visits can read the response \
                 with the user's cookies.",
                "Allow credentials only for an explicit list of trusted origins, and never echo \
                 the request's Origin back.",
                Some(format!("Access-Control-Allow-Origin: {origin}")),
            ));
        }
    }

    if ob.https && html {
        let by_src = body.contains("src=\"http://") || body.contains("src='http://");
        let stylesheet = stylesheet_over_http(&body);
        if by_src || stylesheet {
            out.push(finding(
                "mixed-content",
                ScanSeverity::Low,
                ScanConfidence::Firm,
                "Mixed content on an HTTPS page",
                "The HTTPS page loaded a script, stylesheet, image or frame over plain HTTP, \
                 which a network attacker can tamper with and which browsers may block.",
                "Load every subresource over HTTPS; use https:// URLs for scripts, \
                 stylesheets, images and frames.",
                Some(
                    if stylesheet && !by_src {
                        "a stylesheet link with an http:// href"
                    } else {
                        "an src of http://"
                    }
                    .to_owned(),
                ),
            ));
        }
    }

    if let Some(target) = request_target(ob.request_head)
        && let Some((_, query)) = target.split_once('?')
        && let Some(name) = query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            let key = key.trim().to_ascii_lowercase();
            (URL_TOKEN_NAMES.contains(&key.as_str()) && value.trim().len() >= 8).then_some(key)
        })
    {
        out.push(
            finding(
                "session-token-in-url",
                ScanSeverity::Medium,
                ScanConfidence::Firm,
                "Session token in the URL",
                "A query parameter named like a session token or key carried a value in the URL, \
             where it can leak through browser history, server and proxy logs, and the Referer \
             header sent to other sites.",
                "Carry session tokens and keys in cookies or headers, never in the URL.",
                Some(format!("query parameter `{name}`")),
            )
            .at(ScanPointKind::Param, &name),
        );
    }

    if let Some(target) = request_target(ob.request_head)
        && let Some((_, query)) = target.split_once('?')
        && let Some(name) = query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            let key = key.trim().to_ascii_lowercase();
            (URL_PASSWORD_NAMES.contains(&key.as_str()) && could_be_password(value)).then_some(key)
        })
    {
        out.push(
            finding(
                "password-in-url",
                ScanSeverity::Medium,
                ScanConfidence::Firm,
                "Password in the URL",
                "A query parameter named like a password carried a value in the URL, where it is \
                 kept in browser history, server and proxy logs, and may be sent to other sites \
                 in the Referer header.",
                "Send passwords only in the body of a POST over HTTPS, never in the URL.",
                Some(format!("query parameter `{name}`")),
            )
            .at(ScanPointKind::Param, &name),
        );
    }

    if !host_is_local(ob.host) {
        let in_header = ADDRESS_HEADERS.iter().find_map(|name| {
            headers(ob.response_head, name)
                .iter()
                .find_map(|v| private_ipv4(v))
                .map(|ip| (*name, ip))
        });
        if let Some((name, ip)) = in_header {
            out.push(
                finding(
                    "private-ip-disclosure",
                    ScanSeverity::Low,
                    ScanConfidence::Firm,
                    "Private IP address disclosed",
                    "A response header named a private (internal) network address, which tells \
                     an attacker about the network behind the site.",
                    "Remove internal addresses from response headers, or rewrite them at the \
                     proxy or load balancer.",
                    Some(format!("{name}: {ip}")),
                )
                .at(ScanPointKind::Header, name),
            );
        } else {
            let text = if html {
                outside_examples(&body)
            } else {
                body.clone()
            };
            if let Some(ip) = private_ipv4(&text) {
                out.push(finding(
                    "private-ip-disclosure",
                    ScanSeverity::Info,
                    ScanConfidence::Tentative,
                    "Private IP address disclosed",
                    "The response body held a private (internal) network address outside code \
                     and example blocks, which can tell an attacker about the network behind \
                     the site. It may be harmless text; check the context.",
                    "Remove internal addresses from responses sent to clients.",
                    Some(format!("body: {ip}")),
                ));
            }
        }
    }

    if ok && looks_authenticated(ob.request_head) && (html || is_json(ob.response_head)) {
        let cache = header(ob.response_head, "cache-control")
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let kept_private = cache
            .split(',')
            .any(|p| matches!(p.trim(), "no-store" | "private"));
        if !kept_private {
            out.push(finding(
                "cacheable-authenticated-response",
                ScanSeverity::Low,
                ScanConfidence::Tentative,
                "Authenticated response may be cached",
                "A response to a request that carried credentials (an Authorization header or a \
                 session cookie) set neither Cache-Control: no-store nor private, so a shared \
                 cache or the browser's disk cache may keep one user's page and show it to \
                 someone else.",
                "Send Cache-Control: no-store on responses that hold a user's own data.",
                Some(if cache.is_empty() {
                    "no Cache-Control".to_owned()
                } else {
                    format!("Cache-Control: {cache}")
                }),
            ));
        }
    }

    out
}

/// True when the response is JSON.
fn is_json(head: &[u8]) -> bool {
    header(head, "content-type").is_some_and(|v| {
        let v = v.to_ascii_lowercase();
        v.contains("application/json") || v.contains("+json")
    })
}

/// True when the page links a stylesheet over plain HTTP.
fn stylesheet_over_http(lower: &str) -> bool {
    lower.match_indices("<link").any(|(at, _)| {
        let tag = &lower[at..];
        let tag = &tag[..tag.find('>').unwrap_or(tag.len())];
        tag.contains("stylesheet")
            && (tag.contains("href=\"http://") || tag.contains("href='http://"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ob<'a>(https: bool, head: &'a [u8], body: &'a [u8]) -> Observed<'a> {
        Observed {
            https,
            host: "lab.test",
            path: "/",
            status: Some(200),
            request_head: b"GET / HTTP/1.1\r\nHost: lab.test\r\n\r\n",
            response_head: head,
            response_body: body,
        }
    }

    fn kinds(fs: &[Finding]) -> Vec<&'static str> {
        fs.iter().map(|f| f.kind).collect()
    }

    #[test]
    fn a_bare_https_html_response_flags_the_usual_missing_headers() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let found = scan(&ob(true, head, b"<html></html>"));
        let k = kinds(&found);
        assert!(k.contains(&"hsts-missing"));
        assert!(k.contains(&"content-type-options-missing"));
        assert!(k.contains(&"csp-missing"));
        assert!(k.contains(&"clickjacking"));
    }

    #[test]
    fn a_probe_reports_only_what_the_recorded_answer_did_not_show() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: x/1.0\r\n\r\n";
        let recorded = ob(false, head, b"<p>ok</p>");
        assert!(scan_probe(&recorded, &recorded, "").is_empty());
        let trace = Observed {
            status: Some(500),
            response_body: b"Traceback (most recent call last)",
            ..recorded
        };
        assert_eq!(
            kinds(&scan_probe(&recorded, &trace, "")),
            ["error-disclosure"]
        );
        assert!(scan_probe(&trace, &trace, "").is_empty());
        // Another version of the same banner is news.
        let other = Observed {
            response_head: b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: y/2.0\r\n\r\n",
            ..recorded
        };
        assert_eq!(
            kinds(&scan_probe(&recorded, &other, "")),
            ["version-disclosure"]
        );
        // The scanner filled in the password, not the person.
        let empty = Observed {
            request_head: b"GET /in?password= HTTP/1.1\r\nHost: lab.test\r\n\r\n",
            ..recorded
        };
        let filled = Observed {
            request_head: b"GET /in?password=aegz1zqx HTTP/1.1\r\nHost: lab.test\r\n\r\n",
            ..recorded
        };
        assert!(kinds(&scan(&filled)).contains(&"password-in-url"));
        assert!(scan_probe(&empty, &filled, "").is_empty());
    }

    #[test]
    fn a_database_error_is_named_only_when_no_other_error_shows() {
        let head = b"HTTP/1.1 500 No\r\nContent-Type: text/plain\r\n\r\n";
        for (body, database) in [
            ("You have an error in your SQL syntax", true),
            ("Microsoft OLE DB Provider for SQL Server", true),
            ("java.lang.NullPointerException", false),
            (
                "You have an error in your SQL syntax\nFatal error: Uncaught x",
                false,
            ),
        ] {
            let found = scan(&ob(false, head, body.as_bytes()));
            let error = found.iter().find(|f| f.kind == "error-disclosure").unwrap();
            assert_eq!(error.is_database_error(), database, "{body}");
        }
    }

    /// E-2 of the review: an issue made only of the value the scanner sent is
    /// not the site's, in whichever encoding it comes back.
    #[test]
    fn a_probe_reports_nothing_made_of_its_own_value() {
        const VALUE: &str = "http://tok123.oob.test/";
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let recorded = ob(true, head, b"<img src=\"https://cdn.test/a.png\">");
        let of = |body: &str| {
            let probe = Observed {
                response_body: body.as_bytes(),
                ..recorded
            };
            kinds(&scan_probe(&recorded, &probe, VALUE))
        };
        for own in [
            r#"<img src="http://tok123.oob.test/">"#,
            r#"<img src="http://tok123.oob.test">"#,
            r#"<img src="http://TOK123.oob.test/logo.png">"#,
            r#"<img src="http://tok123%2Eoob&#46;test&#x2F;">"#,
            r#"<img src='http://tok123.oob.test/'><p>https://shop.test/</p>"#,
            r#"<form action="http://tok123.oob.test/">"#,
            r#"<link rel="stylesheet" href="http://tok123.oob.test/">"#,
        ] {
            assert!(of(own).is_empty(), "{own}: {:?}", of(own));
        }
        // The site's own insecure address on the same page still counts, also
        // where the value stands in it or beside it.
        for real in [
            r#"<img src="http://tok123.oob.test/"><img src="http://cdn.test/a.png">"#,
            r#"<img src="http://cdn.test/?u=http://tok123.oob.test/">"#,
        ] {
            assert_eq!(of(real), ["mixed-content"], "{real}");
        }
    }

    #[test]
    fn a_probes_value_is_found_however_it_is_encoded() {
        let gone = |text: &str, value| String::from_utf8(without(text.as_bytes(), value)).unwrap();
        for text in [
            r#"[a'"<\/ b]"#,
            r#"[a%27%22%3c%5C%2f+b]"#,
            r#"[a%2527%2522%253C%255C%252F%2520b]"#,
            r#"[a&#39;&quot;&lt;&#x5c;&#x2F; b]"#,
            r#"[a&amp;#39;&amp;quot;&amp;lt;&amp;bsol;/ b]"#,
            r#"[A\'\"\u003c\\\/\x20B]"#,
        ] {
            assert_eq!(gone(text, r#"a'"<\/ b"#), "[ ]", "{text}");
        }
        assert_eq!(gone("[a&b]", "a&b"), "[ ]");
        assert_eq!(gone("[a&amp;b]", "a&b"), "[ ]");
        // Another value, a cut-off escape and an empty value change nothing.
        for (text, value) in [
            ("a'c %2", "a'b"),
            ("%", "/"),
            ("&#", "<"),
            ("\\", "x"),
            ("x", ""),
        ] {
            assert_eq!(gone(text, value), text);
        }
    }

    /// An Origin that comes back is the issue itself, whoever wrote it.
    #[test]
    fn a_probes_origin_that_comes_back_is_still_reported() {
        let recorded = ob(true, b"HTTP/1.1 204 No\r\n\r\n", b"");
        let probe = Observed {
            request_head: b"GET / HTTP/1.1\r\nOrigin: http://tok123.oob.test/\r\n\r\n",
            response_head: b"HTTP/1.1 204 No\r\nStrict-Transport-Security: max-age=31536000\r\n\
                Access-Control-Allow-Origin: http://tok123.oob.test/\r\n\
                Access-Control-Allow-Credentials: true\r\n\r\n",
            ..recorded
        };
        let found = scan_probe(&recorded, &probe, "http://tok123.oob.test/");
        assert_eq!(kinds(&found), ["cors-reflected-credentials"]);
    }

    #[test]
    fn a_hardened_response_is_quiet() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=63072000\r\nX-Content-Type-Options: nosniff\r\n\r\n";
        // JSON, not HTML, so the HTML-only header checks do not apply.
        assert!(scan(&ob(true, head, b"{}")).is_empty());
    }

    #[test]
    fn cookie_flags_are_checked_each_once_per_cookie() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=1\r\n\
            Set-Cookie: sid=abc; Path=/\r\n\r\n";
        let k = kinds(&scan(&ob(true, head, b"{}")));
        assert!(k.contains(&"cookie-no-secure"));
        assert!(k.contains(&"cookie-no-httponly"));
        assert!(k.contains(&"cookie-no-samesite"));
        let secure = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=1\r\n\
            Set-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax\r\n\r\n";
        assert!(!kinds(&scan(&ob(true, secure, b"{}"))).contains(&"cookie-no-secure"));
    }

    #[test]
    fn a_password_field_over_http_is_high() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let body = br#"<form><input type="password" name="pw"></form>"#;
        let found = scan(&ob(false, head, body));
        let hit = found
            .iter()
            .find(|f| f.kind == "cleartext-password")
            .unwrap();
        assert_eq!(hit.severity, ScanSeverity::High);
        // Over HTTPS the same page does not flag it.
        assert!(!kinds(&scan(&ob(true, head, body))).contains(&"cleartext-password"));
    }

    #[test]
    fn cors_wildcard_with_credentials_is_flagged() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=1\r\n\
            Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n\r\n";
        assert!(kinds(&scan(&ob(true, head, b"{}"))).contains(&"cors-wildcard-credentials"));
    }

    #[test]
    fn version_banner_is_flagged_once() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=1\r\nServer: nginx/1.25.3\r\n\r\n";
        let found = scan(&ob(true, head, b"{}"));
        assert_eq!(
            found
                .iter()
                .filter(|f| f.kind == "version-disclosure")
                .count(),
            1
        );
    }

    /// E-29: every header that names a version is its own issue, and every
    /// value of it is shown.
    #[test]
    fn every_version_banner_is_reported() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Server: proxy\r\nServer: nginx/1.25.3\r\nServer: Apache/2.4.1\r\n\
            X-Powered-By: PHP/5.6.40\r\n\r\n";
        let found = scan(&ob(false, head, b"{}"));
        let shown: Vec<_> = found
            .iter()
            .filter(|f| f.kind == "version-disclosure")
            .filter_map(|f| f.evidence.as_deref())
            .collect();
        assert_eq!(
            shown,
            [
                "server: nginx/1.25.3, Apache/2.4.1",
                "x-powered-by: PHP/5.6.40"
            ]
        );
    }

    /// E-29: a browser enforces every policy sent, so framing protection in
    /// the second one is framing protection.
    #[test]
    fn framing_protection_is_found_in_any_policy() {
        let page = |second: &str| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                 Content-Security-Policy: default-src 'self'\r\n\
                 Content-Security-Policy: {second}\r\n\r\n"
            );
            kinds(&scan(&ob(false, head.as_bytes(), b"<p>x</p>"))).contains(&"clickjacking")
        };
        assert!(!page("Frame-Ancestors 'none'"));
        assert!(page("img-src *"));
    }

    #[test]
    fn a_short_hsts_max_age_is_weak_not_missing() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=600\r\n\r\n";
        let k = kinds(&scan(&ob(true, head, b"{}")));
        assert!(k.contains(&"hsts-weak"));
        assert!(!k.contains(&"hsts-missing"));
        // A long max-age is neither missing nor weak.
        let long = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\r\n";
        let k = kinds(&scan(&ob(true, long, b"{}")));
        assert!(!k.contains(&"hsts-weak"));
        assert!(!k.contains(&"hsts-missing"));
    }

    #[test]
    fn an_html_response_without_referrer_policy_is_noted() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        assert!(
            kinds(&scan(&ob(true, head, b"<html></html>"))).contains(&"referrer-policy-missing")
        );
        let set =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nReferrer-Policy: no-referrer\r\n\r\n";
        assert!(
            !kinds(&scan(&ob(true, set, b"<html></html>"))).contains(&"referrer-policy-missing")
        );
    }

    #[test]
    fn a_body_without_content_type_is_noted() {
        let head = b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n";
        assert!(kinds(&scan(&ob(true, head, b"some body"))).contains(&"content-type-missing"));
        // An empty body (e.g. a redirect) does not flag it.
        assert!(!kinds(&scan(&ob(true, head, b""))).contains(&"content-type-missing"));
    }

    #[test]
    fn samesite_none_without_secure_is_flagged() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\
            Set-Cookie: sid=abc; HttpOnly; SameSite=None\r\n\r\n";
        let k = kinds(&scan(&ob(true, head, b"{}")));
        assert!(k.contains(&"cookie-samesite-none-insecure"));
        // With Secure it is fine.
        let secure = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\
            Set-Cookie: sid=abc; HttpOnly; SameSite=None; Secure\r\n\r\n";
        assert!(!kinds(&scan(&ob(true, secure, b"{}"))).contains(&"cookie-samesite-none-insecure"));
    }

    #[test]
    fn a_cacheable_response_that_sets_a_cookie_is_flagged() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\
            Cache-Control: public, max-age=3600\r\n\
            Set-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax\r\n\r\n";
        assert!(kinds(&scan(&ob(true, head, b"{}"))).contains(&"cacheable-cookie"));
        // private is fine.
        let private = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\
            Cache-Control: private, no-store\r\n\
            Set-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax\r\n\r\n";
        assert!(!kinds(&scan(&ob(true, private, b"{}"))).contains(&"cacheable-cookie"));
    }

    #[test]
    fn a_form_posting_to_http_from_https_is_flagged() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\r\n";
        let body = br#"<form action="http://lab.test/login" method="post"></form>"#;
        assert!(kinds(&scan(&ob(true, head, body))).contains(&"form-action-insecure"));
        // An HTTPS action is fine.
        let safe = br#"<form action="https://lab.test/login"></form>"#;
        assert!(!kinds(&scan(&ob(true, head, safe))).contains(&"form-action-insecure"));
    }

    #[test]
    fn a_stack_trace_in_the_body_is_flagged() {
        let head = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\r\n";
        let body = b"<pre>Traceback (most recent call last):\n  File ...</pre>";
        let found = scan(&ob(true, head, body));
        let hit = found.iter().find(|f| f.kind == "error-disclosure").unwrap();
        assert_eq!(hit.severity, ScanSeverity::Medium);
        // A clean page is quiet.
        assert!(
            !kinds(&scan(&ob(true, head, b"<html>all well</html>"))).contains(&"error-disclosure")
        );
    }

    #[test]
    fn cors_null_and_reflected_origins_with_credentials_are_flagged() {
        let null = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\
            Access-Control-Allow-Origin: null\r\nAccess-Control-Allow-Credentials: true\r\n\r\n";
        assert!(kinds(&scan(&ob(true, null, b"{}"))).contains(&"cors-null-credentials"));

        // A reflected Origin needs the request's own Origin header.
        let reflected_head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\
            Access-Control-Allow-Origin: https://evil.test\r\n\
            Access-Control-Allow-Credentials: true\r\n\r\n";
        let observed = Observed {
            https: true,
            host: "lab.test",
            path: "/",
            status: Some(200),
            request_head: b"GET / HTTP/1.1\r\nHost: lab.test\r\nOrigin: https://evil.test\r\n\r\n",
            response_head: reflected_head,
            response_body: b"{}",
        };
        assert!(kinds(&scan(&observed)).contains(&"cors-reflected-credentials"));

        // A fixed, non-matching allow-origin is not reflected.
        let fixed = Observed {
            request_head:
                b"GET / HTTP/1.1\r\nHost: lab.test\r\nOrigin: https://app.lab.test\r\n\r\n",
            ..observed
        };
        let k = kinds(&scan(&fixed));
        assert!(!k.contains(&"cors-reflected-credentials"));
        assert!(!k.contains(&"cors-null-credentials"));
    }

    #[test]
    fn a_leaked_credential_in_the_body_is_high_and_redacted() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Strict-Transport-Security: max-age=31536000\r\n\r\n";
        // Test values are put together at run time so the source holds no
        // string a secret scanner would match.
        let key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let body = format!(r#"{{"key":"{key}","ok":true}}"#);
        let found = scan(&ob(true, head, body.as_bytes()));
        let hit = found
            .iter()
            .find(|f| f.kind == "secret-in-response")
            .unwrap();
        assert_eq!(hit.severity, ScanSeverity::High);
        // The evidence names the kind but never echoes the secret value.
        let evidence = hit.evidence.as_deref().unwrap();
        assert!(evidence.contains("AWS"));
        assert!(!evidence.contains(key.as_str()));
        // An ordinary JSON response is quiet.
        assert!(
            !kinds(&scan(&ob(true, head, br#"{"user":"ada","role":"admin"}"#)))
                .contains(&"secret-in-response")
        );
    }

    #[test]
    fn several_credential_shapes_are_recognised() {
        // Built from two pieces so the test source holds no complete key header.
        let pem = format!("{}{}", "-----BEGIN", " OPENSSH PRIVATE KEY-----\nabc");
        assert_eq!(leaked_secret(pem.as_bytes()), Some("a private key"));
        // The token shapes are joined at run time too.
        let github = format!("token={}_{}", "ghp", "0123456789abcdefghijklmnopqrstuvwxyz");
        assert_eq!(leaked_secret(github.as_bytes()), Some("a GitHub token"));
        let slack = format!("slack {}-{}", "xoxb", "123-456-abc");
        assert_eq!(leaked_secret(slack.as_bytes()), Some("a Slack token"));
        let stripe = format!("stripe {}_{}", "sk_live", "abcd1234");
        assert_eq!(
            leaked_secret(stripe.as_bytes()),
            Some("a Stripe secret key")
        );
        // AKIA without a long enough uppercase tail is not a match.
        assert_eq!(leaked_secret(b"AKIAshort"), None);
        // Binary (invalid UTF-8) is skipped, not scanned.
        assert_eq!(leaked_secret(&[0xff, 0xfe, 0x00, 0x01]), None);
    }

    #[test]
    fn mixed_content_fires_only_on_an_https_html_page_with_an_http_subresource() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let body = br#"<html><script src="http://cdn.test/a.js"></script></html>"#;
        assert!(kinds(&scan(&ob(true, head, body))).contains(&"mixed-content"));
        // An http link (href) is not a subresource and does not fire.
        let link = br#"<html><a href="http://other.test/">x</a></html>"#;
        assert!(!kinds(&scan(&ob(true, head, link))).contains(&"mixed-content"));
        // The same page over plain HTTP is not mixed content.
        assert!(!kinds(&scan(&ob(false, head, body))).contains(&"mixed-content"));
    }

    #[test]
    fn directory_listing_is_detected_from_the_index_signature() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let body = b"<html><head><title>Index of /files</title></head>\
            <body><a href=\"../\">Parent Directory</a></body></html>";
        assert!(kinds(&scan(&ob(true, head, body))).contains(&"directory-listing"));
        let plain = b"<html><body>welcome</body></html>";
        assert!(!kinds(&scan(&ob(true, head, plain))).contains(&"directory-listing"));
    }

    #[test]
    fn a_session_token_in_the_url_is_flagged() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        let with_token = Observed {
            https: true,
            host: "lab.test",
            path: "/account",
            status: Some(200),
            request_head: b"GET /account?sid=8f3kd91slahd HTTP/1.1\r\nHost: lab.test\r\n\r\n",
            response_head: head,
            response_body: b"{}",
        };
        assert!(kinds(&scan(&with_token)).contains(&"session-token-in-url"));
        // A short value, or an ordinary parameter, does not fire.
        let ordinary = Observed {
            request_head: b"GET /list?page=2&sid=1 HTTP/1.1\r\nHost: lab.test\r\n\r\n",
            ..with_token
        };
        assert!(!kinds(&scan(&ordinary)).contains(&"session-token-in-url"));
    }

    fn with_request<'a>(
        https: bool,
        host: &'a str,
        request: &'a [u8],
        head: &'a [u8],
        body: &'a [u8],
    ) -> Observed<'a> {
        Observed {
            https,
            host,
            path: "/",
            status: Some(200),
            request_head: request,
            response_head: head,
            response_body: body,
        }
    }

    #[test]
    fn a_password_in_the_url_is_medium_and_names_the_parameter() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        let req = b"GET /login?user=amy&Password=hunter2 HTTP/1.1\r\nHost: lab.test\r\n\r\n";
        let found = scan(&with_request(true, "lab.test", req, head, b"{}"));
        let hit = found.iter().find(|f| f.kind == "password-in-url").unwrap();
        // Review P-3: Medium, as other scanners rate it.
        assert_eq!(hit.severity, ScanSeverity::Medium);
        assert_eq!(hit.point.as_ref().unwrap().name, "password");
        // The value is never copied into the evidence.
        assert!(!hit.evidence.as_ref().unwrap().contains("hunter2"));
        // An empty value, or a name that only looks similar, is not flagged.
        // Review P-3: words and flags are not passwords.
        for target in [
            "/login?password=",
            "/x?pwd=/home",
            "/x?pass=1",
            "/x?passwordless=1",
            "/forgot?password=reset",
            "/x?password=true",
            "/x?password=1",
            "/x?Password=RESET",
        ] {
            let req = format!("GET {target} HTTP/1.1\r\nHost: lab.test\r\n\r\n");
            assert!(
                !kinds(&scan(&with_request(
                    true,
                    "lab.test",
                    req.as_bytes(),
                    head,
                    b"{}"
                )))
                .contains(&"password-in-url"),
                "{target}"
            );
        }
    }

    #[test]
    fn private_addresses_are_found_in_headers_and_bodies_but_not_in_examples() {
        let req = b"GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n";
        let html = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        // In a header: Low, firm, about that header.
        let head = b"HTTP/1.1 302 Found\r\nLocation: http://10.20.30.40:8080/app\r\n\r\n";
        let found = scan(&with_request(true, "shop.example", req, head, b""));
        let hit = found
            .iter()
            .find(|f| f.kind == "private-ip-disclosure")
            .unwrap();
        assert_eq!(hit.severity, ScanSeverity::Low);
        assert_eq!(hit.confidence, ScanConfidence::Firm);
        assert_eq!(hit.point.as_ref().unwrap().name, "location");
        assert_eq!(hit.evidence.as_deref(), Some("location: 10.20.30.40"));
        // In page text: Info, tentative.
        let body = b"<p>Upstream 192.168.1.20 timed out</p>";
        let found = scan(&with_request(true, "shop.example", req, html, body));
        let hit = found
            .iter()
            .find(|f| f.kind == "private-ip-disclosure")
            .unwrap();
        assert_eq!(
            (hit.severity, hit.confidence),
            (ScanSeverity::Info, ScanConfidence::Tentative)
        );
        // Not in code or example blocks, not as part of a version or a name,
        // not when out of range, and not public addresses.
        for body in [
            &b"<pre>ssh admin@10.0.0.5</pre><code>172.16.0.1</code>"[..],
            b"<p>Version 10.0.0.12.4 and 1.10.0.1</p>",
            b"<p>host-10.0.0.5-a and 192.168.1.300</p>",
            b"<p>8.8.8.8 and 172.32.0.1 and 11.0.0.1</p>",
            // Review P-4: a version after a letter, and ranges listed in code.
            b"<p>Release v10.2.3.4</p>",
            b"<script>var ranges=[\"10.0.0.0/8\",\"192.168.0.0/16\"];</script>",
        ] {
            let found = scan(&with_request(true, "shop.example", req, html, body));
            assert!(
                !kinds(&found).contains(&"private-ip-disclosure"),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        // A site that is itself on a private or local address tells nothing new.
        for host in ["192.168.1.5", "127.0.0.1", "intranet.local", "localhost"] {
            let found = scan(&with_request(true, host, req, head, b""));
            assert!(!kinds(&found).contains(&"private-ip-disclosure"), "{host}");
        }
    }

    #[test]
    fn only_responses_that_look_authenticated_are_checked_for_caching() {
        let json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        let bearer = b"GET /me HTTP/1.1\r\nHost: shop.example\r\nAuthorization: Bearer abc\r\n\r\n";
        let found = scan(&with_request(true, "shop.example", bearer, json, b"{}"));
        let hit = found
            .iter()
            .find(|f| f.kind == "cacheable-authenticated-response")
            .unwrap();
        assert_eq!(
            (hit.severity, hit.confidence),
            (ScanSeverity::Low, ScanConfidence::Tentative)
        );
        assert_eq!(hit.evidence.as_deref(), Some("no Cache-Control"));
        let session =
            b"GET /me HTTP/1.1\r\nHost: shop.example\r\nCookie: _ga=1; PHPSESSID=x\r\n\r\n";
        assert!(
            kinds(&scan(&with_request(
                true,
                "shop.example",
                session,
                json,
                b"{}"
            )))
            .contains(&"cacheable-authenticated-response")
        );
        // no-store or private is enough.
        for cc in ["no-store", "private, max-age=60", "no-cache, no-store"] {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: {cc}\r\n\r\n"
            );
            assert!(
                !kinds(&scan(&with_request(
                    true,
                    "shop.example",
                    bearer,
                    head.as_bytes(),
                    b"{}"
                )))
                .contains(&"cacheable-authenticated-response"),
                "{cc}"
            );
        }
        // Review P-2: anti-forgery cookies are set for anonymous visitors.
        for cookie in [
            "csrftoken=abc",
            "XSRF-TOKEN=abc",
            "_csrf=abc",
            "csrf_token=abc",
        ] {
            let req = format!(
                "GET /me HTTP/1.1\r\nHost: shop.example\r\nCookie: _ga=1; {cookie}\r\n\r\n"
            );
            assert!(
                !kinds(&scan(&with_request(
                    true,
                    "shop.example",
                    req.as_bytes(),
                    json,
                    b"{}"
                )))
                .contains(&"cacheable-authenticated-response"),
                "{cookie}"
            );
        }
        // Analytics cookies alone, an image, or an error do not count.
        let analytics =
            b"GET /me HTTP/1.1\r\nHost: shop.example\r\nCookie: _ga=1; theme=dark\r\n\r\n";
        assert!(
            !kinds(&scan(&with_request(
                true,
                "shop.example",
                analytics,
                json,
                b"{}"
            )))
            .contains(&"cacheable-authenticated-response")
        );
        let image = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n";
        assert!(
            !kinds(&scan(&with_request(
                true,
                "shop.example",
                bearer,
                image,
                b"x"
            )))
            .contains(&"cacheable-authenticated-response")
        );
        let mut denied = with_request(true, "shop.example", bearer, json, b"{}");
        denied.status = Some(401);
        assert!(!kinds(&scan(&denied)).contains(&"cacheable-authenticated-response"));
    }

    #[test]
    fn a_stylesheet_over_http_is_mixed_content() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let css = br#"<link rel="stylesheet" href="http://cdn.example/a.css">"#;
        let found = scan(&ob(true, head, css));
        let hit = found.iter().find(|f| f.kind == "mixed-content").unwrap();
        assert_eq!(
            hit.evidence.as_deref(),
            Some("a stylesheet link with an http:// href")
        );
        // A plain link to another page, or the same page over HTTP, is not.
        let link =
            br#"<a href="http://other.example/">x</a><link rel="canonical" href="http://x/">"#;
        assert!(!kinds(&scan(&ob(true, head, link))).contains(&"mixed-content"));
        assert!(!kinds(&scan(&ob(false, head, css))).contains(&"mixed-content"));
    }

    #[test]
    fn a_directory_listing_is_one_finding() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let body = b"<html><title>Index of /files</title><a>Parent Directory</a></html>";
        let found = scan(&ob(true, head, body));
        assert_eq!(
            found
                .iter()
                .filter(|f| f.kind == "directory-listing")
                .count(),
            1
        );
    }
}
