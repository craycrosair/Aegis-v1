// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Passive scan checks: things a response says about itself, found without
//! sending anything of our own. Each check reads one exchange and reports
//! issues that need no probing to confirm — missing security headers, weak
//! cookie flags, version banners, cleartext password forms and the like.
//!
//! The checks are deliberately low on false positives: a check fires only when
//! the evidence is in the exchange itself.

use aegis_model::{ScanConfidence, ScanSeverity};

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

fn body_lower(body: &[u8]) -> String {
    let end = body.len().min(MAX_PASSIVE_BODY);
    String::from_utf8_lossy(&body[..end]).to_ascii_lowercase()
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
    }
}

/// Runs every passive check against one exchange.
pub fn scan(ob: &Observed) -> Vec<Finding> {
    let mut out = Vec::new();
    let html = is_html(ob.response_head);
    let ok = ob.status.is_some_and(|s| (200..400).contains(&s));

    if ob.https && !has(ob.response_head, "strict-transport-security") {
        out.push(finding(
            "hsts-missing",
            ScanSeverity::Low,
            ScanConfidence::Firm,
            "Strict-Transport-Security not set",
            "The HTTPS response did not set Strict-Transport-Security, so a browser may be \
             talked into using plain HTTP on a later visit.",
            "Send Strict-Transport-Security with a max-age of at least six months, and \
             includeSubDomains where every subdomain is HTTPS.",
            None,
        ));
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

    if html
        && !has(ob.response_head, "x-frame-options")
        && !header(ob.response_head, "content-security-policy")
            .is_some_and(|v| v.to_ascii_lowercase().contains("frame-ancestors"))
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
            ));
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
            ));
        }
        if !attr("samesite") {
            out.push(finding(
                "cookie-no-samesite",
                ScanSeverity::Info,
                ScanConfidence::Firm,
                "Cookie set without SameSite",
                "A cookie set no SameSite attribute, so its default behaviour across sites \
                 depends on the browser.",
                "Set SameSite (Lax or Strict) on cookies.",
                Some(name.to_string()),
            ));
        }
    }

    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ] {
        if let Some(value) = header(ob.response_head, name)
            && value.chars().any(|c| c.is_ascii_digit())
        {
            out.push(finding(
                "version-disclosure",
                ScanSeverity::Info,
                ScanConfidence::Firm,
                "Software version disclosed",
                "A response header named the server software and its version, which helps an \
                 attacker look up known weaknesses.",
                "Remove or shorten the version in server banners where the platform allows it.",
                Some(format!("{name}: {value}")),
            ));
            break;
        }
    }

    if !ob.https && html && body_lower(ob.response_body).contains("type=\"password\"") {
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

    if ok && html {
        let body = body_lower(ob.response_body);
        if body.contains("<title>index of /") || body.contains(">index of /") {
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
    }

    if let Some(origin) = header(ob.response_head, "access-control-allow-origin") {
        let credentials = header(ob.response_head, "access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if origin.trim() == "*" && credentials {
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
        }
    }

    out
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
}
