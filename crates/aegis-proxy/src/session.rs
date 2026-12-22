// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Pure HTTP session helpers for B2: RFC 6265 `Set-Cookie` parsing, cookie
//! matching and `Cookie` header injection, session validity matching, and
//! macro token extraction (header, regex, HTML `<input>` value).

use aegis_model::{
    ExtractedVar, MacroExtractSource, MacroExtractor, SessionCookie, SessionValidityCheck,
};
use aegis_scope::is_public_suffix;
use regex::RegexBuilder;

/// Bound compiled extractor regex size so untrusted patterns stay safe.
const MAX_EXTRACTOR_REGEX_SIZE: usize = 256 * 1024;
/// Bound body slice scanned by extractors / validity checks.
const MAX_SCAN_TEXT: usize = 2 * 1024 * 1024;
/// Bound individual `Set-Cookie` header value length and headers per response.
const MAX_COOKIE_VALUE_BYTES: usize = 16 * 1024;
const MAX_SET_COOKIE_LINE_BYTES: usize = 32 * 1024;
const MAX_SET_COOKIES_PER_RESPONSE: usize = 256;

fn is_ip_literal(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>().is_ok()
}

/// Returns true if `host` matches a session rule's `host_pattern`.
#[must_use]
pub fn rule_matches_host(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() {
        return true;
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix('.') {
        !is_ip_literal(&h) && (h == suffix || h.ends_with(&p))
    } else {
        h == p
    }
}

fn default_cookie_path(request_path: &str) -> String {
    let path = request_path.split('?').next().unwrap_or("/");
    if !path.starts_with('/') {
        return "/".to_owned();
    }
    let Some(slash) = path.rfind('/') else {
        return "/".to_owned();
    };
    if slash == 0 {
        "/".to_owned()
    } else {
        path[..slash].to_owned()
    }
}

fn domain_matches_origin(cookie_domain: &str, origin_host: &str) -> bool {
    let d = cookie_domain
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let o = origin_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if d.is_empty() || o.is_empty() || d.contains("..") || is_public_suffix(&d) {
        return false;
    }
    if is_ip_literal(&o) || is_ip_literal(&d) {
        return o == d;
    }
    o == d || o.ends_with(&format!(".{d}"))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn parse_month(s: &str) -> Option<i64> {
    match s.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Parses an HTTP-date (IMF-fixdate / RFC 1123, RFC 850, or asctime) into Unix ms UTC.
fn parse_http_date_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let (day, month, mut year, hour, min, sec) = if let Some((_, rest)) = s.split_once(',') {
        let parts: Vec<&str> = rest
            .split([' ', '-', ':'])
            .filter(|p| !p.is_empty())
            .collect();
        if parts.len() < 6 {
            return None;
        }
        (
            parts[0].parse::<i64>().ok()?,
            parse_month(parts[1])?,
            parts[2].parse::<i64>().ok()?,
            parts[3].parse::<i64>().ok()?,
            parts[4].parse::<i64>().ok()?,
            parts[5].parse::<i64>().ok()?,
        )
    } else {
        // Support `Sun Nov  6 08:49:37 1994` (asctime) as well as `06 Nov 1994 08:49:37 GMT`.
        let parts: Vec<&str> = s.split([' ', '-', ':']).filter(|p| !p.is_empty()).collect();
        if parts.len() >= 6 && parse_month(parts[1]).is_some() && parts[0].parse::<i64>().is_err() {
            // asctime: Wkd Mon DD HH MM SS YYYY
            if parts.len() < 7 {
                return None;
            }
            (
                parts[2].parse::<i64>().ok()?,
                parse_month(parts[1])?,
                parts[6].parse::<i64>().ok()?,
                parts[3].parse::<i64>().ok()?,
                parts[4].parse::<i64>().ok()?,
                parts[5].parse::<i64>().ok()?,
            )
        } else if parts.len() >= 6 {
            (
                parts[0].parse::<i64>().ok()?,
                parse_month(parts[1])?,
                parts[2].parse::<i64>().ok()?,
                parts[3].parse::<i64>().ok()?,
                parts[4].parse::<i64>().ok()?,
                parts[5].parse::<i64>().ok()?,
            )
        } else {
            return None;
        }
    };
    if year < 100 {
        year += if year >= 70 { 1900 } else { 2000 };
    }
    if !(1970..=9999).contains(&year)
        || !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse (days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec;
    secs.checked_mul(1000)
}

fn parse_max_age(raw: &str, now_ms: i64) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if trimmed.starts_with('-') {
        return Some(0);
    }
    match trimmed.parse::<i64>() {
        Ok(0) => Some(0),
        Ok(secs) => Some(now_ms.saturating_add(secs.saturating_mul(1000))),
        // Per RFC 6265 §5.2.2, clamp oversized positive delta-seconds instead of dropping Max-Age.
        Err(_) => Some(i64::MAX),
    }
}

/// Parses every valid `Set-Cookie` header in `head` for `origin_host` and `request_path`.
/// Cookies targeting a public suffix or an unrelated domain are ignored.
#[must_use]
pub fn parse_set_cookies(
    head: &[u8],
    origin_host: &str,
    request_path: &str,
    now_ms: i64,
) -> Vec<SessionCookie> {
    parse_set_cookies_for_scheme(head, true, origin_host, request_path, now_ms)
}

/// Parses every valid `Set-Cookie` header in `head`, enforcing `Secure` cookie
/// rules against `https` (a plain HTTP response cannot set `Secure`,
/// `__Secure-`, or `__Host-` cookies).
#[must_use]
pub fn parse_set_cookies_for_scheme(
    head: &[u8],
    https: bool,
    origin_host: &str,
    request_path: &str,
    now_ms: i64,
) -> Vec<SessionCookie> {
    let origin = origin_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if origin.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in head.split(|&b| b == b'\n').skip(1) {
        if out.len() >= MAX_SET_COOKIES_PER_RESPONSE {
            break;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > MAX_SET_COOKIE_LINE_BYTES {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if !line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(b"set-cookie")
        {
            continue;
        }
        let Ok(raw_val) = std::str::from_utf8(line[colon + 1..].trim_ascii()) else {
            continue;
        };
        let mut parts = raw_val.split(';');
        let Some(nv) = parts.next() else {
            continue;
        };
        let Some((raw_name, raw_cookie_val)) = nv.split_once('=') else {
            continue;
        };
        let name = raw_name.trim();
        let value = raw_cookie_val.trim();
        if name.is_empty()
            || name.len() > 256
            || value.len() > MAX_COOKIE_VALUE_BYTES
            || name
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b";,=".contains(&b))
            || value.contains(['\r', '\n', '\0'])
        {
            continue;
        }
        let mut domain = origin.clone();
        let mut has_domain_attr = false;
        let mut path = default_cookie_path(request_path);
        let mut secure = false;
        let mut http_only = false;
        let mut max_age: Option<i64> = None;
        let mut expires: Option<i64> = None;
        let mut domain_invalid = false;

        for attr in parts {
            let attr = attr.trim();
            if attr.is_empty() {
                continue;
            }
            if let Some((k, v)) = attr.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("domain") {
                    let clean = v
                        .trim_start_matches('.')
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if clean.is_empty() {
                        // RFC 6265 §5.2.3: ignore empty Domain attribute.
                        continue;
                    }
                    if clean == origin && is_public_suffix(&clean) {
                        // RFC 6265 §5.3 step 5: a host that is itself a public
                        // suffix, such as `localhost`, may name itself. The
                        // cookie is then for that host alone (E-28).
                        domain = origin.clone();
                        has_domain_attr = true;
                        domain_invalid = false;
                    } else if domain_matches_origin(&clean, &origin) {
                        domain = if is_ip_literal(&origin) {
                            origin.clone()
                        } else {
                            format!(".{clean}")
                        };
                        has_domain_attr = true;
                        domain_invalid = false;
                    } else {
                        domain_invalid = true;
                    }
                } else if k.eq_ignore_ascii_case("path")
                    && v.starts_with('/')
                    && v.len() <= 1024
                    && !v.chars().any(char::is_control)
                {
                    path = v.to_owned();
                } else if k.eq_ignore_ascii_case("max-age")
                    && let Some(ms) = parse_max_age(v, now_ms)
                {
                    max_age = Some(ms);
                } else if k.eq_ignore_ascii_case("expires") {
                    expires = parse_http_date_ms(v);
                }
            } else if attr.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if attr.eq_ignore_ascii_case("httponly") {
                http_only = true;
            }
        }
        if domain_invalid {
            continue;
        }
        if secure && !https {
            continue;
        }
        if name.starts_with("__Secure-") && (!secure || !https) {
            continue;
        }
        if name.starts_with("__Host-") && (!secure || !https || has_domain_attr || path != "/") {
            continue;
        }
        let expires_at = max_age.or(expires);
        out.push(SessionCookie {
            id: 0,
            domain,
            path,
            name: name.to_owned(),
            value: value.to_owned(),
            secure,
            http_only,
            expires_at,
            updated_at: now_ms,
        });
    }
    out
}

/// True when `cookie` applies to a request to `(https, host, path)` at `now_ms`.
#[must_use]
pub fn cookie_matches(
    cookie: &SessionCookie,
    https: bool,
    host: &str,
    path: &str,
    now_ms: i64,
) -> bool {
    if cookie.expires_at.is_some_and(|exp| exp <= now_ms) {
        return false;
    }
    if cookie.secure && !https {
        return false;
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let d = cookie
        .domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let domain_ok = if let Some(bare) = d.strip_prefix('.') {
        !is_ip_literal(&h) && (h == bare || h.ends_with(&d))
    } else {
        h == d
    };
    if !domain_ok {
        return false;
    }
    let req_path = path.split('?').next().unwrap_or("/");
    if cookie.path == "/" || req_path == cookie.path {
        return true;
    }
    req_path.starts_with(&cookie.path)
        && (cookie.path.ends_with('/') || req_path.as_bytes().get(cookie.path.len()) == Some(&b'/'))
}

/// Merges `cookies` into the outgoing `Cookie` header of `request_text`.
/// Matching cookies from the jar overwrite stale cookies of the same name while
/// preserving unrelated cookies already in the request. Most-specific cookies
/// (longest path, host-only before domain, newest) win on duplicate names. A
/// cookie named in `keep` stays as the request has it: it carries a payload,
/// and the jar's value over it would send the payload nowhere (E-6).
#[must_use]
pub fn inject_cookies(request_text: &str, cookies: &[&SessionCookie], keep: &[String]) -> String {
    if cookies.is_empty() {
        return request_text.to_owned();
    }
    let mut ordered: Vec<&SessionCookie> = cookies.to_vec();
    ordered.sort_by(|a, b| {
        b.path
            .len()
            .cmp(&a.path.len())
            .then_with(|| a.domain.starts_with('.').cmp(&b.domain.starts_with('.')))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| b.id.cmp(&a.id))
    });

    let (head, sep, body) = match request_text.find("\r\n\r\n") {
        Some(i) => (&request_text[..i], "\r\n\r\n", &request_text[i + 4..]),
        None => match request_text.find("\n\n") {
            Some(i) => (&request_text[..i], "\n\n", &request_text[i + 2..]),
            None => (request_text.trim_end_matches(['\r', '\n']), "\r\n\r\n", ""),
        },
    };
    let eol = if sep == "\n\n" { "\n" } else { "\r\n" };
    let mut lines: Vec<&str> = head.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let first = lines.first().copied().unwrap_or_default();

    // Each cookie's name and its text as written.
    let mut items: Vec<(String, String)> = Vec::new();
    let mut kept = Vec::with_capacity(lines.len() + 1);
    kept.push(first.to_owned());

    for line in lines.drain(1..) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("cookie")
        {
            for item in val.split(';').map(str::trim).filter(|i| !i.is_empty()) {
                let name = item.split('=').next().unwrap_or_default().trim();
                items.push((name.to_owned(), item.to_owned()));
            }
            continue;
        }
        kept.push(line.to_owned());
    }

    let mut applied: Vec<&str> = Vec::with_capacity(ordered.len());
    for c in ordered {
        if applied.contains(&c.name.as_str()) || keep.contains(&c.name) {
            continue;
        }
        applied.push(c.name.as_str());
        let text = format!("{}={}", c.name, c.value);
        match items.iter().position(|(n, _)| *n == c.name) {
            Some(at) => {
                items[at].1 = text;
                let mut seen = 0;
                items.retain(|(n, _)| {
                    seen += usize::from(*n == c.name);
                    *n != c.name || seen == 1
                });
            }
            None => items.push((c.name.clone(), text)),
        }
    }

    if !items.is_empty() {
        let joined: Vec<String> = items.into_iter().map(|(_, text)| text).collect();
        kept.push(format!("Cookie: {}", joined.join("; ")));
    }

    format!("{}{sep}{body}", kept.join(eol))
}

fn header_ci(head: &[u8], target_name: &str) -> Option<String> {
    for line in head.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(target_name.as_bytes())
        {
            return std::str::from_utf8(line[colon + 1..].trim_ascii())
                .ok()
                .map(str::to_owned);
        }
    }
    None
}

/// True if the response triggers a session validity failure check.
#[must_use]
pub fn response_triggers_validity(
    check: &SessionValidityCheck,
    status: u16,
    head: &[u8],
    body: &[u8],
) -> bool {
    if check.status_codes.contains(&status) {
        return true;
    }
    if let Some(redir) = &check.redirect_contains
        && (300..400).contains(&status)
        && let Some(loc) = header_ci(head, "location")
        && loc
            .to_ascii_lowercase()
            .contains(&redir.to_ascii_lowercase())
    {
        return true;
    }
    if let Some(needle) = &check.body_contains {
        let slice = &body[..body.len().min(MAX_SCAN_TEXT)];
        let text = String::from_utf8_lossy(slice).to_ascii_lowercase();
        if text.contains(&needle.to_ascii_lowercase()) {
            return true;
        }
    }
    false
}

/// Validates a `BodyRegex` extractor pattern before saving.
pub fn validate_extractor_regex(pattern: &str) -> Result<(), String> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_EXTRACTOR_REGEX_SIZE)
        .build()
        .map(|_| ())
        .map_err(|e| format!("invalid regular expression: {e}"))
}

/// Extracts named dynamic variables (such as CSRF tokens) from a macro step's
/// response head and decoded body.
#[must_use]
pub fn extract_macro_vars(
    extractors: &[MacroExtractor],
    head: &[u8],
    body: &[u8],
) -> Vec<ExtractedVar> {
    extract_macro_vars_checked(extractors, head, body).0
}

/// Extracts named dynamic variables and reports per-extractor failures (invalid
/// regex or unmatched extractor).
#[must_use]
pub fn extract_macro_vars_checked(
    extractors: &[MacroExtractor],
    head: &[u8],
    body: &[u8],
) -> (Vec<ExtractedVar>, Vec<String>) {
    let body_text = String::from_utf8_lossy(&body[..body.len().min(MAX_SCAN_TEXT)]);
    let mut out = Vec::new();
    let mut failures = Vec::new();
    for ex in extractors {
        match ex.source {
            MacroExtractSource::Header => match header_ci(head, &ex.pattern) {
                Some(val) => out.push(ExtractedVar {
                    name: ex.name.clone(),
                    value: val,
                }),
                None => failures.push(format!(
                    "extractor '{}': header '{}' not present",
                    ex.name, ex.pattern
                )),
            },
            MacroExtractSource::BodyRegex => match RegexBuilder::new(&ex.pattern)
                .size_limit(MAX_EXTRACTOR_REGEX_SIZE)
                .build()
            {
                Ok(re) => match re.captures(&body_text).and_then(|caps| {
                    caps.get(1)
                        .or_else(|| caps.get(0))
                        .map(|m| m.as_str().to_owned())
                }) {
                    Some(val) => out.push(ExtractedVar {
                        name: ex.name.clone(),
                        value: val,
                    }),
                    None => failures.push(format!(
                        "extractor '{}': regex did not match response body",
                        ex.name
                    )),
                },
                Err(e) => failures.push(format!("extractor '{}': invalid regex ({e})", ex.name)),
            },
            MacroExtractSource::InputField => match extract_input_value(&body_text, &ex.pattern) {
                Some(val) => out.push(ExtractedVar {
                    name: ex.name.clone(),
                    value: val,
                }),
                None => failures.push(format!(
                    "extractor '{}': <input name=\"{}\"> not found",
                    ex.name, ex.pattern
                )),
            },
        }
    }
    (out, failures)
}

fn decode_basic_html_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
}

fn extract_input_value(html: &str, field_name: &str) -> Option<String> {
    let re_tag = RegexBuilder::new(r"(?is)<input\b[^>]*>")
        .size_limit(MAX_EXTRACTOR_REGEX_SIZE)
        .build()
        .ok()?;
    let re_attr =
        RegexBuilder::new(r#"(?is)\b(name|value)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
            .size_limit(MAX_EXTRACTOR_REGEX_SIZE)
            .build()
            .ok()?;
    for tag in re_tag.find_iter(html) {
        let mut matched_name = false;
        let mut value = None;
        for cap in re_attr.captures_iter(tag.as_str()) {
            let attr_name = cap.get(1)?.as_str();
            let attr_val = cap
                .get(2)
                .or_else(|| cap.get(3))
                .or_else(|| cap.get(4))?
                .as_str();
            if attr_name.eq_ignore_ascii_case("name") && attr_val == field_name {
                matched_name = true;
            } else if attr_name.eq_ignore_ascii_case("value") {
                value = Some(decode_basic_html_entities(attr_val));
            }
        }
        if matched_name {
            return value;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_set_cookies_and_rejects_public_suffix_and_cross_domain() {
        let head = b"HTTP/1.1 200 OK\r\n\
            Set-Cookie: sid=abc123; Path=/app; HttpOnly; Secure\r\n\
            Set-Cookie: sub=ok; Domain=app.example.com; Max-Age=300\r\n\
            Set-Cookie: psl=bad; Domain=co.uk\r\n\
            Set-Cookie: cross=bad; Domain=other.com\r\n\
            Set-Cookie: gone=old; Max-Age=0\r\n\r\n";
        let cookies = parse_set_cookies(head, "sub.app.example.com", "/app/login", 1_000_000);
        assert_eq!(cookies.len(), 3);
        assert_eq!(cookies[0].name, "sid");
        assert_eq!(cookies[0].domain, "sub.app.example.com");
        assert_eq!(cookies[0].path, "/app");
        assert!(cookies[0].secure);
        assert!(cookies[0].http_only);

        assert_eq!(cookies[1].name, "sub");
        assert_eq!(cookies[1].domain, ".app.example.com");
        assert_eq!(cookies[1].expires_at, Some(1_300_000));

        assert_eq!(cookies[2].name, "gone");
        assert_eq!(cookies[2].expires_at, Some(0));
    }

    /// E-28: a host that is itself a public suffix, `localhost` above all, may
    /// name itself; the cookie is then for that host alone.
    #[test]
    fn a_cookie_for_localhost_is_kept_for_localhost() {
        let head = b"HTTP/1.1 200 OK\r\n\
            Set-Cookie: sid=1; Domain=localhost\r\n\
            Set-Cookie: dot=2; Domain=.LocalHost\r\n\
            Set-Cookie: __Host-x=3; Domain=localhost; Path=/; Secure\r\n\r\n";
        let cookies = parse_set_cookies(head, "localhost", "/", 1);
        let names: Vec<_> = cookies.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["sid", "dot"]);
        for cookie in &cookies {
            assert_eq!(cookie.domain, "localhost");
            assert!(cookie_matches(cookie, false, "localhost", "/", 1));
            assert!(!cookie_matches(cookie, false, "app.localhost", "/", 1));
        }
        // Never for a suffix the host is only under.
        assert!(parse_set_cookies(head, "app.localhost", "/", 1).is_empty());
    }

    #[test]
    fn cookie_edge_cases_prefixes_max_age_ips_and_malformed() {
        // Max-Age overrides Expires; negative Max-Age deletes; overflow clamps to i64::MAX.
        let head = b"HTTP/1.1 200 OK\r\n\
            Set-Cookie: a=1; Max-Age=10; Expires=Thu, 01 Jan 1970 00:00:00 GMT\r\n\
            Set-Cookie: b=2; Max-Age=-5; Expires=Wed, 21 Oct 2099 07:28:00 GMT\r\n\
            Set-Cookie: c=3; Max-Age=999999999999999999999\r\n\
            Set-Cookie: __Host-id=ok; Path=/; Secure; HttpOnly\r\n\
            Set-Cookie: __Host-bad=no; Path=/app; Secure\r\n\
            Set-Cookie: __Host-dom=no; Domain=app.example.com; Path=/; Secure\r\n\
            Set-Cookie: __Secure-bad=no; Path=/\r\n\
            Set-Cookie: bad\rname=1\r\n\r\n";
        let cookies = parse_set_cookies_for_scheme(head, true, "app.example.com", "/login", 5_000);
        let names: Vec<&str> = cookies.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "__Host-id"]);
        assert_eq!(cookies[0].expires_at, Some(15_000));
        assert_eq!(cookies[1].expires_at, Some(0));
        assert_eq!(cookies[2].expires_at, Some(i64::MAX));

        // Plain HTTP refuses Secure, __Secure-, and __Host- cookies.
        let http_cookies =
            parse_set_cookies_for_scheme(head, false, "app.example.com", "/login", 5_000);
        let http_names: Vec<&str> = http_cookies.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(http_names, ["a", "b", "c"]);

        // IP origin refuses suffix-matching Domain=1.1.
        let ip_head = b"HTTP/1.1 200 OK\r\nSet-Cookie: x=1; Domain=0.0.1\r\nSet-Cookie: y=2; Domain=127.0.0.1\r\n\r\n";
        let ip_cookies = parse_set_cookies_for_scheme(ip_head, false, "127.0.0.1", "/", 1_000);
        assert_eq!(ip_cookies.len(), 1);
        assert_eq!(ip_cookies[0].name, "y");
        assert_eq!(ip_cookies[0].domain, "127.0.0.1");
    }

    #[test]
    fn matching_and_injecting_cookies_preserves_other_cookies_and_specificity() {
        let root_sid = SessionCookie {
            id: 1,
            domain: ".example.test".to_owned(),
            path: "/".to_owned(),
            name: "sid".to_owned(),
            value: "root".to_owned(),
            secure: true,
            http_only: true,
            expires_at: None,
            updated_at: 100,
        };
        let api_sid = SessionCookie {
            id: 2,
            domain: "api.example.test".to_owned(),
            path: "/api".to_owned(),
            name: "sid".to_owned(),
            value: "fresh".to_owned(),
            secure: true,
            http_only: true,
            expires_at: None,
            updated_at: 1,
        };
        assert!(cookie_matches(
            &api_sid,
            true,
            "api.example.test",
            "/api/v1",
            500
        ));
        assert!(!cookie_matches(
            &api_sid,
            false,
            "api.example.test",
            "/api/v1",
            500
        ));
        assert!(!cookie_matches(
            &api_sid,
            true,
            "api.example.test",
            "/apiv2",
            500
        ));

        let req = "GET /api/v1 HTTP/1.1\r\nHost: api.example.test\r\nCookie: sid=stale; theme=dark\r\n\r\n";
        // Pass root_sid AFTER api_sid to verify specificity (longer path + host-only) still wins.
        let updated = inject_cookies(req, &[&api_sid, &root_sid], &[]);
        assert!(
            updated.contains("Cookie: sid=fresh; theme=dark\r\n"),
            "{updated}"
        );
        // A cookie that carries a payload stays as written, odd text too.
        let probe = "GET /api/v1 HTTP/1.1\r\nCookie: sid='\"<; bare; theme=dark\r\n\r\n";
        let kept = inject_cookies(probe, &[&api_sid], &["sid".to_owned()]);
        assert!(
            kept.contains("Cookie: sid='\"<; bare; theme=dark\r\n"),
            "{kept}"
        );
    }

    #[test]
    fn extracts_csrf_from_input_header_and_regex() {
        let head = b"HTTP/1.1 200 OK\r\nX-Next-Token: hdr-99\r\n\r\n";
        let body = br#"<form><input value="tok&amp;42" type="hidden" name="csrf_token"></form>"#;
        let (vars, failures) = extract_macro_vars_checked(
            &[
                MacroExtractor {
                    name: "csrf".to_owned(),
                    source: MacroExtractSource::InputField,
                    pattern: "csrf_token".to_owned(),
                },
                MacroExtractor {
                    name: "hdr".to_owned(),
                    source: MacroExtractSource::Header,
                    pattern: "x-next-token".to_owned(),
                },
                MacroExtractor {
                    name: "re".to_owned(),
                    source: MacroExtractSource::BodyRegex,
                    pattern: r#"value="([^"]+)""#.to_owned(),
                },
            ],
            head,
            body,
        );
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].value, "tok&42");
        assert_eq!(vars[1].value, "hdr-99");
        assert_eq!(vars[2].value, "tok&amp;42");

        let (vars2, failures2) = extract_macro_vars_checked(
            &[MacroExtractor {
                name: "missing".to_owned(),
                source: MacroExtractSource::InputField,
                pattern: "nope".to_owned(),
            }],
            head,
            body,
        );
        assert!(vars2.is_empty());
        assert_eq!(failures2.len(), 1);
        assert!(validate_extractor_regex("(unclosed").is_err());
    }

    #[test]
    fn http_date_parses_rfc1123_rfc850_and_asctime() {
        assert_eq!(parse_http_date_ms("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date_ms("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777_000)
        );
        assert_eq!(
            parse_http_date_ms("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(784_111_777_000)
        );
        assert_eq!(
            parse_http_date_ms("Sun Nov  6 08:49:37 1994"),
            Some(784_111_777_000)
        );
        assert_eq!(parse_http_date_ms("Thu, 30 Feb 2026 00:00:00 GMT"), None);
    }

    #[test]
    fn validity_checks_match_status_redirect_and_body() {
        let check = SessionValidityCheck {
            status_codes: vec![401],
            redirect_contains: Some("/login".to_owned()),
            body_contains: Some("session expired".to_owned()),
        };
        assert!(response_triggers_validity(
            &check,
            401,
            b"HTTP/1.1 401\r\n\r\n",
            b""
        ));
        assert!(response_triggers_validity(
            &check,
            302,
            b"HTTP/1.1 302 Found\r\nLocation: /auth/LOGIN?next=/\r\n\r\n",
            b""
        ));
        assert!(!response_triggers_validity(
            &check,
            200,
            b"HTTP/1.1 200 OK\r\nLocation: /login\r\n\r\n",
            b"welcome"
        ));
        assert!(response_triggers_validity(
            &check,
            200,
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"Your Session Expired, please sign in"
        ));
    }
}
