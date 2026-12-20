// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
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

/// Returns true if `host` matches a session rule's `host_pattern`.
#[must_use]
pub fn rule_matches_host(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    if p.is_empty() {
        return true;
    }
    let h = host.trim().to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix('.') {
        h == suffix || h.ends_with(&p)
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
    let d = cookie_domain.trim_start_matches('.').to_ascii_lowercase();
    let o = origin_host.trim().to_ascii_lowercase();
    if d.is_empty() || o.is_empty() || is_public_suffix(&d) {
        return false;
    }
    o == d || o.ends_with(&format!(".{d}"))
}

/// Parses an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix ms UTC.
fn parse_http_date_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let after_comma = s.split_once(',').map_or(s, |(_, rest)| rest.trim());
    let parts: Vec<&str> = after_comma
        .split([' ', '-', ':'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() < 6 {
        return None;
    }
    let day: i64 = parts[0].parse().ok()?;
    let month: i64 = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let mut year: i64 = parts[2].parse().ok()?;
    if year < 100 {
        year += if year >= 70 { 1900 } else { 2000 };
    }
    let hour: i64 = parts[3].parse().ok()?;
    let min: i64 = parts[4].parse().ok()?;
    let sec: i64 = parts[5].parse().ok()?;
    if !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
        || !(1970..=9999).contains(&year)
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

/// Parses every valid `Set-Cookie` header in `head` for `origin_host` and `request_path`.
/// Cookies targeting a public suffix or an unrelated domain are ignored.
#[must_use]
pub fn parse_set_cookies(
    head: &[u8],
    origin_host: &str,
    request_path: &str,
    now_ms: i64,
) -> Vec<SessionCookie> {
    let origin = origin_host.trim().to_ascii_lowercase();
    if origin.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in head.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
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
            || name
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b";,=".contains(&b))
            || value.contains(['\r', '\n', '\0'])
        {
            continue;
        }
        let mut domain = origin.clone();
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
                    let clean = v.trim_start_matches('.').to_ascii_lowercase();
                    if domain_matches_origin(&clean, &origin) {
                        domain = format!(".{clean}");
                    } else {
                        domain_invalid = true;
                    }
                } else if k.eq_ignore_ascii_case("path") && v.starts_with('/') && v.len() <= 1024 {
                    path = v.to_owned();
                } else if k.eq_ignore_ascii_case("max-age")
                    && let Ok(secs) = v.parse::<i64>()
                {
                    max_age = Some(if secs <= 0 {
                        0
                    } else {
                        now_ms.saturating_add(secs.saturating_mul(1000))
                    });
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
    let h = host.trim().to_ascii_lowercase();
    let d = cookie.domain.trim().to_ascii_lowercase();
    let domain_ok = if let Some(bare) = d.strip_prefix('.') {
        h == bare || h.ends_with(&d)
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
/// preserving unrelated cookies already in the request.
#[must_use]
pub fn inject_cookies(request_text: &str, cookies: &[&SessionCookie]) -> String {
    if cookies.is_empty() {
        return request_text.to_owned();
    }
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

    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut kept = Vec::with_capacity(lines.len() + 1);
    kept.push(first.to_owned());

    for line in lines.drain(1..) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("cookie")
        {
            for item in val.split(';') {
                let item = item.trim();
                if let Some((cname, cval)) = item.split_once('=') {
                    let cname = cname.trim();
                    if !cname.is_empty() {
                        if let Some(pos) = pairs.iter().position(|(n, _)| n == cname) {
                            pairs[pos].1 = cval.trim().to_owned();
                        } else {
                            pairs.push((cname.to_owned(), cval.trim().to_owned()));
                        }
                    }
                }
            }
            continue;
        }
        kept.push(line.to_owned());
    }

    for c in cookies {
        if let Some(pos) = pairs.iter().position(|(n, _)| n == &c.name) {
            pairs[pos].1.clone_from(&c.value);
        } else {
            pairs.push((c.name.clone(), c.value.clone()));
        }
    }

    if !pairs.is_empty() {
        let joined = pairs
            .into_iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        kept.push(format!("Cookie: {joined}"));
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

/// Extracts named dynamic variables (such as CSRF tokens) from a macro step's
/// response head and decoded body.
#[must_use]
pub fn extract_macro_vars(
    extractors: &[MacroExtractor],
    head: &[u8],
    body: &[u8],
) -> Vec<ExtractedVar> {
    let body_text = String::from_utf8_lossy(&body[..body.len().min(MAX_SCAN_TEXT)]);
    let mut out = Vec::new();
    for ex in extractors {
        let value = match ex.source {
            MacroExtractSource::Header => header_ci(head, &ex.pattern),
            MacroExtractSource::BodyRegex => RegexBuilder::new(&ex.pattern)
                .size_limit(MAX_EXTRACTOR_REGEX_SIZE)
                .build()
                .ok()
                .and_then(|re| {
                    re.captures(&body_text).and_then(|caps| {
                        caps.get(1)
                            .or_else(|| caps.get(0))
                            .map(|m| m.as_str().to_owned())
                    })
                }),
            MacroExtractSource::InputField => extract_input_value(&body_text, &ex.pattern),
        };
        if let Some(val) = value {
            out.push(ExtractedVar {
                name: ex.name.clone(),
                value: val,
            });
        }
    }
    out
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
                value = Some(attr_val.to_owned());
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

    #[test]
    fn matching_and_injecting_cookies_preserves_other_cookies() {
        let sid = SessionCookie {
            id: 1,
            domain: ".example.test".to_owned(),
            path: "/api".to_owned(),
            name: "sid".to_owned(),
            value: "fresh".to_owned(),
            secure: true,
            http_only: true,
            expires_at: None,
            updated_at: 1,
        };
        assert!(cookie_matches(
            &sid,
            true,
            "api.example.test",
            "/api/v1",
            500
        ));
        assert!(!cookie_matches(
            &sid,
            false,
            "api.example.test",
            "/api/v1",
            500
        ));
        assert!(!cookie_matches(
            &sid,
            true,
            "api.example.test",
            "/apiv2",
            500
        ));

        let req = "GET /api/v1 HTTP/1.1\r\nHost: api.example.test\r\nCookie: sid=stale; theme=dark\r\n\r\n";
        let updated = inject_cookies(req, &[&sid]);
        assert!(updated.contains("Cookie: sid=fresh; theme=dark\r\n"));
    }

    #[test]
    fn extracts_csrf_from_input_header_and_regex() {
        let head = b"HTTP/1.1 200 OK\r\nX-Next-Token: hdr-99\r\n\r\n";
        let body = br#"<form><input value="tok-42" type="hidden" name="csrf_token"></form>"#;
        let vars = extract_macro_vars(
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
        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].value, "tok-42");
        assert_eq!(vars[1].value, "hdr-99");
        assert_eq!(vars[2].value, "tok-42");
    }

    #[test]
    fn http_date_parses_rfc1123() {
        assert_eq!(parse_http_date_ms("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date_ms("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777_000)
        );
    }
}
