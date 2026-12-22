// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! HTTP messages as text: start line, headers, blank line, body.

use crate::{Field, Origin, Vault, json, keys, markup, patterns};

/// Decodes `%XX` and `+` in a form or query name, for matching only.
fn form_decode(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                match std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    Some(b) => {
                        out.push(b);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encodes text for a form or query value. References stay as they
/// are, so an agent can still see and use them.
fn form_encode(text: &str) -> String {
    let spans = crate::reference_spans(text);
    let mut out = String::with_capacity(text.len() * 3 / 2);
    let mut last = 0;
    let encode = |part: &str, out: &mut String| {
        for b in part.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    };
    for (start, end) in spans {
        encode(&text[last..start], &mut out);
        out.push_str(&text[start..end]);
        last = end;
    }
    encode(&text[last..], &mut out);
    out
}

/// `a=1&b=2` with the values of secret names hidden. With `nested`, an
/// encoded value that holds a document of its own (URL-encoded JSON, a form)
/// is decoded and redacted one level deep.
fn redact_pairs(
    text: &str,
    origin: Option<&Origin>,
    vault: &mut Vault,
    field: fn(String) -> Field,
    nested: bool,
) -> String {
    text.split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, value)) if keys::is_secret_name(&form_decode(name)) => {
                format!(
                    "{name}={}",
                    vault.hide(value, origin, field(form_decode(name)))
                )
            }
            Some((name, value)) if nested && value.contains('%') => {
                let decoded = form_decode(value);
                if !decoded.contains(['{', '=', ':', '<']) {
                    return pair.to_owned();
                }
                let redacted = embedded(&decoded, origin, vault);
                if redacted == decoded {
                    pair.to_owned()
                } else {
                    format!("{name}={}", form_encode(&redacted))
                }
            }
            _ => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Text found inside one value (a JSON string, a decoded form or query
/// value), redacted as a body of whatever it looks like. Values inside it are
/// not opened again: nesting stops at one level.
pub(crate) fn embedded(text: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    let trimmed = text.trim_start();
    let structured = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        json::redact_flat(text, origin, vault)
    } else if looks_like_form(text) {
        Some(redact_pairs(text, origin, vault, Field::Form, false))
    } else if trimmed.starts_with('<') {
        Some(markup::redact(text, origin, vault))
    } else {
        None
    };
    let text = structured.unwrap_or_else(|| text.to_owned());
    patterns::scrub(&text, origin, vault)
}

/// A URL, path or request target: secret query values and URL passwords
/// hidden, then token shapes, then every value the vault holds.
#[must_use]
pub fn redact_url(url: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    match vault.bounded(|v| url_pass(url, origin, v)) {
        Some(out) => vault.mask(&out, origin),
        None => crate::WITHHELD_LARGE.to_owned(),
    }
}

fn url_pass(url: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    let (before, fragment) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let mut out = match before.split_once('?') {
        Some((path, query)) => format!(
            "{path}?{}",
            redact_pairs(query, origin, vault, Field::Query, true)
        ),
        None => before.to_owned(),
    };
    if let Some(fragment) = fragment {
        // Implicit-flow tokens arrive in the fragment.
        out.push('#');
        out.push_str(&redact_pairs(fragment, origin, vault, Field::Query, true));
    }
    patterns::scrub(&out, origin, vault)
}

/// Free text, such as a message the operator typed: header lines with secret
/// names, `name=value` pairs and token shapes.
#[must_use]
pub fn redact_text(text: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    let pass = |vault: &mut Vault| {
        let mut out = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            out.push_str(&header_line(line, origin, vault).unwrap_or_else(|| line.to_owned()));
        }
        patterns::scrub(&out, origin, vault)
    };
    match vault.bounded(pass) {
        Some(out) => vault.mask(&out, origin),
        None => crate::WITHHELD_LARGE.to_owned(),
    }
}

/// Splits a line into its content and its line ending.
fn ending(line: &str) -> (&str, &str) {
    if let Some(c) = line.strip_suffix("\r\n") {
        (c, "\r\n")
    } else if let Some(c) = line.strip_suffix('\n') {
        (c, "\n")
    } else {
        (line, "")
    }
}

/// A header token: the characters RFC 9110 allows in a field name.
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// One `Name: value` line with a credential value hidden, or `None` when the
/// line is not such a header.
fn header_line(line: &str, origin: Option<&Origin>, vault: &mut Vault) -> Option<String> {
    let (content, end) = ending(line);
    let (name, value) = content.split_once(':')?;
    if !is_token(name) {
        return None;
    }
    let hidden = header_value(name, value, origin, vault)?;
    Some(format!("{name}:{hidden}{end}"))
}

/// The value of a credential header with the secret parts hidden, or `None`
/// when the header carries no credential by name.
fn header_value(
    name: &str,
    value: &str,
    origin: Option<&Origin>,
    vault: &mut Vault,
) -> Option<String> {
    if !keys::is_secret_header(name) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let lead = &value[..value.len() - value.trim_start().len()];
    let trimmed = value.trim();
    let trail = &value[lead.len() + trimmed.len()..];
    let field = || Field::Header(name.to_owned());
    let body = match lower.as_str() {
        "authorization" | "proxy-authorization" => match trimmed.split_once(' ') {
            // Keep the scheme (`Bearer`, `Basic`, `Digest`), hide the rest.
            Some((scheme, rest)) if is_token(scheme) => {
                format!("{scheme} {}", vault.hide(rest.trim(), origin, field()))
            }
            _ => vault.hide(trimmed, origin, field()),
        },
        "cookie" => trimmed
            .split(';')
            .map(|pair| {
                let lead = &pair[..pair.len() - pair.trim_start().len()];
                match pair.trim().split_once('=') {
                    Some((n, v)) => format!(
                        "{lead}{n}={}",
                        vault.hide(v, origin, Field::Cookie(n.to_owned()))
                    ),
                    None => format!("{lead}{}", vault.hide(pair.trim(), origin, field())),
                }
            })
            .collect::<Vec<_>>()
            .join(";"),
        "set-cookie" => {
            let (first, attrs) = match trimmed.split_once(';') {
                Some((f, a)) => (f, Some(a)),
                None => (trimmed, None),
            };
            let first = match first.split_once('=') {
                Some((n, v)) => format!(
                    "{n}={}",
                    vault.hide(v.trim(), origin, Field::Cookie(n.trim().to_owned()))
                ),
                None => vault.hide(first, origin, field()),
            };
            match attrs {
                Some(a) => format!("{first};{a}"),
                None => first,
            }
        }
        _ => vault.hide(trimmed, origin, field()),
    };
    Some(format!("{lead}{body}{trail}"))
}

/// A body is text when it has no NUL, few replacement characters (what a
/// lossy decode of binary leaves) and few control characters.
fn is_text(body: &str) -> bool {
    let mut total = 0_usize;
    let mut odd = 0_usize;
    for c in body.chars() {
        total += 1;
        if c == '\0' {
            return false;
        }
        if c == '\u{fffd}' || (c.is_control() && !matches!(c, '\t' | '\r' | '\n' | '\u{c}')) {
            odd += 1;
        }
    }
    odd * 100 <= total
}

/// The media type of a `Content-Type` value, lower case, without parameters.
fn media_type(value: &str) -> String {
    value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

fn boundary(value: &str) -> Option<String> {
    value.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"').to_owned())
    })
}

/// The boundary a multipart body actually uses: its first line, when that
/// line starts with `--`. Used when the `Content-Type` names another
/// boundary, or none.
fn sniffed_boundary(body: &str) -> Option<String> {
    let first = body.trim_start_matches(['\r', '\n']).lines().next()?;
    let boundary = first.strip_prefix("--")?.trim_end();
    (!boundary.is_empty()
        && boundary.len() <= 200
        && !boundary.contains(char::is_whitespace)
        && body.to_ascii_lowercase().contains("content-disposition"))
    .then(|| boundary.to_owned())
}

fn looks_like_form(body: &str) -> bool {
    let body = body.trim();
    !body.is_empty()
        && !body.contains(char::is_whitespace)
        && body.split('&').all(|p| {
            p.split_once('=')
                .is_some_and(|(n, _)| !n.is_empty() && !n.contains(['<', '{', '"']))
        })
}

/// Text servers put before JSON so that a page cannot load it as a script.
const GUARDS: &[&str] = &[
    ")]}',",
    ")]}'",
    "while(1);",
    "while (1);",
    "for(;;);",
    "{}&&",
];

/// Where the JSON document in `body` starts and ends: the whole body, or what
/// a guard prefix or a callback (`name({…});`) leaves. `None` when no JSON
/// object or array starts there.
fn json_span(body: &str) -> Option<(usize, usize)> {
    let trimmed = body.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let mut start = body.len() - trimmed.len();
    let mut end = body.len();
    if let Some(guard) = GUARDS.iter().find(|g| trimmed.starts_with(**g)) {
        start += guard.len();
    } else if let Some((name, _)) = trimmed.split_once('(')
        && !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_$.[]\"'/* ".contains(&b))
        && let Some(close) = body.rfind(')')
        && close > start + name.len()
    {
        start += name.len() + 1;
        end = close;
    }
    let inner = &body[start..end];
    start += inner.len() - inner.trim_start().len();
    body[start..end]
        .starts_with(['{', '['])
        .then_some((start, end))
}

/// The JSON document in `body` redacted, whatever its type says it is (T-3).
/// `None` when there is none that can be followed to its end.
fn json_document(body: &str, origin: Option<&Origin>, vault: &mut Vault) -> Option<String> {
    let (start, end) = json_span(body)?;
    let redacted = json::redact(&body[start..end], origin, vault)?;
    Some(format!("{}{redacted}{}", &body[..start], &body[end..]))
}

/// A server-sent event stream: the JSON on each `data:` line redacted.
fn event_stream(body: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    body.split_inclusive('\n')
        .map(|line| {
            let (content, end) = ending(line);
            content
                .strip_prefix("data:")
                .and_then(|data| json_document(data, origin, vault))
                .map_or_else(|| line.to_owned(), |data| format!("data:{data}{end}"))
        })
        .collect()
}

fn looks_like_event_stream(body: &str) -> bool {
    ["data:", "event:", "id:", "retry:", ":"]
        .iter()
        .any(|p| body.starts_with(p))
        && (body.starts_with("data:") || body.contains("\ndata:"))
}

/// How the values in a request body are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyKind {
    Form,
    Json,
    Markup,
    Other,
}

pub(crate) fn body_kind(body: &str, content_type: Option<&str>) -> BodyKind {
    let media = content_type.map(media_type).unwrap_or_default();
    let unnamed = media.is_empty() || media.starts_with("text/plain");
    if media.starts_with("multipart/") {
        BodyKind::Other
    } else if media.contains("json") || json_span(body).is_some() {
        BodyKind::Json
    } else if media == "application/x-www-form-urlencoded" || unnamed && looks_like_form(body) {
        BodyKind::Form
    } else if media.contains("xml") || media.contains("html") || body.trim_start().starts_with('<')
    {
        BodyKind::Markup
    } else {
        BodyKind::Other
    }
}

/// A message's head and body.
pub(crate) fn split(text: &str) -> (&str, &str) {
    let (head, _, body) = split_gap(text);
    (head, body)
}

/// A message's head, the blank line, and its body.
fn split_gap(text: &str) -> (&str, &str, &str) {
    match (text.find("\r\n\r\n"), text.find("\n\n")) {
        (Some(a), Some(b)) if b < a => (&text[..b], &text[b..b + 2], &text[b + 2..]),
        (Some(a), _) => (&text[..a], &text[a..a + 4], &text[a + 4..]),
        (None, Some(b)) => (&text[..b], &text[b..b + 2], &text[b + 2..]),
        (None, None) => (text, "", ""),
    }
}

/// The last `Content-Type` value in a head.
pub(crate) fn content_type(head: &str) -> Option<&str> {
    header_in(head, "content-type").last()
}

/// The values of a header in a head or a multipart part's head.
fn header_in<'a>(head: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    head.lines().filter_map(move |line| {
        let (n, v) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn multipart(body: &str, boundary: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    let delimiter = format!("--{boundary}");
    let parts: Vec<&str> = body.split(delimiter.as_str()).collect();
    let mut out = Vec::with_capacity(parts.len());
    for (index, part) in parts.into_iter().enumerate() {
        // Before the first delimiter, and after the last one ("--"), is not a part.
        if index == 0 || part.starts_with("--") {
            out.push(patterns::scrub(part, origin, vault));
            continue;
        }
        let split = part
            .find("\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| part.find("\n\n").map(|i| (i, 2)));
        let Some((at, gap)) = split else {
            out.push(patterns::scrub(part, origin, vault));
            continue;
        };
        let head = &part[..at];
        let content = &part[at + gap..];
        let name = header_in(head, "content-disposition").find_map(|v| {
            v.split(';').find_map(|p| {
                let (k, v) = p.split_once('=')?;
                (k.trim().eq_ignore_ascii_case("name"))
                    .then(|| v.trim().trim_matches('"').to_owned())
            })
        });
        let (value, tail) = match content.strip_suffix("\r\n") {
            Some(v) => (v, "\r\n"),
            None => match content.strip_suffix('\n') {
                Some(v) => (v, "\n"),
                None => (content, ""),
            },
        };
        let content = match name {
            Some(name) if keys::is_secret_name(&name) => {
                format!(
                    "{}{tail}",
                    vault.hide(value, origin, Field::Multipart(name))
                )
            }
            _ if !is_text(content) => format!("{}{tail}", crate::WITHHELD_BINARY),
            // A part is a body of its own, by its own type.
            _ => text_body(content, content_type(head), origin, vault, false),
        };
        out.push(format!("{}{}{content}", head, &part[at..at + gap]));
    }
    out.join(delimiter.as_str())
}

/// A body, given its `Content-Type`.
fn body(
    body: &str,
    content_type: Option<&str>,
    origin: Option<&Origin>,
    vault: &mut Vault,
) -> String {
    if body.is_empty() {
        return String::new();
    }
    if !is_text(body) {
        return crate::WITHHELD_BINARY.to_owned();
    }
    text_body(body, content_type, origin, vault, true)
}

/// As [`body`], for a body known to be text. A multipart part is not opened
/// as a multipart body again, so nesting stops at one level.
fn text_body(
    body: &str,
    content_type: Option<&str>,
    origin: Option<&Origin>,
    vault: &mut Vault,
    parts: bool,
) -> String {
    let media = content_type.map(media_type).unwrap_or_default();
    let trimmed = body.trim_start();
    // What a body is labelled as does not say what it holds: a script that
    // echoes JSON often leaves the server's default type on it.
    let structured = if let Some(json) = json_document(body, origin, vault) {
        Some(json)
    } else if media.contains("json") {
        json::redact(body, origin, vault)
    } else if media == "text/event-stream" || looks_like_event_stream(body) {
        Some(event_stream(body, origin, vault))
    } else if media == "application/x-www-form-urlencoded"
        || (media.is_empty() || media.starts_with("text/plain")) && looks_like_form(body)
    {
        Some(
            redact_pairs(body.trim_end(), origin, vault, Field::Form, true)
                + &body[body.trim_end().len()..],
        )
    } else if parts && (media.starts_with("multipart/") || sniffed_boundary(body).is_some()) {
        // The boundary the body uses wins over one the header names.
        content_type
            .and_then(boundary)
            .filter(|b| !b.is_empty() && body.contains(&format!("--{b}")))
            .or_else(|| sniffed_boundary(body))
            .map(|b| multipart(body, &b, origin, vault))
    } else if media.contains("xml") || media.contains("html") || trimmed.starts_with('<') {
        Some(markup::redact(body, origin, vault))
    } else {
        None
    };
    // Token shapes and `name=value` pairs, everywhere, as a second pass.
    let text = structured.unwrap_or_else(|| body.to_owned());
    patterns::scrub(&text, origin, vault)
}

/// A whole HTTP/1-style message as text (a request or a response, as Aegis
/// shows them): the request target's query, credential headers, and the body
/// by its type, then every value the vault holds wherever it appears. Header
/// names, order, casing and line endings are kept.
#[must_use]
pub fn redact_message(text: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    match vault.bounded(|v| message_pass(text, origin, v)) {
        Some(out) => vault.mask(&out, origin),
        None => crate::WITHHELD_LARGE.to_owned(),
    }
}

/// Puts the secrets of a message into the vault without showing it, so their
/// values are hidden wherever they turn up later, including in a message
/// that an agent reads first. A message with more than
/// [`crate::MAX_NEW_PER_MESSAGE`] new values adds none.
pub fn learn_message(text: &str, origin: Option<&Origin>, vault: &mut Vault) {
    let _ = vault.bounded(|v| message_pass(text, origin, v));
}

fn message_pass(text: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    if !patterns::available() {
        return crate::WITHHELD_UNAVAILABLE.to_owned();
    }
    let (head, gap, rest) = split_gap(text);
    let mut out = String::with_capacity(text.len());
    let mut content_type: Option<String> = None;
    // A folded continuation line belongs to the header before it.
    let mut previous_secret = false;
    for (index, line) in head.split_inclusive('\n').enumerate() {
        let (content, end) = ending(line);
        if index == 0 && !content.contains(':') || index == 0 && content.contains(" HTTP/") {
            // The start line. A request target can carry secrets in its query.
            let mut words = content.splitn(3, ' ');
            let first = words.next().unwrap_or_default();
            match (words.next(), words.next()) {
                (Some(target), Some(version)) if version.starts_with("HTTP/") => {
                    out.push_str(&format!(
                        "{first} {} {version}{end}",
                        url_pass(target, origin, vault)
                    ));
                }
                _ => out.push_str(&patterns::scrub(line, origin, vault)),
            }
            continue;
        }
        if content.starts_with([' ', '\t']) {
            if previous_secret {
                out.push_str(&format!(
                    "{}{}{end}",
                    &content[..content.len() - content.trim_start().len()],
                    vault.hide(
                        content.trim(),
                        origin,
                        Field::Text("folded header".to_owned())
                    )
                ));
            } else {
                out.push_str(&patterns::scrub(line, origin, vault));
            }
            continue;
        }
        let Some((name, value)) = content.split_once(':').filter(|(n, _)| is_token(n)) else {
            previous_secret = false;
            out.push_str(&patterns::scrub(line, origin, vault));
            continue;
        };
        if name.eq_ignore_ascii_case("content-type") {
            content_type = Some(value.trim().to_owned());
        }
        match header_value(name, value, origin, vault) {
            Some(hidden) => {
                previous_secret = true;
                out.push_str(&format!("{name}:{hidden}{end}"));
            }
            None => {
                previous_secret = false;
                // Referer, Location and others can hold a URL with a token.
                let value = if value.contains("://") || value.trim_start().starts_with('/') {
                    url_pass(value, origin, vault)
                } else {
                    patterns::scrub(value, origin, vault)
                };
                out.push_str(&format!("{name}:{value}{end}"));
            }
        }
    }
    out.push_str(gap);
    out.push_str(&body(rest, content_type.as_deref(), origin, vault));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Origin::of_url("http://127.0.0.1:8000").unwrap()
    }

    fn run(text: &str) -> String {
        redact_message(text, Some(&origin()), &mut Vault::new())
    }

    #[test]
    fn the_owners_login_body_is_hidden() {
        let out = run(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=password123",
        );
        assert!(!out.contains("password123"), "{out}");
        assert!(out.contains("user=admin&pass={{secret:"), "{out}");
        assert!(out.starts_with("POST /login HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n"));
    }

    #[test]
    fn the_same_body_without_a_content_type_is_still_hidden() {
        let out = run("POST /login HTTP/1.1\nHost: x\n\nuser=admin&pass=password123\n");
        assert!(!out.contains("password123"), "{out}");
    }

    #[test]
    fn headers_keep_their_shape() {
        let out = run(
            "GET /a?token=t-1&page=2 HTTP/1.1\r\nhost: x\r\nAUTHORIZATION: Bearer abc.def\r\nCookie: sid=s-1; theme=dark\r\n\
             X-Api-Key: k-1\r\nReferer: https://x/cb?code=1&access_token=a-1\r\n\r\n",
        );
        for s in ["t-1", "abc.def", "s-1", "dark", "k-1", "a-1"] {
            assert!(!out.contains(s), "{s}: {out}");
        }
        assert!(out.contains("page=2"));
        assert!(out.contains("AUTHORIZATION: Bearer {{secret:"));
        assert!(out.contains("Cookie: sid={{secret:"));
        assert!(out.contains("; theme={{secret:"));
        assert!(out.ends_with("\r\n\r\n"));
    }

    #[test]
    fn set_cookie_keeps_attributes() {
        let out = run(
            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=s-1; Path=/; HttpOnly\r\nset-cookie: b=2\r\n\r\nok",
        );
        assert!(!out.contains("s-1"));
        assert!(out.contains("; Path=/; HttpOnly"));
        assert!(out.contains("set-cookie: b={{secret:"));
        assert!(out.ends_with("\r\n\r\nok"));
    }

    #[test]
    fn json_multipart_and_xml_bodies() {
        let json = run(
            "POST / HTTP/1.1\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{\"login\":{\"password\":\"p-1\"},\"x\":1}",
        );
        assert!(!json.contains("p-1"), "{json}");
        let mp = run(
            "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=\"BB\"\r\n\r\n--BB\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n\
             --BB\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\np-2\r\n--BB--\r\n",
        );
        assert!(mp.contains("bob"));
        assert!(!mp.contains("p-2"), "{mp}");
        assert!(mp.ends_with("--BB--\r\n"), "{mp}");
        let xml =
            run("POST / HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<a><secret>p-3</secret></a>");
        assert!(!xml.contains("p-3"), "{xml}");
    }

    /// T-3: JSON is read as JSON whatever the body is labelled as, behind a
    /// guard or in a callback, on event-stream lines and in multipart parts.
    #[test]
    fn json_is_read_as_json_whatever_its_label() {
        let json = r#"{"user":"ann","tokens":["Q1w2E3r4T5"],"credentials":{"value":"hunter2hunter2"},"f":{"name":"password","value":"Sw0rdfish77"}}"#;
        let labelled = |media: &str, body: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\n\r\n{body}")
        };
        for text in [
            labelled("text/html; charset=UTF-8", json),
            labelled("application/octet-stream", json),
            labelled("application/x-www-form-urlencoded", json),
            labelled("text/javascript", &format!("cb({json});")),
            labelled("application/json", &format!(")]}}'\n{json}")),
            labelled("application/json", &format!(")]}}',\n{json}")),
            labelled("text/plain", &format!("for(;;);{json}")),
            labelled("text/html", &format!("\u{feff}{json}")),
            labelled(
                "text/event-stream",
                &format!("event: a\ndata: {json}\n\ndata: {json}\n\n"),
            ),
            labelled("application/x-ndjson", &format!("{json}\n{json}\n")),
            labelled(
                "multipart/form-data; boundary=B",
                &format!(
                    "--B\r\nContent-Disposition: form-data; name=\"payload\"\r\nContent-Type: application/json\r\n\r\n{json}\r\n--B--\r\n"
                ),
            ),
        ] {
            let out = run(&text);
            for secret in ["Q1w2E3r4T5", "hunter2hunter2", "Sw0rdfish77"] {
                assert!(!out.contains(secret), "{secret} in {out}");
            }
            assert!(out.contains(r#""user":"ann""#), "{out}");
        }
        // A page is still read as a page.
        let out = run(&labelled("text/html", "[1] <password>p-7</password>"));
        assert!(!out.contains("p-7"), "{out}");
    }

    /// T-4: a value first seen escaped is hidden where it stands plain.
    #[test]
    fn a_value_seen_with_escapes_is_hidden_without_them() {
        for (first, echo) in [
            (
                "Content-Type: application/json\r\n\r\n{\"access_token\":\"Zm9v\\/YmFyMTIz\\u003d\\u003d\"}",
                "Zm9v/YmFyMTIz==",
            ),
            (
                "Content-Type: text/html\r\n\r\n<input type=\"password\" value=\"Pa&amp;ss&quot;word99\">",
                "Pa&ss\"word99",
            ),
        ] {
            let mut vault = Vault::new();
            let _ = redact_message(
                &format!("HTTP/1.1 200 OK\r\n{first}"),
                Some(&origin()),
                &mut vault,
            );
            let out = redact_message(
                &format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\ndebug {echo} end"),
                Some(&origin()),
                &mut vault,
            );
            assert!(!out.contains(echo), "{out}");
            assert!(out.ends_with(" end"), "{out}");
        }
    }

    #[test]
    fn multipart_with_a_boundary_other_than_its_header_names() {
        let out = run(
            "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=WRONG\r\n\r\n--real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nm-9\r\n--real--\r\n",
        );
        assert!(!out.contains("m-9"), "{out}");
        let out = run(
            "POST / HTTP/1.1\r\n\r\n--x1\nContent-Disposition: form-data; name=pin\n\nm-8\n--x1--\n",
        );
        assert!(!out.contains("m-8"), "{out}");
    }

    #[test]
    fn encoded_documents_inside_form_and_query_values() {
        let out = run(
            "POST /?state=%7B%22token%22%3A%22q-1%22%7D HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npayload=%7B%22password%22%3A%22q-2%22%7D&next=%2Fhome",
        );
        for s in ["q-1", "q-2"] {
            assert!(!out.contains(s), "{s}: {out}");
        }
        assert!(out.contains("next=%2Fhome"), "{out}");
        assert!(out.contains("%22%3A%22{{secret:"), "{out}");
    }

    #[test]
    fn yaml_and_graphql() {
        let out = run(
            "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\n\r\ndb:\n  host: x\n  password: y-1\n",
        );
        assert!(!out.contains("y-1"), "{out}");
        let out = run(
            "POST /graphql HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"query\":\"mutation { login(user:\\\"a\\\", password:\\\"y-2\\\") { ok } }\"}",
        );
        assert!(!out.contains("y-2"), "{out}");
    }

    #[test]
    fn binary_bodies_are_withheld() {
        let out = run(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n\u{0}\u{1}secret",
        );
        assert!(out.ends_with(crate::WITHHELD_BINARY));
        let out = run("HTTP/1.1 200 OK\r\n\r\n\u{fffd}\u{fffd}\u{fffd}a");
        assert!(out.ends_with(crate::WITHHELD_BINARY));
    }

    #[test]
    fn folded_and_duplicate_headers() {
        let out = run(
            "GET / HTTP/1.1\r\nAuthorization: Basic\r\n  YWRtaW46cHc=\r\nCookie: a=1\r\ncookie: b=2\r\n\r\n",
        );
        for s in ["YWRtaW46cHc=", "=1", "=2"] {
            assert!(!out.contains(s), "{s}: {out}");
        }
    }

    #[test]
    fn percent_encoded_names_are_recognised() {
        let out = run(
            "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npass%77ord=x-1&user%5Bpassword%5D=x-2",
        );
        assert!(!out.contains("x-1") && !out.contains("x-2"), "{out}");
    }

    #[test]
    fn free_text_with_a_pasted_request() {
        let out = redact_text(
            "can you check this?\nCookie: sid=s-9\nand password=hunter2",
            None,
            &mut Vault::new(),
        );
        assert!(!out.contains("s-9") && !out.contains("hunter2"), "{out}");
        assert!(out.starts_with("can you check this?\n"));
    }
}
