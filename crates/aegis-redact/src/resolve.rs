// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Putting real values back into a request an agent proposed.
//!
//! A reference resolves only:
//!
//! - when the vault knows it (references do not survive a restart);
//! - for the origin its value was captured from, so a session cookie for one
//!   host never goes to another, however both are in scope;
//! - in a header value, the query of the request target, or the body. Never in
//!   the method, the path, the version, a header name, `Host`, `:authority`,
//!   `Content-Length` or `Transfer-Encoding`; nor in a header that tells a
//!   server or proxy where to forward the request (`Forwarded`, `Via`,
//!   `X-Forwarded-*`, `X-Original-URL` and the like), nor anywhere in a
//!   request line whose target is an absolute URL (proxy form), since a server
//!   that acts as a proxy could pass the value on to another host;
//! - when the value, as written there, has no CR, LF or NUL, and none of the
//!   delimiters of the place it fills (`&` and `#` in a query, `;` and `,` in
//!   a cookie).
//!
//! A value is written for the place it fills: a token captured from JSON as
//! `Zm9v\/YmFy` goes into a header as `Zm9v/YmFy` (T-5). Going back to a place
//! written the same way, its captured bytes are unchanged.
//!
//! Substitution happens before the operator approves, so the approval covers
//! the bytes that will be sent.

use std::fmt;

use crate::{
    Field, HANDLE_LEN, Origin, REFERENCE_START, Vault, message, reference_spans,
    wire::{Slot, rewrite},
};

/// One value put back, for the approval card. Holds no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filled {
    pub reference: String,
    pub field: Field,
    pub origin: Origin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// Not in the vault: from before a restart, cleared, or made up.
    Unknown(String),
    /// Captured from another origin than the request goes to.
    WrongOrigin {
        reference: String,
        captured: Option<Origin>,
    },
    /// In a place where no secret may go.
    Position {
        reference: String,
        place: &'static str,
    },
    /// The value would break the request apart where it goes.
    Unsafe {
        reference: String,
        place: &'static str,
    },
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(p) => write!(
                f,
                "{p} is not a value Aegis is holding (it may be from before Aegis restarted); read the exchange again"
            ),
            Self::WrongOrigin {
                reference,
                captured: Some(o),
            } => write!(
                f,
                "{reference} was captured from {o} and can only be sent there"
            ),
            Self::WrongOrigin {
                reference,
                captured: None,
            } => write!(
                f,
                "{reference} came from text with no known origin, so Aegis cannot send it anywhere"
            ),
            Self::Position { reference, place } => {
                write!(f, "{reference} cannot be used in {place}")
            }
            Self::Unsafe { reference, place } => write!(
                f,
                "the value behind {reference} contains characters that are not safe in {place}"
            ),
        }
    }
}

impl std::error::Error for ResolveError {}

#[derive(Clone, Copy)]
enum Place {
    Query,
    Header,
    Cookie,
    Body,
}

impl Place {
    fn name(self) -> &'static str {
        match self {
            Self::Query => "a query string",
            Self::Header => "a header value",
            Self::Cookie => "a cookie",
            Self::Body => "the body",
        }
    }

    fn refuses(self, value: &str) -> bool {
        let forbidden: &[char] = match self {
            Self::Query => &['\r', '\n', '\0', '&', '#', ' '],
            Self::Cookie => &['\r', '\n', '\0', ';', ','],
            Self::Header | Self::Body => &['\r', '\n', '\0'],
        };
        value.contains(forbidden)
    }
}

/// Headers that tell a server or a proxy in front of it where a request goes
/// or came from. A value filled in there could be passed to another host.
fn forwarding(name: &str) -> bool {
    matches!(
        name,
        "forwarded"
            | "via"
            | "x-original-url"
            | "x-rewrite-url"
            | "x-override-url"
            | "x-http-destinationurl"
            | "x-proxy-url"
            | "destination"
            | "x-host"
            | "x-forwarded-server"
    ) || name.starts_with("x-forwarded-")
        || name.starts_with("x-original-")
}

/// Where the byte at `at` falls in a request written as text.
fn place(text: &str, at: usize) -> Result<Place, &'static str> {
    let head_end = text
        .find("\r\n\r\n")
        .into_iter()
        .chain(text.find("\n\n"))
        .min()
        .unwrap_or(text.len());
    if at >= head_end {
        return Ok(Place::Body);
    }
    let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
    let line_end = text[at..].find('\n').map_or(text.len(), |i| at + i);
    let line = &text[line_start..line_end];
    let offset = at - line_start;
    if line_start == 0 {
        // Request line: method SP target SP version.
        let first = line.find(' ').ok_or("the request line")?;
        let second = line[first + 1..]
            .find(' ')
            .map_or(line.len(), |i| first + 1 + i);
        let target = &line[first + 1..second];
        if !target.starts_with('/') && target.contains("://") {
            return Err("a request line whose target is an absolute URL");
        }
        let query = target.find('?').map(|i| first + 1 + i);
        return match query {
            Some(q) if offset > q && offset < second => Ok(Place::Query),
            _ => Err("the method, path or version"),
        };
    }
    let colon = line.find(':').ok_or("a line that is not a header")?;
    if offset <= colon || line.starts_with(':') {
        return Err("a header name");
    }
    let name = line[..colon].trim().to_ascii_lowercase();
    match name.as_str() {
        "host" => Err("the Host header"),
        "content-length" | "transfer-encoding" => Err("a framing header"),
        n if forwarding(n) => Err("a header that says where to forward the request"),
        "cookie" => Ok(Place::Cookie),
        _ => Ok(Place::Header),
    }
}

/// How a value is written where the byte at `at` stands.
fn slot(text: &str, at: usize, place: Place) -> Slot {
    match place {
        Place::Query => Slot::Percent,
        Place::Header | Place::Cookie => Slot::Plain,
        Place::Body => {
            let (head, body) = message::split(text);
            let start = text.len() - body.len();
            let before = &body[..at.saturating_sub(start)];
            match message::body_kind(body, message::content_type(head)) {
                message::BodyKind::Form => Slot::Percent,
                message::BodyKind::Json if in_json_string(before) => Slot::Json,
                message::BodyKind::Markup if !in_cdata(before) => Slot::Html,
                _ => Slot::Plain,
            }
        }
    }
}

/// Whether a JSON text cut here is inside a string.
fn in_json_string(before: &str) -> bool {
    let mut inside = false;
    let mut escaped = false;
    for b in before.bytes() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if inside => escaped = true,
            b'"' => inside = !inside,
            _ => {}
        }
    }
    inside
}

fn in_cdata(before: &str) -> bool {
    before
        .rfind("<![CDATA[")
        .is_some_and(|open| !before[open..].contains("]]>"))
}

/// Replaces each reference in `request` with its value, or refuses the whole
/// request. `destination` is where it will be sent.
pub fn resolve_request(
    request: &str,
    destination: &Origin,
    vault: &Vault,
) -> Result<(String, Vec<Filled>), ResolveError> {
    let spans = reference_spans(request);
    let mut filled: Vec<Filled> = Vec::new();
    let mut out = String::with_capacity(request.len());
    let mut last = 0;
    for (start, end) in spans {
        let text = &request[start..end];
        let handle = &text[REFERENCE_START.len()..REFERENCE_START.len() + HANDLE_LEN];
        let secret = vault
            .get(handle)
            .ok_or_else(|| ResolveError::Unknown(text.to_owned()))?;
        if secret.origin.as_ref() != Some(destination) {
            return Err(ResolveError::WrongOrigin {
                reference: text.to_owned(),
                captured: secret.origin.clone(),
            });
        }
        let place = place(request, start).map_err(|place| ResolveError::Position {
            reference: text.to_owned(),
            place,
        })?;
        let value = rewrite(
            &secret.value,
            secret.wire,
            &secret.field,
            slot(request, start, place),
        );
        if place.refuses(&value) {
            return Err(ResolveError::Unsafe {
                reference: text.to_owned(),
                place: place.name(),
            });
        }
        out.push_str(&request[last..start]);
        out.push_str(&value);
        last = end;
        if !filled.iter().any(|f| f.reference == text) {
            filled.push(Filled {
                reference: text.to_owned(),
                field: secret.field.clone(),
                origin: destination.clone(),
            });
        }
    }
    out.push_str(&request[last..]);
    Ok((out, filled))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact_message;

    fn setup() -> (Vault, Origin, String) {
        let origin = Origin::of_url("https://app.test").unwrap();
        let mut vault = Vault::new();
        let shown = redact_message(
            "GET /a?token=tok1 HTTP/1.1\r\nHost: app.test\r\nCookie: sid=s-1\r\nAuthorization: Bearer b-1\r\n\r\n",
            Some(&origin),
            &mut vault,
        );
        (vault, origin, shown)
    }

    #[test]
    fn a_proposal_gets_its_values_back_for_the_same_origin() {
        let (vault, origin, shown) = setup();
        let (real, filled) = resolve_request(&shown, &origin, &vault).unwrap();
        assert!(real.contains("token=tok1"));
        assert!(real.contains("Cookie: sid=s-1"));
        assert!(real.contains("Bearer b-1"));
        assert_eq!(filled.len(), 3);
        assert!(filled.iter().all(|f| f.origin == origin));
    }

    #[test]
    fn another_origin_is_refused_even_when_in_scope() {
        let (vault, _, shown) = setup();
        let other = Origin::of_url("https://other.test").unwrap();
        assert!(matches!(
            resolve_request(&shown, &other, &vault),
            Err(ResolveError::WrongOrigin { .. })
        ));
        let other_port = Origin::of_url("https://app.test:8443").unwrap();
        assert!(resolve_request(&shown, &other_port, &vault).is_err());
    }

    #[test]
    fn forbidden_places_are_refused() {
        let (vault, origin, shown) = setup();
        let p = &shown[shown.find(REFERENCE_START).unwrap()..]
            [..REFERENCE_START.len() + HANDLE_LEN + 2];
        for bad in [
            format!("GET /{p} HTTP/1.1\r\nHost: app.test\r\n\r\n"),
            format!("{p} / HTTP/1.1\r\nHost: app.test\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: {p}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nX-{p}: 1\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nContent-Length: {p}\r\n\r\n"),
            format!("GET /?a=1 HTTP/{p}\r\n\r\n"),
            format!("GET http://elsewhere.test/?q={p} HTTP/1.1\r\nHost: app.test\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nX-Forwarded-Host: {p}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nforwarded: for=1;host={p}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nVia: 1.1 {p}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nX-Original-URL: /?q={p}\r\n\r\n"),
        ] {
            assert!(
                matches!(
                    resolve_request(&bad, &origin, &vault),
                    Err(ResolveError::Position { .. })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn values_that_would_split_a_request_are_refused() {
        let origin = Origin::of_url("https://app.test").unwrap();
        let mut vault = Vault::new();
        let p = vault.hide("a\r\nX-Injected: 1", Some(&origin), Field::UrlPassword);
        let request = format!("GET / HTTP/1.1\r\nX-Token: {p}\r\n\r\n");
        assert!(matches!(
            resolve_request(&request, &origin, &vault),
            Err(ResolveError::Unsafe { .. })
        ));
        let p = vault.hide("a;b=c", Some(&origin), Field::UrlPassword);
        let request = format!("GET / HTTP/1.1\r\nCookie: s={p}\r\n\r\n");
        assert!(resolve_request(&request, &origin, &vault).is_err());
        let p = vault.hide("a&admin=1", Some(&origin), Field::Cookie("c".into()));
        let request = format!("GET /?t={p} HTTP/1.1\r\n\r\n");
        assert!(resolve_request(&request, &origin, &vault).is_err());
        // Escapes that decode to a line break are refused in a header, and
        // stay escaped where the place has an escape for them.
        let p = vault.hide("a%0D%0AX: 1", Some(&origin), Field::Form("p".into()));
        let request = format!("GET / HTTP/1.1\r\nX-Token: {p}\r\n\r\n");
        assert!(resolve_request(&request, &origin, &vault).is_err());
        let request = format!("POST / HTTP/1.1\r\n\r\n{{\"t\":\"{p}\"}}");
        let (real, _) = resolve_request(&request, &origin, &vault).unwrap();
        assert!(real.ends_with("{\"t\":\"a\\r\\nX: 1\"}"), "{real}");
    }

    /// T-5: a value goes into another kind of place decoded and written for
    /// it, and back into the same kind of place unchanged.
    #[test]
    fn a_value_is_escaped_for_the_place_it_fills() {
        let origin = Origin::of_url("https://app.test").unwrap();
        let mut vault = Vault::new();
        let mut reference = |message: &str| {
            let shown = redact_message(message, Some(&origin), &mut vault);
            let at = shown.find(REFERENCE_START).unwrap();
            shown[at..at + REFERENCE_START.len() + HANDLE_LEN + 2].to_owned()
        };
        let token = reference(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"access_token\":\"Zm9v\\/YmFyMTIz\\u003d\\u003d\"}",
        );
        let password = reference(
            "POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npassword=p%40ss%21%22word",
        );
        let hidden = reference(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<input type=\"password\" value=\"Pa&amp;ss9\">",
        );
        let json = "POST /l HTTP/1.1\r\nContent-Type: application/json\r\n\r\n";
        let form = "POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
        for (request, want) in [
            (
                format!("GET / HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n"),
                "Bearer Zm9v/YmFyMTIz==\r\n",
            ),
            (
                format!("{json}{{\"t\":\"{token}\"}}"),
                "{\"t\":\"Zm9v\\/YmFyMTIz\\u003d\\u003d\"}",
            ),
            (
                format!("{json}{{\"password\":\"{password}\"}}"),
                "{\"password\":\"p@ss!\\\"word\"}",
            ),
            (
                format!("{form}password={password}"),
                "password=p%40ss%21%22word",
            ),
            (
                format!("{form}password={hidden}&a=1"),
                "password=Pa%26ss9&a=1",
            ),
            (
                format!("GET /?p={hidden} HTTP/1.1\r\n\r\n"),
                "?p=Pa%26ss9 HTTP",
            ),
            (
                format!("POST / HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<p>{password}</p>"),
                "<p>p@ss!&quot;word</p>",
            ),
        ] {
            let (real, _) = resolve_request(&request, &origin, &vault).unwrap();
            assert!(real.contains(want), "{want}: {real}");
        }
    }

    #[test]
    fn unknown_and_originless_references_are_refused() {
        let origin = Origin::of_url("https://app.test").unwrap();
        let mut vault = Vault::new();
        let p = vault.hide("pw", None, Field::UrlPassword);
        let request = format!("POST / HTTP/1.1\r\n\r\npass={p}");
        assert!(matches!(
            resolve_request(&request, &origin, &vault),
            Err(ResolveError::WrongOrigin { captured: None, .. })
        ));
        let request = "POST / HTTP/1.1\r\n\r\npass={{secret:abcdefghij}}";
        assert!(matches!(
            resolve_request(request, &origin, &Vault::new()),
            Err(ResolveError::Unknown(_))
        ));
    }
}
