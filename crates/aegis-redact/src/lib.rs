// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The one redaction boundary (ADR-0042).
//!
//! Everything Aelo or an outside agent reads about a project passes through
//! this crate first: captured requests and responses, history search results,
//! the request in the operator's editor and the results of approved actions.
//! Secrets are replaced by references such as `{{secret:k3f9a2c1mp}}`. The
//! real value stays in a [`Vault`] held by the engine, bound to the origin it
//! was captured from, so a request the agent proposes can have it put back
//! (see [`resolve_request`]) for that origin only.
//!
//! What is treated as a secret:
//!
//! - header values that are credentials: `Authorization` and
//!   `Proxy-Authorization` (the scheme word is kept), each cookie value in
//!   `Cookie`, the value in `Set-Cookie` (attributes kept), and any header
//!   whose name says it carries a key, token, secret or session;
//! - values of query parameters, URL-encoded form fields, multipart fields,
//!   JSON keys (at any depth, including everything under a secret key) and XML
//!   or HTML elements and attributes whose names say so (see [`is_secret_name`]);
//! - credentials in URLs (`https://user:password@host`);
//! - known token shapes anywhere: JWTs, bearer and basic credentials, private
//!   key blocks, and API keys with a recognisable prefix.
//!
//! A body that is not text is withheld whole, so what cannot be read cannot
//! leak. This is pattern matching: it **will miss** a secret that has an
//! ordinary name and no recognisable shape. ADR-0042 lists what is known to
//! be missed.
//!
//! This crate performs no I/O and has no internal dependencies.

mod json;
mod keys;
mod markup;
mod message;
mod patterns;
mod resolve;

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    hash::BuildHasher,
};

pub use keys::{is_secret_header, is_secret_name};
pub use message::{redact_message, redact_text, redact_url};
pub use resolve::{Filled, ResolveError, resolve_request};

/// References start with this.
pub const REFERENCE_START: &str = "{{secret:";
/// Characters in a handle.
pub const HANDLE_LEN: usize = 10;
/// Most secrets one vault holds; the oldest are forgotten first.
pub const MAX_SECRETS: usize = 4096;
/// What replaces a body that is not text.
pub const WITHHELD_BINARY: &str = "[body withheld by Aegis: it is not text]";
/// What replaces text when redaction itself cannot run. Fails closed.
pub const WITHHELD_UNAVAILABLE: &str = "[withheld by Aegis: redaction is unavailable]";

/// Handle characters: lower-case letters and digits without look-alikes.
const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";

/// Where a secret came from: scheme, host and port, lower case, such as
/// `https://app.test:443`. A reference resolves only for its origin.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Origin(String);

impl Origin {
    /// An origin from its parts. `None` for a scheme other than http or https,
    /// or a host with characters no host has.
    #[must_use]
    pub fn new(scheme: &str, host: &str, port: u16) -> Option<Self> {
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let host = host.trim().to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        let bad = |c: char| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '?' | '#' | '\\')
        };
        if host.is_empty() || host.chars().any(bad) {
            return None;
        }
        // IPv6 literals are written in brackets.
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        Some(Self(format!("{scheme}://{host}:{port}")))
    }

    /// The origin of an absolute `http` or `https` URL, with the default port
    /// when none is written.
    #[must_use]
    pub fn of_url(url: &str) -> Option<Self> {
        let url = url.trim();
        let (scheme, rest) = url.split_once("://")?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            return None;
        }
        let default = match scheme.to_ascii_lowercase().as_str() {
            "http" => 80,
            "https" => 443,
            _ => return None,
        };
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().ok()?,
                None if after.is_empty() => default,
                None => return None,
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, p.parse().ok()?),
                None => (authority, default),
            }
        };
        Self::new(scheme, host, port)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where in a message a secret was found, for the operator's approval card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    Header(String),
    Cookie(String),
    Query(String),
    Form(String),
    Multipart(String),
    Json(String),
    Markup(String),
    UrlPassword,
    Token(&'static str),
    Text(String),
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(n) => write!(f, "header {n}"),
            Self::Cookie(n) => write!(f, "cookie {n}"),
            Self::Query(n) => write!(f, "query parameter {n}"),
            Self::Form(n) => write!(f, "form field {n}"),
            Self::Multipart(n) => write!(f, "multipart field {n}"),
            Self::Json(n) => write!(f, "JSON field {n}"),
            Self::Markup(n) => write!(f, "XML or HTML field {n}"),
            Self::UrlPassword => f.write_str("password in a URL"),
            Self::Token(kind) => write!(f, "{kind}"),
            Self::Text(n) => write!(f, "value of {n}"),
        }
    }
}

/// One hidden value.
#[derive(Clone)]
struct Secret {
    value: String,
    origin: Option<Origin>,
    field: Field,
}

/// The real values behind references, for one project.
///
/// The same value from the same origin always gets the same reference, so
/// an agent can see that two exchanges share a session without seeing it.
/// Handles come from a randomly keyed hash: they are neither sequential nor
/// predictable.
pub struct Vault {
    by_handle: HashMap<String, Secret>,
    by_value: HashMap<(Option<Origin>, String), String>,
    order: VecDeque<String>,
    keys: std::collections::hash_map::RandomState,
    counter: u64,
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

/// Counts only: a vault's values are never printed.
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("secrets", &self.by_handle.len())
            .finish_non_exhaustive()
    }
}

impl Vault {
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_handle: HashMap::new(),
            by_value: HashMap::new(),
            order: VecDeque::new(),
            keys: std::collections::hash_map::RandomState::new(),
            counter: 0,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_handle.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_handle.is_empty()
    }

    /// Where a reference's value came from, without the value.
    #[must_use]
    pub fn describe(&self, handle: &str) -> Option<(Field, Option<Origin>)> {
        self.by_handle
            .get(handle)
            .map(|s| (s.field.clone(), s.origin.clone()))
    }

    fn handle(&mut self) -> String {
        loop {
            self.counter = self.counter.wrapping_add(1);
            let mut bits = self.keys.hash_one(self.counter);
            let mut handle = String::with_capacity(HANDLE_LEN);
            for _ in 0..HANDLE_LEN {
                handle.push(char::from(ALPHABET[(bits & 31) as usize]));
                bits >>= 5;
            }
            if !self.by_handle.contains_key(&handle) {
                return handle;
            }
        }
    }

    /// Stores a value and returns the reference that stands for it. An empty
    /// value, or one that is already a reference, is returned as it is.
    pub(crate) fn hide(&mut self, value: &str, origin: Option<&Origin>, field: Field) -> String {
        if value.is_empty() || is_reference(value) {
            return value.to_owned();
        }
        let key = (origin.cloned(), value.to_owned());
        if let Some(handle) = self.by_value.get(&key) {
            return reference(handle);
        }
        let handle = self.handle();
        if self.order.len() >= MAX_SECRETS
            && let Some(old) = self.order.pop_front()
            && let Some(secret) = self.by_handle.remove(&old)
        {
            self.by_value.remove(&(secret.origin, secret.value));
        }
        self.by_handle.insert(
            handle.clone(),
            Secret {
                value: value.to_owned(),
                origin: origin.cloned(),
                field,
            },
        );
        self.by_value.insert(key, handle.clone());
        self.order.push_back(handle.clone());
        reference(&handle)
    }

    fn get(&self, handle: &str) -> Option<&Secret> {
        self.by_handle.get(handle)
    }
}

fn reference(handle: &str) -> String {
    format!("{REFERENCE_START}{handle}}}}}")
}

/// Whether the whole of `text` is one reference.
#[must_use]
pub fn is_reference(text: &str) -> bool {
    text.strip_prefix(REFERENCE_START)
        .and_then(|rest| rest.strip_suffix("}}"))
        .is_some_and(|h| h.len() == HANDLE_LEN && h.bytes().all(|b| ALPHABET.contains(&b)))
}

/// Byte ranges of the references in `text`.
pub(crate) fn reference_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find(REFERENCE_START) {
        let start = from + at;
        let end = start + REFERENCE_START.len() + HANDLE_LEN + 2;
        if text.get(start..end).is_some_and(is_reference) {
            spans.push((start, end));
            from = end;
        } else {
            from = start + REFERENCE_START.len();
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_canonical() {
        let a = Origin::new("HTTPS", "App.Test.", 443).unwrap();
        assert_eq!(a.as_str(), "https://app.test:443");
        assert_eq!(Origin::of_url("https://app.test/x?y").unwrap(), a);
        assert_eq!(Origin::of_url("https://APP.test:443").unwrap(), a);
        assert_ne!(Origin::of_url("http://app.test").unwrap(), a);
        assert_ne!(Origin::of_url("https://app.test:8443").unwrap(), a);
        assert_eq!(
            Origin::of_url("http://[::1]:8000/").unwrap().as_str(),
            "http://[::1]:8000"
        );
        assert!(Origin::of_url("ftp://x").is_none());
        assert!(Origin::of_url("https://u:p@x").is_none());
        assert!(Origin::new("https", "a b", 1).is_none());
    }

    #[test]
    fn the_same_value_gets_the_same_reference_per_origin() {
        let mut v = Vault::new();
        let o1 = Origin::of_url("https://a.test").unwrap();
        let o2 = Origin::of_url("https://b.test").unwrap();
        let p1 = v.hide("s3cret", Some(&o1), Field::Cookie("sid".into()));
        let p2 = v.hide("s3cret", Some(&o1), Field::Cookie("sid".into()));
        let p3 = v.hide("s3cret", Some(&o2), Field::Cookie("sid".into()));
        assert_eq!(p1, p2);
        assert_ne!(p1, p3);
        assert!(is_reference(&p1));
        assert_eq!(v.hide("", Some(&o1), Field::UrlPassword), "");
        assert_eq!(v.hide(&p1, Some(&o1), Field::UrlPassword), p1);
    }

    #[test]
    fn the_vault_is_bounded() {
        let mut v = Vault::new();
        let first = v.hide("first", None, Field::UrlPassword);
        for i in 0..MAX_SECRETS + 10 {
            v.hide(&format!("value {i}"), None, Field::UrlPassword);
        }
        assert_eq!(v.len(), MAX_SECRETS);
        let handle = &first[REFERENCE_START.len()..first.len() - 2];
        assert!(v.describe(handle).is_none());
    }

    #[test]
    fn spans_skip_lookalikes() {
        let mut v = Vault::new();
        let p = v.hide("x", None, Field::UrlPassword);
        let text = format!("{{{{secret:short}}}} and {p} end");
        let spans = reference_spans(&text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].0..spans[0].1], p);
    }

    #[test]
    fn debug_never_prints_values() {
        let mut v = Vault::new();
        v.hide("hunter2", None, Field::UrlPassword);
        assert!(!format!("{v:?}").contains("hunter2"));
    }
}
