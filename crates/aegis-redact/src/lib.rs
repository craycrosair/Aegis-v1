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
//! Then every value the vault already holds is hidden wherever it appears,
//! as written or in its usual encoded forms (see the `known` module), so a
//! value hidden in one place cannot be read back from another.
//!
//! A body that is not text is withheld whole, so what cannot be read cannot
//! leak. This is pattern matching: it **will miss** a secret that has an
//! ordinary name and no recognisable shape. ADR-0042 lists what is known to
//! be missed.
//!
//! This crate performs no I/O and has no internal dependencies.

mod json;
mod keys;
mod known;
mod markup;
mod message;
mod patterns;
mod resolve;
mod wire;

use std::{collections::HashMap, fmt, hash::BuildHasher};

use wire::Wire;

pub use keys::{is_secret_header, is_secret_name};
pub use known::{MIN_ENCODED_LEN, MIN_KNOWN_LEN};
pub use message::{learn_message, redact_message, redact_text, redact_url};
pub use resolve::{Filled, ResolveError, resolve_request};

/// References start with this.
pub const REFERENCE_START: &str = "{{secret:";
/// Characters in a handle.
pub const HANDLE_LEN: usize = 10;
/// Most secrets one vault holds. A vault never forgets a value: once it is
/// full, every redaction withholds its whole text ([`WITHHELD_FULL`]) rather
/// than let a forgotten value through (re-review N-2).
pub const MAX_SECRETS: usize = 16_384;
/// What replaces a body that is not text.
pub const WITHHELD_BINARY: &str = "[body withheld by Aegis: it is not text]";
/// What replaces text when redaction itself cannot run. Fails closed.
pub const WITHHELD_UNAVAILABLE: &str = "[withheld by Aegis: redaction is unavailable]";
/// What replaces text once the vault is full. Fails closed. A restart clears
/// it: priming a new session learns at most [`LEARN_LIMIT`] values.
pub const WITHHELD_FULL: &str = "[withheld by Aegis: this project has more hidden values than Aegis keeps in one session; restart Aegis to start a new one]";
/// Most new values one message (a request, a response, a URL or a piece of
/// text) may add to the vault. A message that holds more is withheld on its
/// own ([`WITHHELD_LARGE`]) and adds nothing, so one response cannot fill the
/// vault (re-check N-6).
pub const MAX_NEW_PER_MESSAGE: usize = 512;
/// What replaces one message that holds more than [`MAX_NEW_PER_MESSAGE`]
/// values to hide. Fails closed for that message only.
pub const WITHHELD_LARGE: &str = "[withheld by Aegis: this message holds more than 512 different values to hide, more than Aegis takes from one message; it is shown only in Aegis itself]";
/// Learning ahead of reads (priming a session from recent traffic) stops
/// once the vault holds this many values, so a new session always starts well
/// below [`MAX_SECRETS`].
pub const LEARN_LIMIT: usize = MAX_SECRETS / 2;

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
    /// An encoded copy (percent, HTML, JSON or base64) of a value hidden as
    /// the field named.
    Encoded(String),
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
            Self::Encoded(n) => write!(f, "encoded copy of the {n}"),
        }
    }
}

/// One hidden value.
#[derive(Clone)]
struct Secret {
    /// The bytes as captured, written as `wire`.
    value: String,
    wire: Wire,
    origin: Option<Origin>,
    field: Field,
}

/// What makes two captured values the same one: origin, writing, bytes.
type Key = (Option<Origin>, Wire, String);

/// The real values behind references, for one project.
///
/// The same value from the same origin always gets the same reference, so
/// an agent can see that two exchanges share a session without seeing it.
/// Handles come from a randomly keyed hash: they are neither sequential nor
/// predictable.
pub struct Vault {
    by_handle: HashMap<String, Secret>,
    by_value: HashMap<Key, String>,
    /// A value arrived after [`MAX_SECRETS`]: every redaction now withholds.
    full: bool,
    /// Values added by the message being redacted, not yet looked for
    /// elsewhere: kept if the message stays within [`MAX_NEW_PER_MESSAGE`],
    /// taken out again if it does not.
    pending: Option<Vec<String>>,
    /// The message being redacted went past [`MAX_NEW_PER_MESSAGE`].
    over: bool,
    keys: std::collections::hash_map::RandomState,
    counter: u64,
    known: known::Known,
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
            full: false,
            pending: None,
            over: false,
            keys: std::collections::hash_map::RandomState::new(),
            counter: 0,
            known: known::Known::default(),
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

    /// Whether a value arrived after the vault was full. From then on every
    /// redaction returns [`WITHHELD_FULL`].
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.full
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
        // The same bytes mean different values in a form and in a cookie, and
        // are written differently elsewhere, so they are two values.
        let wire = Wire::of(&field, value);
        let key = (origin.cloned(), wire, value.to_owned());
        if let Some(handle) = self.by_value.get(&key) {
            return reference(handle);
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.len() >= MAX_NEW_PER_MESSAGE)
        {
            self.over = true;
            return WITHHELD_LARGE.to_owned();
        }
        if self.by_handle.len() >= MAX_SECRETS {
            self.full = true;
            return WITHHELD_FULL.to_owned();
        }
        let handle = self.handle();
        self.by_handle.insert(
            handle.clone(),
            Secret {
                value: value.to_owned(),
                wire,
                origin: origin.cloned(),
                field,
            },
        );
        self.by_value.insert(key, handle.clone());
        match &mut self.pending {
            Some(pending) => pending.push(handle.clone()),
            None => self.known.add(&handle, value),
        }
        reference(&handle)
    }

    /// Runs one message's pass with at most [`MAX_NEW_PER_MESSAGE`] new
    /// values. Within the limit, the new values are kept and looked for from
    /// then on; past it, they are taken out again and `None` is returned, so
    /// the message is withheld and the vault is as it was.
    pub(crate) fn bounded(&mut self, pass: impl FnOnce(&mut Self) -> String) -> Option<String> {
        if self.pending.is_some() {
            return Some(pass(self));
        }
        self.pending = Some(Vec::new());
        self.over = false;
        let out = pass(self);
        let added = self.pending.take().unwrap_or_default();
        if std::mem::take(&mut self.over) {
            for handle in added {
                if let Some(secret) = self.by_handle.remove(&handle) {
                    self.by_value
                        .remove(&(secret.origin, secret.wire, secret.value));
                }
            }
            return None;
        }
        for handle in added {
            if let Some(value) = self.by_handle.get(&handle).map(|s| s.value.clone()) {
                self.known.add(&handle, &value);
            }
        }
        Some(out)
    }

    /// Whether ahead-of-read learning may still add values.
    #[must_use]
    pub fn may_learn(&self) -> bool {
        !self.full && self.by_handle.len() < LEARN_LIMIT
    }

    /// Hides every value this vault holds wherever it appears in `text`, as
    /// written or encoded. A value from several origins is shown as the
    /// reference for `origin` when it has one. An encoded copy gets a
    /// reference of its own, which fills in the encoded bytes. Fails closed.
    pub(crate) fn mask(&mut self, text: &str, origin: Option<&Origin>) -> String {
        self.bounded(|v| v.mask_all(text, origin))
            .unwrap_or_else(|| WITHHELD_LARGE.to_owned())
    }

    fn mask_all(&mut self, text: &str, origin: Option<&Origin>) -> String {
        if self.full {
            return WITHHELD_FULL.to_owned();
        }
        if self.known.is_empty() || text.is_empty() {
            return text.to_owned();
        }
        let hits = self.known.find(text, &reference_spans(text));
        if self.known.broken() {
            return WITHHELD_UNAVAILABLE.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for hit in hits {
            let here = |o: &&known::Owner| {
                self.get(&o.handle)
                    .is_some_and(|s| s.origin.as_ref() == origin)
            };
            let as_is = |o: &&known::Owner| self.stands_for_itself(o);
            let owner = hit
                .owners
                .iter()
                .find(|o| here(o) && as_is(o))
                .or_else(|| hit.owners.iter().find(here))
                .or_else(|| hit.owners.first());
            let Some(owner) = owner else { continue };
            let Some(secret) = self.get(&owner.handle).cloned() else {
                continue;
            };
            out.push_str(&text[last..hit.start]);
            if self.stands_for_itself(owner) {
                out.push_str(&reference(&owner.handle));
            } else {
                out.push_str(&self.hide(
                    &text[hit.start..hit.end],
                    secret.origin.as_ref(),
                    Field::Encoded(secret.field.to_string()),
                ));
            }
            last = hit.end;
        }
        if self.full {
            return WITHHELD_FULL.to_owned();
        }
        out.push_str(&text[last..]);
        out
    }

    /// Whether a match is the value as captured and those bytes are the value
    /// itself. Only then may the match be shown as the value's own reference:
    /// a form's `a%3D` found in a header is those four characters there.
    fn stands_for_itself(&self, owner: &known::Owner) -> bool {
        owner.raw
            && self
                .get(&owner.handle)
                .is_some_and(|s| s.wire == Wire::Plain)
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
    fn a_full_vault_forgets_nothing_and_withholds_everything() {
        let mut v = Vault::new();
        let first = v.hide("first-session-cookie", None, Field::Cookie("sid".into()));
        for i in 0..MAX_SECRETS - 1 {
            v.hide(&format!("value-{i:06}"), None, Field::UrlPassword);
        }
        assert_eq!(v.len(), MAX_SECRETS);
        assert!(!v.is_full());
        // The first value is still known, and still hidden where it turns up.
        let handle = &first[REFERENCE_START.len()..first.len() - 2];
        assert!(v.describe(handle).is_some());
        assert_eq!(
            v.mask("echo first-session-cookie", None),
            format!("echo {first}")
        );
        // One more value: nothing is shown any more.
        assert_eq!(
            v.hide("one-too-many", None, Field::UrlPassword),
            WITHHELD_FULL
        );
        assert!(v.is_full());
        assert_eq!(v.mask("plain text", None), WITHHELD_FULL);
        assert_eq!(
            crate::redact_text("plain text", None, &mut v),
            WITHHELD_FULL
        );
        assert_eq!(
            crate::redact_message("GET / HTTP/1.1\r\n\r\n", None, &mut v),
            WITHHELD_FULL
        );
    }

    #[test]
    fn one_message_with_too_many_values_is_withheld_alone() {
        let mut v = Vault::new();
        let cookie = crate::redact_message(
            "GET / HTTP/1.1\r\nCookie: sid=session-cookie-9911\r\n\r\n",
            None,
            &mut v,
        );
        assert!(!cookie.contains("session-cookie-9911"));
        // The reviewer's case: 16,500 token fields in one response.
        let mut body = String::from("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[");
        for i in 0..16_500 {
            body.push_str(&format!("{{\"token\":\"t{i:06}x\"}},"));
        }
        body.push_str("{}]");
        for _ in 0..3 {
            assert_eq!(crate::redact_message(&body, None, &mut v), WITHHELD_LARGE);
            crate::learn_message(&body, None, &mut v);
            // Nothing from it was kept, however often it is read.
            assert_eq!(v.len(), 1);
            assert!(!v.is_full());
        }
        // The rest still reads, with what was learned before still hidden.
        let echo = crate::redact_message(
            "HTTP/1.1 200 OK\r\n\r\necho session-cookie-9911",
            None,
            &mut v,
        );
        assert!(echo.contains("echo {{secret:"), "{echo}");
        // Up to the limit, a message's values are kept.
        let mut fits = String::from("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[");
        for i in 0..MAX_NEW_PER_MESSAGE - 1 {
            fits.push_str(&format!("{{\"token\":\"f{i:06}x\"}},"));
        }
        fits.push_str("{}]");
        let shown = crate::redact_message(&fits, None, &mut v);
        assert!(!shown.contains("f000001x") && shown.contains("{{secret:"));
        assert_eq!(v.len(), MAX_NEW_PER_MESSAGE);
        assert_eq!(
            v.mask("again f000007x", None).matches("{{secret:").count(),
            1
        );
        assert!(WITHHELD_LARGE.contains(&MAX_NEW_PER_MESSAGE.to_string()));
    }

    #[test]
    fn learning_ahead_of_reads_stops_at_half_the_vault() {
        let mut v = Vault::new();
        for i in 0..LEARN_LIMIT {
            v.hide(&format!("value-{i:06}"), None, Field::UrlPassword);
        }
        assert!(!v.may_learn());
        // One exchange is four messages at most, so priming never fills the vault.
        const { assert!(LEARN_LIMIT + 4 * MAX_NEW_PER_MESSAGE < MAX_SECRETS) };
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
    fn known_values_are_hidden_wherever_they_appear() {
        let mut v = Vault::new();
        let o = Origin::of_url("https://a.test").unwrap();
        let r = v.hide("real-session-1", Some(&o), Field::Cookie("sid".into()));
        let out = v.mask("GET /search?q=real-session-1 HTTP/1.1", Some(&o));
        assert_eq!(out, format!("GET /search?q={r} HTTP/1.1"));
        // Encoded copies get references of their own.
        let r2 = v.hide("two words/here", Some(&o), Field::Json("note".into()));
        let out = v.mask("q=two+words%2Fhere b=cmVhbC1zZXNzaW9uLTE=", Some(&o));
        assert!(
            !out.contains("words") && !out.contains("cmVhbC1zZXNzaW9uLTE"),
            "{out}"
        );
        assert!(out.ends_with("}}="), "{out}");
        assert_ne!(r2, r);
        assert_eq!(reference_spans(&out).len(), 2, "{out}");
        // References already in the text are left alone.
        assert_eq!(v.mask(&r, Some(&o)), r);
    }

    #[test]
    fn a_value_hidden_for_two_origins_shows_the_reference_for_this_one() {
        let mut v = Vault::new();
        let a = Origin::of_url("https://a.test").unwrap();
        let b = Origin::of_url("https://b.test").unwrap();
        let ra = v.hide("shared-value-9", Some(&a), Field::Cookie("x".into()));
        let rb = v.hide("shared-value-9", Some(&b), Field::Cookie("x".into()));
        assert_eq!(v.mask("shared-value-9", Some(&a)), ra);
        assert_eq!(v.mask("shared-value-9", Some(&b)), rb);
    }

    #[test]
    fn debug_never_prints_values() {
        let mut v = Vault::new();
        v.hide("hunter2", None, Field::UrlPassword);
        assert!(!format!("{v:?}").contains("hunter2"));
    }
}
