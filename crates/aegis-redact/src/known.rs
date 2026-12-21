// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Hiding by value: every value the vault holds is hidden wherever it turns
//! up, whatever the place is called (review R-1 of ADR-0042).
//!
//! Hiding by place alone is not enough. A value that was hidden in a cookie
//! can come back in an ordinarily named place: a request an agent wrote that
//! put its reference in a query parameter, a response that echoes it, a debug
//! page. So after the passes by name and shape, each value the vault holds is
//! looked for as written and in the encoded forms a value usually takes on the
//! way: percent-encoded (once and twice), form-encoded, HTML-escaped (named,
//! decimal and hex entities), JSON-escaped (also with `\u` escapes, as Go and
//! Python write them) and base64 (at any of the three alignments inside a
//! longer base64 run). A value written percent-encoded (a form field, a query
//! value, a cookie) is also looked for decoded, with the same encodings,
//! because that is what the server sees and echoes (re-review N-1).
//!
//! A value shorter than [`MIN_KNOWN_LEN`] is too common to look for. One
//! shorter than [`MIN_ENCODED_LEN`] is looked for only as written and only as
//! a whole word, and without its encoded forms.

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};

/// Values shorter than this are hidden in their place only.
pub const MIN_KNOWN_LEN: usize = 4;
/// Values shorter than this are looked for only as written, as a whole word.
pub const MIN_ENCODED_LEN: usize = 8;
/// Pending patterns looked for one by one before the automaton is rebuilt.
const PENDING: usize = 32;

/// Values too common to look for wherever they appear.
const COMMON: &[&str] = &["true", "false", "null", "none", "undefined", "deleted"];

/// Who a pattern stands for: a vault handle, and whether the pattern is the
/// value as written (`raw`) or an encoded copy of it.
#[derive(Clone)]
pub(crate) struct Owner {
    pub handle: String,
    pub raw: bool,
}

struct Entry {
    pattern: String,
    owners: Vec<Owner>,
    /// Must stand as a whole word.
    bounded: bool,
}

/// The patterns for every value in a vault.
#[derive(Default)]
pub(crate) struct Known {
    entries: Vec<Entry>,
    index: HashMap<String, usize>,
    automaton: Option<AhoCorasick>,
    /// `entries[..built]` are in the automaton; the rest are pending.
    built: usize,
    /// The automaton could not be built: callers fail closed.
    broken: bool,
}

/// A match to hide: its byte range and the owner it stands for.
pub(crate) struct Hit {
    pub start: usize,
    pub end: usize,
    pub owners: Vec<Owner>,
}

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 without padding.
fn base64(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// The base64 characters that depend on `value` alone, when it starts `skip`
/// bytes into a longer run: the first characters share bits with what comes
/// before and the last with what comes after, so both are left out.
fn base64_inside(value: &[u8], skip: usize, alphabet: &[u8; 64]) -> String {
    let mut bytes = vec![0_u8; skip];
    bytes.extend_from_slice(value);
    let encoded = base64(&bytes, alphabet);
    let total = bytes.len() * 8 / 6;
    let lead = (skip * 8).div_ceil(6);
    encoded.get(lead..total).unwrap_or_default().to_owned()
}

fn percent(value: &str, lower: bool, plus: bool) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else if plus && b == b' ' {
            out.push('+');
        } else if lower {
            out.push_str(&format!("%{b:02x}"));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// HTML-escaped: `named` entities (`&amp;`, with `apostrophe` for `'`), or
/// numeric ones in `numeric` style for every character HTML escapes.
#[derive(Clone, Copy)]
enum Entity {
    Named(&'static str),
    Decimal,
    HexLower,
    HexUpper,
}

fn html(value: &str, style: Entity) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if !matches!(c, '&' | '<' | '>' | '"' | '\'') {
            out.push(c);
            continue;
        }
        match style {
            Entity::Named(apostrophe) => out.push_str(match c {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                '"' => "&quot;",
                _ => apostrophe,
            }),
            Entity::Decimal => out.push_str(&format!("&#{};", u32::from(c))),
            Entity::HexLower => out.push_str(&format!("&#x{:x};", u32::from(c))),
            Entity::HexUpper => out.push_str(&format!("&#x{:X};", u32::from(c))),
        }
    }
    out
}

/// JSON-escaped with `\u` escapes: for `<`, `>` and `&` (Go's default), for
/// every character outside ASCII (Python's default), or both.
fn json_unicode(value: &str, markup: bool, non_ascii: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for c in json(value, false).chars() {
        let escape = (markup && matches!(c, '<' | '>' | '&')) || (non_ascii && !c.is_ascii());
        if escape {
            let mut units = [0_u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Percent-decoded, with `+` as a space when `plus` is set. Invalid escapes
/// stay as written. `None` when nothing was decoded.
fn percent_decoded(value: &str, plus: bool) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus => {
                out.push(b' ');
                changed = true;
            }
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(b) => {
                        out.push(b);
                        changed = true;
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

fn json(value: &str, slash: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' if slash => out.push_str("\\/"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// What to look for, for one value: the value as written, then its encoded
/// forms that differ from it. Empty for a value too short or too common.
pub(crate) fn variants(value: &str) -> Vec<(String, bool)> {
    let len = value.chars().count();
    if len < MIN_KNOWN_LEN
        || COMMON.iter().any(|c| value.eq_ignore_ascii_case(c))
        || crate::is_reference(value)
    {
        return Vec::new();
    }
    let mut out = vec![(value.to_owned(), true)];
    if len < MIN_ENCODED_LEN {
        return out;
    }
    let mut add = |text: String| {
        if text.len() >= MIN_ENCODED_LEN && !out.iter().any(|(p, _)| *p == text) {
            out.push((text, false));
        }
    };
    add(percent(value, false, false));
    add(percent(value, true, false));
    add(percent(value, false, true));
    add(percent(&percent(value, false, false), false, false));
    for style in [
        Entity::Named("&#39;"),
        Entity::Named("&#x27;"),
        Entity::Named("&apos;"),
        Entity::Decimal,
        Entity::HexLower,
        Entity::HexUpper,
    ] {
        add(html(value, style));
    }
    add(json(value, false));
    add(json(value, true));
    add(json_unicode(value, true, false));
    add(json_unicode(value, false, true));
    add(json_unicode(value, true, true));
    for alphabet in [STD, URL] {
        // The whole value encoded on its own, then its characters inside a
        // longer run at each alignment.
        add(base64(value.as_bytes(), alphabet));
        for skip in 0..3 {
            add(base64_inside(value.as_bytes(), skip, alphabet));
        }
    }
    out
}

impl Known {
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn broken(&self) -> bool {
        self.broken
    }

    /// Starts looking for a value, under the handle that stands for it, and
    /// for its decoded form when it was written percent-encoded.
    pub(crate) fn add(&mut self, handle: &str, value: &str) {
        self.add_forms(handle, value, true);
        for plus in [false, true] {
            if let Some(decoded) = percent_decoded(value, plus) {
                self.add_forms(handle, &decoded, false);
            }
        }
    }

    /// The patterns for `value`. With `as_written` false, even the value
    /// itself is an encoded copy of what the handle holds.
    fn add_forms(&mut self, handle: &str, value: &str, as_written: bool) {
        let bounded = value.chars().count() < MIN_ENCODED_LEN;
        for (pattern, raw) in variants(value) {
            let owner = Owner {
                handle: handle.to_owned(),
                raw: raw && as_written,
            };
            if let Some(&i) = self.index.get(&pattern)
                && self.entries[i]
                    .owners
                    .iter()
                    .any(|o| o.handle == owner.handle)
            {
                continue;
            }
            match self.index.get(&pattern) {
                Some(&i) => self.entries[i].owners.push(owner),
                None => {
                    self.index.insert(pattern.clone(), self.entries.len());
                    self.entries.push(Entry {
                        pattern,
                        owners: vec![owner],
                        bounded,
                    });
                }
            }
        }
    }

    /// Rebuilds the automaton when enough patterns are pending.
    fn prepare(&mut self) {
        // A few patterns are looked for one by one; the automaton is built
        // once enough are waiting.
        if self.entries.len() - self.built <= PENDING {
            return;
        }
        match AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(self.entries.iter().map(|e| e.pattern.as_bytes()))
        {
            Ok(automaton) => {
                self.automaton = Some(automaton);
                self.built = self.entries.len();
                self.broken = false;
            }
            Err(_) => self.broken = true,
        }
    }

    /// Every place in `text` where a known value stands, outside the byte
    /// ranges in `skip` (references already in the text), longest first where
    /// two overlap.
    pub(crate) fn find(&mut self, text: &str, skip: &[(usize, usize)]) -> Vec<Hit> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        self.prepare();
        let mut found: Vec<(usize, usize, usize)> = Vec::new();
        let segment = |from: usize, to: usize, found: &mut Vec<(usize, usize, usize)>| {
            let part = &text[from..to];
            if let Some(automaton) = &self.automaton {
                for m in automaton.find_overlapping_iter(part) {
                    found.push((from + m.start(), from + m.end(), m.pattern().as_usize()));
                }
            }
            for (i, entry) in self.entries.iter().enumerate().skip(self.built) {
                for (at, _) in part.match_indices(entry.pattern.as_str()) {
                    found.push((from + at, from + at + entry.pattern.len(), i));
                }
            }
        };
        let mut last = 0;
        for &(start, end) in skip {
            if start > last {
                segment(last, start, &mut found);
            }
            last = last.max(end);
        }
        if last < text.len() {
            segment(last, text.len(), &mut found);
        }
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        found.retain(|&(start, end, i)| {
            let entry = &self.entries[i];
            !entry.owners.is_empty()
                && (!entry.bounded
                    || !word(text[..start].chars().next_back())
                        && !word(text[end..].chars().next()))
        });
        found.sort_by(|a, b| a.0.cmp(&b.0).then((b.1 - b.0).cmp(&(a.1 - a.0))));
        let mut hits: Vec<Hit> = Vec::new();
        let mut taken = 0;
        for (start, end, i) in found {
            if start < taken {
                continue;
            }
            taken = end;
            hits.push(Hit {
                start,
                end,
                owners: self.entries[i].owners.clone(),
            });
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_standard_encoding() {
        assert_eq!(base64(b"any carnal pleas", STD), "YW55IGNhcm5hbCBwbGVhcw");
        assert_eq!(base64(b"\xfb\xff", URL), "-_8");
        // "user:hunter22" holds "hunter22" 5 bytes in.
        let whole = base64(b"user:hunter22", STD);
        let inside = base64_inside(b"hunter22", 5 % 3, STD);
        assert!(inside.len() >= 8);
        assert!(whole.contains(&inside), "{whole} {inside}");
    }

    #[test]
    fn short_and_common_values_are_not_looked_for() {
        assert!(variants("abc").is_empty());
        assert!(variants("TRUE").is_empty());
        assert_eq!(variants("abcd").len(), 1);
        let long = variants("a b/c\"d<e>f'g");
        let patterns: Vec<&str> = long.iter().map(|(p, _)| p.as_str()).collect();
        for want in [
            "a%20b%2Fc%22d%3Ce%3Ef%27g",
            "a+b%2Fc%22d%3Ce%3Ef%27g",
            "a b/c&quot;d&lt;e&gt;f&#39;g",
            "a b/c\\\"d<e>f'g",
            "a b\\/c\\\"d<e>f'g",
        ] {
            assert!(patterns.contains(&want), "{want}: {patterns:?}");
        }
    }

    #[test]
    fn a_value_written_percent_encoded_is_found_decoded_and_re_encoded() {
        let mut known = Known::default();
        known.add("h1", "p%40ss%26W0rd%3C9%3E");
        let text = "q=p@ss&W0rd<9> l=p%40ss%26W0rd%3c9%3e b=dXNlcjpwQHNzJlcwcmQ8OT4=";
        let hits = known.find(text, &[]);
        let found: Vec<&str> = hits.iter().map(|h| &text[h.start..h.end]).collect();
        assert!(found.contains(&"p@ss&W0rd<9>"), "{found:?}");
        assert!(found.contains(&"p%40ss%26W0rd%3c9%3e"), "{found:?}");
        assert_eq!(hits.len(), 3, "{found:?}");
        // The decoded copy is not the value as written: it is filled in with
        // its own bytes, under a reference of its own.
        assert!(hits.iter().all(|h| h.owners.iter().all(|o| !o.raw)));
    }

    #[test]
    fn serializer_and_template_encodings_are_found() {
        let mut known = Known::default();
        known.add("h1", "p@ss&W0rd<9>");
        known.add("h2", "p\u{e4}ssw\u{f6}rd-77");
        for text in [
            "p@ss\\u0026W0rd\\u003c9\\u003e",
            "p\\u00e4ssw\\u00f6rd-77",
            "p@ss&#38;W0rd&#60;9&#62;",
            "p@ss&#x26;W0rd&#x3c;9&#x3e;",
            "p@ss&#x26;W0rd&#x3C;9&#x3E;",
            "p%2540ss%2526W0rd%253C9%253E",
        ] {
            let hits = known.find(text, &[]);
            assert_eq!(hits.len(), 1, "{text}");
            assert_eq!((hits[0].start, hits[0].end), (0, text.len()), "{text}");
        }
        let mut apostrophe = Known::default();
        apostrophe.add("h3", "it's-a-secret");
        assert_eq!(apostrophe.find("it&apos;s-a-secret", &[]).len(), 1);
    }

    #[test]
    fn short_values_are_found_only_as_whole_words() {
        let mut known = Known::default();
        known.add("h1", "1234");
        assert_eq!(known.find("pin 1234 and 912345", &[]).len(), 1);
    }

    #[test]
    fn many_values_go_through_the_automaton() {
        let mut known = Known::default();
        for i in 0..200 {
            known.add(&format!("h{i}"), &format!("value-number-{i:04}"));
        }
        let hits = known.find("a value-number-0007 b value-number-0150 c", &[]);
        assert!(known.automaton.is_some());
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].owners[0].handle, "h7");
        // Inside a reference's range nothing is looked for.
        assert!(known.find("value-number-0150", &[(0, 17)]).is_empty());
    }
}
