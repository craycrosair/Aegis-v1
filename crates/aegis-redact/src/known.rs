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
//! way: percent-encoded, form-encoded, HTML-escaped, JSON-escaped and base64
//! (at any of the three alignments inside a longer base64 run).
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
/// Forgotten owners tolerated before the patterns are compacted.
const DROPPED: usize = 1024;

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
    dropped: usize,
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

fn html(value: &str, apostrophe: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str(apostrophe),
            c => out.push(c),
        }
    }
    out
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
    add(html(value, "&#39;"));
    add(html(value, "&#x27;"));
    add(json(value, false));
    add(json(value, true));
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

    /// Starts looking for a value, under the handle that stands for it.
    pub(crate) fn add(&mut self, handle: &str, value: &str) {
        let bounded = value.chars().count() < MIN_ENCODED_LEN;
        for (pattern, raw) in variants(value) {
            let owner = Owner {
                handle: handle.to_owned(),
                raw,
            };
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

    /// Stops looking for a forgotten handle's value.
    pub(crate) fn remove(&mut self, handle: &str) {
        for entry in &mut self.entries {
            let before = entry.owners.len();
            entry.owners.retain(|o| o.handle != handle);
            self.dropped += before - entry.owners.len();
        }
    }

    /// Rebuilds the automaton when enough patterns are pending.
    fn prepare(&mut self) {
        if self.dropped > DROPPED {
            self.entries.retain(|e| !e.owners.is_empty());
            self.index = self
                .entries
                .iter()
                .enumerate()
                .map(|(i, e)| (e.pattern.clone(), i))
                .collect();
            self.dropped = 0;
            self.automaton = None;
            self.built = 0;
        }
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
    fn short_values_are_found_only_as_whole_words() {
        let mut known = Known::default();
        known.add("h1", "1234");
        assert_eq!(known.find("pin 1234 and 912345", &[]).len(), 1);
    }

    #[test]
    fn many_values_go_through_the_automaton_and_forgotten_ones_stop_matching() {
        let mut known = Known::default();
        for i in 0..200 {
            known.add(&format!("h{i}"), &format!("value-number-{i:04}"));
        }
        let hits = known.find("a value-number-0007 b value-number-0150 c", &[]);
        assert!(known.automaton.is_some());
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].owners[0].handle, "h7");
        known.remove("h7");
        let hits = known.find("a value-number-0007 b value-number-0150 c", &[]);
        assert_eq!(hits.len(), 1);
        // Inside a reference's range nothing is looked for.
        assert!(known.find("value-number-0150", &[(0, 17)]).is_empty());
    }
}
