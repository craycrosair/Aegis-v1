// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! How a value is written in the place it was captured from, and in the place
//! it is put back into.
//!
//! The vault keeps the bytes as captured. The same value is written
//! differently in a form (`p%40ss`), a JSON string (`Zm9v\/`) and HTML
//! (`Pa&amp;ss`), so a value that moves from one to another is decoded and
//! written again for where it goes (T-5), and a value captured escaped is
//! also looked for decoded (T-4).

use crate::Field;

/// The writing of the place a value was captured from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Wire {
    /// The bytes are the value.
    Plain,
    /// Percent-encoded; in forms and queries `+` is a space.
    Percent {
        plus: bool,
    },
    Json,
    Html,
}

/// Percent-decoded, with `+` as a space when `plus` is set. Invalid escapes
/// stay as written.
pub(crate) fn percent_decoded(value: &str, plus: bool) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus => out.push(b' '),
            b'%' => match hex_pair(bytes, i + 1) {
                Some(b) => {
                    out.push(b);
                    i += 2;
                }
                None => out.push(b'%'),
            },
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// The byte two hex digits at `at` stand for.
fn hex_pair(bytes: &[u8], at: usize) -> Option<u8> {
    let digit = |i: usize| bytes.get(i).and_then(|b| char::from(*b).to_digit(16));
    u8::try_from(digit(at)? * 16 + digit(at + 1)?).ok()
}

/// The contents of a JSON string, decoded, surrogate pairs included. Invalid
/// escapes stay as written.
pub(crate) fn json_decoded(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let Some(c) = rest.chars().next() else {
            out.push('\\');
            break;
        };
        rest = &rest[c.len_utf8()..];
        match c {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'u' => {
                let unit = |text: &str| {
                    text.get(..4)
                        .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|h| u16::from_str_radix(h, 16).ok())
                };
                let first = unit(rest);
                let second = rest
                    .get(4..)
                    .and_then(|r| r.strip_prefix("\\u"))
                    .and_then(unit);
                let one = first.and_then(|u| char::from_u32(u32::from(u)));
                let pair = first
                    .zip(second)
                    .and_then(|(a, b)| char::decode_utf16([a, b]).next().and_then(Result::ok));
                match (one, pair) {
                    (Some(c), _) => {
                        out.push(c);
                        rest = &rest[4..];
                    }
                    (None, Some(c)) => {
                        out.push(c);
                        rest = &rest[10..];
                    }
                    (None, None) => out.push_str("\\u"),
                }
            }
            c => out.push(c),
        }
    }
    out.push_str(rest);
    out
}

/// Text as the contents of a JSON string.
pub(crate) fn json_encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// HTML text or an attribute value with its entities decoded: the five that
/// markup escapes, and numeric ones. Others stay as written.
pub(crate) fn html_decoded(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        // The longest accepted form is `&#x10FFFF;`.
        let entity = rest
            .bytes()
            .take(12)
            .position(|b| b == b';')
            .map(|end| &rest[1..end]);
        let decoded = entity.and_then(|e| match e {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => {
                let number = e.strip_prefix('#')?;
                let code = match number.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => number.parse().ok()?,
                };
                char::from_u32(code)
            }
        });
        match (decoded, entity) {
            (Some(c), Some(e)) => {
                out.push(c);
                rest = &rest[e.len() + 2..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn html_encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Text for a query or form value: only what would be read as something else
/// there is encoded, so a token made of ordinary characters stays readable.
/// A percent escape already in the text is kept.
fn percent_encoded(text: &str, keep_escapes: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 8);
    for (i, &b) in bytes.iter().enumerate() {
        let plain = match b {
            b'%' => keep_escapes && hex_pair(bytes, i + 1).is_some(),
            b'&' | b'+' | b'#' | b' ' | b'"' | b'<' | b'>' | b'\\' => false,
            b => b.is_ascii_graphic(),
        };
        if plain {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Wire {
    /// How values are written where `field` is.
    fn of_field(field: &Field) -> Self {
        match field {
            Field::Query(_) | Field::Form(_) => Self::Percent { plus: true },
            Field::UrlPassword => Self::Percent { plus: false },
            Field::Json(_) => Self::Json,
            Field::Markup(_) => Self::Html,
            // A cookie often holds percent escapes, but they are its value: a
            // browser sends them back as they are.
            Field::Header(_)
            | Field::Cookie(_)
            | Field::Multipart(_)
            | Field::Token(_)
            | Field::Text(_)
            | Field::Encoded(_) => Self::Plain,
        }
    }

    /// As [`Wire::of_field`], but `Plain` when decoding `value` would change
    /// nothing, so one value has one reference wherever it was captured.
    pub(crate) fn of(field: &Field, value: &str) -> Self {
        let wire = Self::of_field(field);
        match wire.decoded(value) {
            Some(decoded) if decoded != value => wire,
            _ => Self::Plain,
        }
    }

    /// The value the captured bytes stand for. `None` when they do not
    /// decode to text.
    fn decoded(self, raw: &str) -> Option<String> {
        match self {
            Self::Plain => Some(raw.to_owned()),
            Self::Percent { plus } => String::from_utf8(percent_decoded(raw, plus)).ok(),
            Self::Json => Some(json_decoded(raw)),
            Self::Html => Some(html_decoded(raw)),
        }
    }
}

/// Where a value goes, as far as its writing is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    /// A header, a cookie, a plain or multipart body.
    Plain,
    /// A query or form value.
    Percent,
    /// Inside a JSON string.
    Json,
    /// XML or HTML text or an attribute.
    Html,
}

/// The captured bytes `raw` (written as `wire`, captured as `field`), written
/// for `slot`.
pub(crate) fn rewrite(raw: &str, wire: Wire, field: &Field, slot: Slot) -> String {
    // Already written for the place: exactly what was captured.
    let same = matches!(
        (wire, slot),
        (Wire::Plain, Slot::Plain)
            | (Wire::Percent { .. }, Slot::Percent)
            | (Wire::Json, Slot::Json)
            | (Wire::Html, Slot::Html)
    );
    // Found by its shape or as an encoded copy: what it is written as is not
    // known, so nothing is guessed. A cookie's percent escapes are kept in a
    // query, where the server decodes them as it does the cookie's.
    let unknown = matches!(field, Field::Token(_) | Field::Text(_) | Field::Encoded(_))
        || (matches!(field, Field::Cookie(_)) && slot == Slot::Percent);
    if same || unknown {
        return raw.to_owned();
    }
    let Some(value) = wire.decoded(raw) else {
        return raw.to_owned();
    };
    match slot {
        Slot::Plain => value,
        Slot::Percent => percent_encoded(&value, wire == Wire::Plain),
        Slot::Json => json_encoded(&value),
        Slot::Html => html_encoded(&value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_decode_and_broken_ones_stay() {
        assert_eq!(json_decoded(r"Zm9v\/YmFy\u003d\u003d"), "Zm9v/YmFy==");
        assert_eq!(json_decoded(r"\ud83d\ude00\n\\"), "\u{1f600}\n\\");
        for broken in [r"\u12", r"\ud83dx", r"a\"] {
            assert_eq!(json_decoded(broken), broken);
        }
        assert_eq!(
            html_decoded("Pa&amp;ss&quot;&#39;&#x3C;&#60;"),
            "Pa&ss\"'<<"
        );
        for broken in ["a & b", "&nope;", "&#xZZ;", "&", "&amp", "&é;"] {
            assert_eq!(html_decoded(broken), broken);
        }
        assert_eq!(percent_decoded("a%4", false), b"a%4");
        assert_eq!(percent_decoded("%é", false), "%é".as_bytes());
    }

    #[test]
    fn a_value_is_written_for_where_it_goes() {
        let json = Field::Json("t".into());
        let form = Field::Form("p".into());
        let cookie = Field::Cookie("s".into());
        let header = Field::Header("x".into());
        for (raw, field, slot, want) in [
            (r"a\/b\u003d", &json, Slot::Plain, "a/b="),
            (r"a\/b\u003d", &json, Slot::Json, r"a\/b\u003d"),
            (r"a\/b\u0026", &json, Slot::Percent, "a/b%26"),
            ("p%40ss%21w+d", &form, Slot::Json, "p@ss!w d"),
            ("p%40ss%21w+d", &form, Slot::Percent, "p%40ss%21w+d"),
            ("s%3Aab", &cookie, Slot::Plain, "s%3Aab"),
            ("s%3Aab", &cookie, Slot::Json, "s%3Aab"),
            ("s%3Aab", &cookie, Slot::Percent, "s%3Aab"),
            ("a\"b+c", &header, Slot::Json, "a\\\"b+c"),
            ("ab+c/=", &header, Slot::Percent, "ab%2Bc/="),
            // Not text once decoded: the captured bytes, unchanged.
            ("%ff%fe", &form, Slot::Plain, "%ff%fe"),
        ] {
            let got = rewrite(raw, Wire::of(field, raw), field, slot);
            assert_eq!(got, want, "{raw} as {field:?} into {slot:?}");
        }
    }
}
