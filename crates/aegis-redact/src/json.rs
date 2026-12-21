// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! JSON bodies, redacted in place so the agent sees the document as it was
//! written (same order, same spacing). A value under a secret key is hidden,
//! and so is every value nested anywhere under one. A document this reader
//! cannot follow (cut, or not JSON) returns `None`, and the caller falls back
//! to pattern matching.

use crate::{Field, Origin, Vault, keys};

enum Frame {
    Object {
        inherited: bool,
        expect_key: bool,
        /// A key was read and its colon has not come yet.
        after_key: bool,
        key: String,
        key_secret: bool,
        /// A sibling such as `"name": "password"` says that this object's
        /// `value` is a secret (`[{"name":"password","value":"…"}]`).
        named: bool,
    },
    Array {
        inherited: bool,
        key: String,
    },
}

/// Keys that name a field in a name/value list.
const NAME_KEYS: &[&str] = &["name", "key", "field", "param", "parameter", "id"];
/// Keys that hold the named field's value.
const VALUE_KEYS: &[&str] = &["value", "val", "values"];

/// Decodes the escapes of a JSON string's contents, for matching key names
/// (`"p\u0061ss"` is `pass`). Invalid escapes are kept as written.
fn unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(decoded) => out.push(decoded),
                    None => out.push_str(&hex),
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

fn secret_here(stack: &[Frame]) -> Option<String> {
    match stack.last()? {
        Frame::Object {
            inherited,
            key,
            key_secret,
            ..
        } => (*inherited || *key_secret).then(|| key.clone()),
        Frame::Array { inherited, key } => inherited.then(|| key.clone()),
    }
}

/// A value may start here: at the top, in an array, or after a key's colon.
fn value_allowed(stack: &[Frame]) -> bool {
    match stack.last() {
        Some(Frame::Object {
            expect_key,
            after_key,
            ..
        }) => !*expect_key && !*after_key,
        _ => true,
    }
}

/// The end (exclusive) of the string starting at the quote at `start`.
fn string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            b'\n' | b'\r' => return None,
            _ => i += 1,
        }
    }
    None
}

/// Decodes a JSON string's contents as a value, with every escape.
fn unescape_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(decoded) => out.push(decoded),
                    None => {
                        out.push_str("\\u");
                        out.push_str(&hex);
                    }
                }
            }
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Writes text as the contents of a JSON string.
fn escape_value(text: &str) -> String {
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

/// A string value under an ordinary key that holds a document of its own
/// (JSON, a form, markup or `name: value` text), redacted one level deep.
/// `None` when nothing in it was hidden, so the original bytes are kept.
fn nested_string(raw: &str, origin: Option<&Origin>, vault: &mut Vault) -> Option<String> {
    if !raw.contains(['{', '=', ':', '<']) {
        return None;
    }
    let decoded = unescape_value(raw);
    let redacted = crate::message::embedded(&decoded, origin, vault);
    (redacted != decoded).then(|| escape_value(&redacted))
}

pub(crate) fn redact(text: &str, origin: Option<&Origin>, vault: &mut Vault) -> Option<String> {
    redact_at(text, origin, vault, true)
}

/// JSON with no look inside string values: the inner pass of
/// [`nested_string`], so nesting stops at one level.
pub(crate) fn redact_flat(
    text: &str,
    origin: Option<&Origin>,
    vault: &mut Vault,
) -> Option<String> {
    redact_at(text, origin, vault, false)
}

fn redact_at(
    text: &str,
    origin: Option<&Origin>,
    vault: &mut Vault,
    nested: bool,
) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut stack: Vec<Frame> = Vec::new();
    let mut seen_value = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                out.push(char::from(b));
                i += 1;
            }
            b':' => {
                match stack.last_mut() {
                    Some(Frame::Object { after_key, .. }) if *after_key => *after_key = false,
                    _ => return None,
                }
                out.push(':');
                i += 1;
            }
            b',' => {
                if let Some(Frame::Object {
                    expect_key,
                    key_secret,
                    ..
                }) = stack.last_mut()
                {
                    *expect_key = true;
                    *key_secret = false;
                } else if !matches!(stack.last(), Some(Frame::Array { .. })) {
                    return None;
                }
                out.push(',');
                i += 1;
            }
            b'{' | b'[' => {
                if !value_allowed(&stack) {
                    return None;
                }
                let key = secret_here(&stack);
                let inherited = key.is_some();
                let key = key.unwrap_or_default();
                stack.push(if b == b'{' {
                    Frame::Object {
                        inherited,
                        expect_key: true,
                        after_key: false,
                        key: key.clone(),
                        key_secret: false,
                        named: false,
                    }
                } else {
                    Frame::Array { inherited, key }
                });
                seen_value = true;
                out.push(char::from(b));
                i += 1;
            }
            b'}' | b']' => {
                match (stack.pop(), b) {
                    (Some(Frame::Object { .. }), b'}') | (Some(Frame::Array { .. }), b']') => {}
                    _ => return None,
                }
                out.push(char::from(b));
                i += 1;
            }
            b'"' => {
                let end = string_end(bytes, i)?;
                let raw = &text[i + 1..end - 1];
                let is_key = matches!(
                    stack.last(),
                    Some(Frame::Object {
                        expect_key: true,
                        ..
                    })
                );
                if is_key {
                    if let Some(Frame::Object {
                        expect_key,
                        after_key,
                        key,
                        key_secret,
                        inherited,
                        named,
                    }) = stack.last_mut()
                    {
                        *expect_key = false;
                        *after_key = true;
                        let name = unescape(raw);
                        *key_secret = keys::is_secret_name(&name)
                            || *named && VALUE_KEYS.contains(&name.to_ascii_lowercase().as_str());
                        if !*inherited {
                            *key = name;
                        }
                    }
                    out.push_str(&text[i..end]);
                } else if !value_allowed(&stack) {
                    return None;
                } else if let Some(key) = secret_here(&stack) {
                    out.push('"');
                    out.push_str(&vault.hide(raw, origin, Field::Json(key)));
                    out.push('"');
                } else if let Some(Frame::Object {
                    key,
                    named,
                    inherited: false,
                    ..
                }) = stack.last_mut()
                    && NAME_KEYS.contains(&key.to_ascii_lowercase().as_str())
                    && keys::is_secret_name(&unescape(raw))
                {
                    // `"name": "password"`: the sibling `value` is the secret.
                    *named = true;
                    out.push_str(&text[i..end]);
                } else if let Some(inner) =
                    nested.then(|| nested_string(raw, origin, vault)).flatten()
                {
                    out.push('"');
                    out.push_str(&inner);
                    out.push('"');
                } else {
                    out.push_str(&text[i..end]);
                }
                seen_value = true;
                i = end;
            }
            b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => {
                let end = bytes[i..]
                    .iter()
                    .position(|c| matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'))
                    .map_or(bytes.len(), |p| i + p);
                let literal = &text[i..end];
                let valid = matches!(literal, "true" | "false" | "null")
                    || literal.bytes().all(|c| {
                        c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E')
                    });
                if !valid || !value_allowed(&stack) {
                    return None;
                }
                match secret_here(&stack) {
                    Some(key) if !matches!(literal, "true" | "false" | "null") => {
                        out.push_str(&vault.hide(literal, origin, Field::Json(key)));
                    }
                    _ => out.push_str(literal),
                }
                seen_value = true;
                i = end;
            }
            _ => return None,
        }
    }
    (stack.is_empty() && seen_value).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> Option<String> {
        redact(text, None, &mut Vault::new())
    }

    #[test]
    fn secret_keys_are_hidden_at_any_depth() {
        let text = r#"{"user":"admin","password":"hunter2","nested":{"deep":[{"api_key":"k-1","n":1}]},"pin":1234}"#;
        let out = run(text).unwrap();
        assert!(out.contains(r#""user":"admin""#));
        assert!(out.contains(r#""n":1"#));
        for s in ["hunter2", "k-1", "1234"] {
            assert!(!out.contains(s), "{out}");
        }
        assert!(out.starts_with(r#"{"user":"admin","password":"{{secret:"#));
    }

    #[test]
    fn everything_under_a_secret_key_is_hidden() {
        let out = run(r#"{"credentials": {"username": "bob", "list": ["a1", 2, true]}}"#).unwrap();
        for s in ["bob", "a1", ": 2"] {
            assert!(!out.contains(s), "{out}");
        }
        assert!(out.contains("true"));
    }

    #[test]
    fn escaped_key_names_are_recognised() {
        let out = run(r#"{"p\u0061ssword": "hunter2"}"#).unwrap();
        assert!(!out.contains("hunter2"), "{out}");
    }

    #[test]
    fn layout_is_kept() {
        let text = "{\n  \"a\": 1,\n  \"token\": \"x\"\n}";
        let out = run(text).unwrap();
        assert!(out.starts_with("{\n  \"a\": 1,\n  \"token\": \"{{secret:"));
        assert!(out.ends_with("\"\n}"));
    }

    #[test]
    fn documents_inside_string_values_are_redacted_once() {
        let out =
            run(r#"{"data":"{\"password\":\"n-1\",\"a\":1}","body":"user=a&pw=n-2","x":"plain"}"#)
                .unwrap();
        for s in ["n-1", "n-2"] {
            assert!(!out.contains(s), "{out}");
        }
        assert!(out.contains(r#""x":"plain""#));
        assert!(out.contains(r#"user=a&pw={{secret:"#), "{out}");
    }

    #[test]
    fn name_value_lists_hide_the_named_value() {
        let out =
            run(r#"[{"name":"user","value":"bob"},{"name":"password","value":"n-3"}]"#).unwrap();
        assert!(out.contains(r#""value":"bob""#), "{out}");
        assert!(!out.contains("n-3"), "{out}");
    }

    #[test]
    fn what_is_not_json_falls_back() {
        for text in ["{\"a\": ", "not json", "{\"a\" 1}", "[1, 2", "{}}", ""] {
            assert!(run(text).is_none(), "{text}");
        }
        assert!(run("[1, 2]").is_some());
    }
}
