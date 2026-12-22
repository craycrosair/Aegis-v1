// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Secrets found by their shape rather than their name.

use std::sync::OnceLock;

use regex::{Captures, Regex};

use crate::{Field, Origin, Vault, keys, reference_spans};

/// A shape: the pattern, the capture group holding the secret (0 for the whole
/// match), and what to call it.
struct Shape {
    re: Regex,
    group: usize,
    kind: &'static str,
}

struct Shapes {
    tokens: Vec<Shape>,
    /// `name=value`, `name: value` and `"name": "value"` pairs.
    pair: Regex,
}

const TOKENS: &[(&str, usize, &str)] = &[
    (
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
        0,
        "private key",
    ),
    (
        r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?",
        0,
        "JSON Web Token",
    ),
    (
        r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})",
        1,
        "bearer token",
    ),
    (
        r"(?i)\bbasic\s+([A-Za-z0-9+/]{8,}={0,2})",
        1,
        "basic credentials",
    ),
    (
        r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b",
        0,
        "AWS access key",
    ),
    (r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", 0, "GitHub token"),
    (r"\bgithub_pat_[A-Za-z0-9_]{40,}\b", 0, "GitHub token"),
    (r"\bglpat-[A-Za-z0-9_-]{20,}\b", 0, "GitLab token"),
    (r"\bxox[abposr]-[A-Za-z0-9-]{10,}", 0, "Slack token"),
    (r"\bAIza[0-9A-Za-z_-]{35}\b", 0, "Google API key"),
    (r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b", 0, "Stripe key"),
    (r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}", 0, "API key"),
    (r"\bnpm_[A-Za-z0-9]{36}\b", 0, "npm token"),
    // `scheme://user:password@host`: the password.
    (
        r"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^/\s:@]{0,128}:([^@\s/]{1,256})@",
        1,
        "password in a URL",
    ),
];

/// Name, separator, then a quoted or bare value. The name is checked with
/// [`keys::is_secret_name`] when a match is found.
///
/// The separator stays on one line, so a YAML key with nothing after its
/// colon is not paired with the key on the next line. A value may be quoted,
/// quoted with escaped quotes (a pair inside a JSON string, such as a GraphQL
/// argument), or bare. A bare one may hold brackets: [`bare_end`] says where
/// it ends.
const PAIR: &str = r#"(["']?)([A-Za-z0-9_.\-\[\]$@]{1,80})(["']?)([ \t]*(?:=|:)[ \t]*)(\\"(?:[^"\\\r\n]|\\[^"\r\n])*(?:\\")?|"(?:[^"\\\r\n]|\\.)*"?|'[^'\r\n]*'?|[^\s&;,"'<>){}\[\]\\][^\s&;,"'<>\\]*)"#;

fn shapes() -> Option<&'static Shapes> {
    static SHAPES: OnceLock<Option<Shapes>> = OnceLock::new();
    SHAPES
        .get_or_init(|| {
            let mut tokens = Vec::with_capacity(TOKENS.len());
            for (pattern, group, kind) in TOKENS {
                tokens.push(Shape {
                    re: Regex::new(pattern).ok()?,
                    group: *group,
                    kind,
                });
            }
            Some(Shapes {
                tokens,
                pair: Regex::new(PAIR).ok()?,
            })
        })
        .as_ref()
}

/// Whether the patterns compiled. Tests assert it; callers fail closed when
/// it is false.
pub(crate) fn available() -> bool {
    shapes().is_some()
}

/// Replaces matches outside existing references. `pick` returns the byte
/// range inside the match to hide and the field, or `None` to keep it.
fn replace(
    text: &str,
    re: &Regex,
    mut pick: impl FnMut(&Captures<'_>) -> Option<(usize, usize, Field)>,
    origin: Option<&Origin>,
    vault: &mut Vault,
) -> String {
    let spans = reference_spans(text);
    let overlaps = |s: usize, e: usize| spans.iter().any(|&(a, b)| s < b && a < e);
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for caps in re.captures_iter(text) {
        let Some(m) = caps.get(0) else { continue };
        if overlaps(m.start(), m.end()) {
            continue;
        }
        let Some((start, end, field)) = pick(&caps) else {
            continue;
        };
        if start < last || end <= start {
            continue;
        }
        out.push_str(&text[last..start]);
        out.push_str(&vault.hide(&text[start..end], origin, field));
        last = end;
    }
    out.push_str(&text[last..]);
    out
}

/// Hides every recognisable token and every `secret_name = value` pair.
/// Without the patterns, the whole text is withheld.
pub(crate) fn scrub(text: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    let Some(shapes) = shapes() else {
        return crate::WITHHELD_UNAVAILABLE.to_owned();
    };
    let mut text = text.to_owned();
    for shape in &shapes.tokens {
        if !shape.re.is_match(&text) {
            continue;
        }
        text = replace(
            &text,
            &shape.re,
            |caps| {
                let m = caps.get(shape.group)?;
                Some((m.start(), m.end(), Field::Token(shape.kind)))
            },
            origin,
            vault,
        );
    }
    pairs(&text, &shapes.pair, origin, vault)
}

/// Where a bare value ends. A password may hold brackets (`Sup3r(Secret)99`),
/// so one is not an end by itself; a closing bracket that nothing in the value
/// opened belongs to the text around it when it comes last (`f(token=a)`) or,
/// after a colon, closes an object (`{token:a}`).
fn bare_end(value: &str, colon: bool) -> usize {
    let mut open: Vec<char> = Vec::new();
    // Where the closing brackets that end the value begin.
    let mut tail = None;
    for (at, c) in value.char_indices() {
        let opened = match c {
            '(' | '[' | '{' => {
                open.push(c);
                tail = None;
                continue;
            }
            ')' => '(',
            ']' => '[',
            '}' => '{',
            _ => {
                tail = None;
                continue;
            }
        };
        if open.last() == Some(&opened) {
            open.pop();
            continue;
        }
        if colon && c != ')' && at > 0 {
            return tail.unwrap_or(at);
        }
        tail = tail.or((at > 0).then_some(at));
    }
    tail.unwrap_or(value.len())
}

/// Hides the value of every `secret_name = value` pair. A pair whose name is
/// not secret does not hide what follows it: the search starts again at its
/// value, so `"body":"user=a&password=x"` still finds `password`.
fn pairs(text: &str, pair: &Regex, origin: Option<&Origin>, vault: &mut Vault) -> String {
    let spans = reference_spans(text);
    let overlaps = |s: usize, e: usize| spans.iter().any(|&(a, b)| s < b && a < e);
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut at = 0;
    while at < text.len() {
        let Some(caps) = pair.captures_at(text, at) else {
            break;
        };
        let (Some(whole), Some(name), Some(value)) = (caps.get(0), caps.get(2), caps.get(5)) else {
            break;
        };
        // Always move forward: to the end of a hidden value, or to the start
        // of a value that was not hidden.
        let next = |end: usize| end.max(whole.start() + 1);
        let open = caps.get(1).map_or("", |m| m.as_str());
        let close = caps.get(3).map_or("", |m| m.as_str());
        let secret = open == close && keys::is_secret_name(name.as_str());
        let bare = !value.as_str().starts_with(['"', '\'', '\\']);
        // A bare value ends where a hidden one begins.
        let limit = spans
            .iter()
            .map(|&(from, _)| from)
            .find(|&from| bare && from >= value.start() && from < value.end())
            .unwrap_or(value.end());
        // `name=` right before a reference is a pair already hidden
        // (`Cookie: sid={{secret:…}}`), not a value of its own.
        let hidden = limit == value.start()
            || (text[limit..].starts_with(crate::REFERENCE_START)
                && text[..limit].ends_with(['=', ':']));
        if !secret || overlaps(whole.start(), limit) || hidden {
            at = next(value.start());
            continue;
        }
        let raw = value.as_str();
        // A quoted value may be cut before its closing quote.
        let quote = if raw.starts_with("\\\"") {
            2
        } else {
            usize::from(raw.starts_with(['"', '\'']))
        };
        let closed = quote > 0 && raw.len() >= 2 * quote && raw.ends_with(&raw[..quote]);
        let start = value.start() + quote;
        let end = if bare {
            let colon = caps.get(4).is_some_and(|m| m.as_str().contains(':'));
            start + bare_end(&text[start..limit], colon)
        } else {
            value.end() - if closed { quote } else { 0 }
        };
        if start < last || end <= start {
            at = next(value.end());
            continue;
        }
        out.push_str(&text[last..start]);
        out.push_str(&vault.hide(
            &text[start..end],
            origin,
            Field::Text(name.as_str().to_owned()),
        ));
        last = end;
        at = next(if bare { end } else { value.end() });
    }
    out.push_str(&text[last..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrubbed(text: &str) -> String {
        scrub(text, None, &mut Vault::new())
    }

    #[test]
    fn patterns_compile() {
        assert!(available());
    }

    #[test]
    fn token_shapes_are_hidden() {
        // Synthetic values, assembled here so secret scanners do not flag the source.
        let jwt = &[
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiJhZG1pbiJ9",
            "c2lnbmF0dXJlLXZhbHVl",
        ]
        .join(".");
        for (text, secret) in [
            (format!("token {jwt} here"), jwt.to_owned()),
            (
                "Bearer abcdefgh12345678".to_owned(),
                "abcdefgh12345678".to_owned(),
            ),
            (
                "basic YWRtaW46aHVudGVyMg==".to_owned(),
                "YWRtaW46aHVudGVyMg==".to_owned(),
            ),
            (
                "key AKIAIOSFODNN7EXAMPLE".to_owned(),
                "AKIAIOSFODNN7EXAMPLE".to_owned(),
            ),
            (
                format!("ghp_{}", "a".repeat(36)),
                format!("ghp_{}", "a".repeat(36)),
            ),
            (
                "xoxb-1234567890-abcdef".to_owned(),
                "xoxb-1234567890-abcdef".to_owned(),
            ),
            (
                format!("AIza{}", "B".repeat(35)),
                format!("AIza{}", "B".repeat(35)),
            ),
            (
                format!("sk_live_{}", "c".repeat(24)),
                format!("sk_live_{}", "c".repeat(24)),
            ),
            (
                format!("sk-ant-{}", "d".repeat(30)),
                format!("sk-ant-{}", "d".repeat(30)),
            ),
            (
                "https://admin:hunter2pw@app.test/".to_owned(),
                "hunter2pw".to_owned(),
            ),
            (
                format!(
                    "-----BEGIN RSA {k} KEY-----\nMIIabc\n-----END RSA {k} KEY-----",
                    k = "PRIVATE"
                ),
                "MIIabc".to_owned(),
            ),
        ] {
            let out = scrubbed(&text);
            assert!(!out.contains(&secret), "{text} -> {out}");
            assert!(out.contains("{{secret:"), "{out}");
        }
    }

    #[test]
    fn a_bare_value_with_brackets_is_hidden_whole() {
        for value in [
            "Sup3r(Secret)99",
            "a[1]b{2}c",
            "x)y]z}w",
            "(Lead)ing",
            "open(ended",
        ] {
            let out = scrubbed(&format!("user=bob&password={value}&page=2"));
            assert!(out.contains("password={{secret:"), "{out}");
            assert!(out.ends_with("}}&page=2"), "{value}: {out}");
        }
        // Brackets of the text around a value stay.
        for (text, end) in [
            ("login(password=hunter2)", "}})"),
            ("[password=hunter2(x)]", "}}]"),
            (
                "{password:hunter2}function next(){}",
                "}}}function next(){}",
            ),
            ("f({a:{token:hunter2}})", "}}}})"),
        ] {
            let out = scrubbed(text);
            assert!(!out.contains("hunter2"), "{out}");
            assert!(out.ends_with(end), "{text}: {out}");
        }
        // A value before one that is already hidden is a value too.
        let mut vault = Vault::new();
        let known = vault.hide("abc", None, Field::Text("x".into()));
        let out = scrub(&format!("password=hunter2({known}"), None, &mut vault);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains(&known), "{out}");
    }

    #[test]
    fn secret_pairs_are_hidden_and_others_kept() {
        let out =
            scrubbed("user=admin pass=password123 \"api_key\": \"k-123\" token: 'abc' page=2");
        assert!(out.contains("user=admin"));
        assert!(out.contains("page=2"));
        for s in ["password123", "k-123", "'abc'"] {
            assert!(!out.contains(s), "{out}");
        }
        assert!(out.contains("\"api_key\": \"{{secret:"), "{out}");
    }

    #[test]
    fn a_hidden_cookie_is_not_hidden_twice() {
        let mut v = Vault::new();
        let once = crate::redact_message("GET / HTTP/1.1\r\nCookie: sid=s-1\r\n\r\n", None, &mut v);
        let twice = scrub(&once, None, &mut v);
        assert_eq!(once, twice);
        assert!(twice.contains("Cookie: sid={{secret:"), "{twice}");
    }

    #[test]
    fn references_are_not_hidden_again() {
        let mut v = Vault::new();
        let once = scrub("password=hunter2", None, &mut v);
        let twice = scrub(&once, None, &mut v);
        assert_eq!(once, twice);
        assert_eq!(v.len(), 1);
    }
}
