// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Sequencer analysis. A token (a session id, a CSRF value) is pulled from
//! each of many responses, then the set is measured for how much it varies.
//! This module is pure: it extracts a token from one response and computes a
//! Shannon-entropy estimate over a set of tokens. The sending that gathers the
//! responses is done by the caller through the scope gate.

use std::collections::HashMap;

use regex::Regex;

/// Where in a response a token is found.
#[derive(Debug)]
pub enum Extractor {
    /// The value of a `Set-Cookie` cookie with this name.
    Cookie(String),
    /// The value of this response header.
    Header(String),
    /// The text between the first `after` and the next `before`.
    Delimited { after: String, before: String },
    /// Capture group `group` of this regex over the whole response text.
    Regex(Box<Regex>, usize),
}

fn header_lines(head: &[u8]) -> impl Iterator<Item = (&str, &str)> {
    head.split(|&b| b == b'\n').skip(1).filter_map(|line| {
        let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
        let (k, v) = line.split_once(':')?;
        Some((k.trim(), v.trim()))
    })
}

impl Extractor {
    /// Builds a regex extractor, compiling the pattern. The error is the
    /// pattern's compile message.
    pub fn regex(pattern: &str, group: usize) -> Result<Self, String> {
        let re = Regex::new(pattern).map_err(|e| e.to_string())?;
        Ok(Extractor::Regex(Box::new(re), group))
    }

    /// Pulls the token out of one response, if it is there.
    pub fn extract(&self, head: &[u8], body: &[u8]) -> Option<String> {
        match self {
            Extractor::Cookie(name) => header_lines(head)
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .find_map(|(_, v)| {
                    let (cookie, _) = v.split_once(';').unwrap_or((v, ""));
                    let (k, val) = cookie.split_once('=')?;
                    k.trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| val.trim().to_string())
                }),
            Extractor::Header(name) => header_lines(head)
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.to_string()),
            Extractor::Delimited { after, before } => {
                let text = String::from_utf8_lossy(body);
                let start = text.find(after)? + after.len();
                let rest = &text[start..];
                let end = if before.is_empty() {
                    rest.len()
                } else {
                    rest.find(before)?
                };
                Some(rest[..end].to_string())
            }
            Extractor::Regex(re, group) => {
                let text = String::from_utf8_lossy(body);
                let caps = re.captures(&text)?;
                caps.get(*group).map(|m| m.as_str().to_string())
            }
        }
    }
}

/// What the analysis found about a set of tokens.
#[derive(Debug, Clone, PartialEq)]
pub struct Analysis {
    pub count: usize,
    pub distinct: usize,
    pub min_len: usize,
    pub max_len: usize,
    pub charset_size: usize,
    /// Shannon entropy, in bits, at each character position (up to the
    /// shortest token's length).
    pub per_position_bits: Vec<f64>,
    /// The sum of the per-position bits: an estimate of the token's effective
    /// entropy. It treats positions as independent, so it is an upper bound
    /// on what the sample shows: a hash of a counter scores as high as a
    /// random token.
    pub total_bits: f64,
    /// The per-position sum with the Miller-Madow small-sample correction
    /// (each position gains `(k - 1) / (2 n ln 2)` bits for `k` values seen in
    /// `n` tokens, at most `log2` of the characters used). The plain sum reads
    /// low on a small sample; this is what a "too little variation" verdict is
    /// judged on, so a short random sample is not called predictable.
    pub corrected_bits: f64,
}

/// Measures the variation across a set of tokens. An empty set gives zeroes.
pub fn analyze(tokens: &[String]) -> Analysis {
    let count = tokens.len();
    let distinct = {
        let mut seen: Vec<&String> = tokens.iter().collect();
        seen.sort();
        seen.dedup();
        seen.len()
    };
    let lengths: Vec<usize> = tokens.iter().map(|t| t.chars().count()).collect();
    let min_len = lengths.iter().copied().min().unwrap_or(0);
    let max_len = lengths.iter().copied().max().unwrap_or(0);

    let mut charset = std::collections::BTreeSet::new();
    for t in tokens {
        charset.extend(t.chars());
    }
    let charset_size = charset.len();

    // Per-position Shannon entropy over the shared prefix length. Positions
    // beyond the shortest token are left out, so the estimate is conservative.
    let mut per_position_bits = Vec::with_capacity(min_len);
    let mut corrected_bits = 0.0;
    let ceiling = if charset_size > 1 {
        (charset_size as f64).log2()
    } else {
        0.0
    };
    if count > 1 {
        let columns: Vec<Vec<char>> = tokens.iter().map(|t| t.chars().collect()).collect();
        for pos in 0..min_len {
            let mut freq: HashMap<char, usize> = HashMap::new();
            for col in &columns {
                *freq.entry(col[pos]).or_insert(0) += 1;
            }
            let n = count as f64;
            let bits: f64 = freq
                .values()
                .map(|&c| {
                    let p = c as f64 / n;
                    -p * p.log2()
                })
                .sum();
            per_position_bits.push(bits);
            let seen = freq.len() as f64;
            let correction = (seen - 1.0) / (2.0 * n * std::f64::consts::LN_2);
            corrected_bits += (bits + correction).min(ceiling);
        }
    }
    let total_bits = per_position_bits.iter().sum();

    Analysis {
        count,
        distinct,
        min_len,
        max_len,
        charset_size,
        per_position_bits,
        total_bits,
        corrected_bits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_token_is_extracted_by_name() {
        let head = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc123; Path=/; HttpOnly\r\n\r\n";
        let got = Extractor::Cookie("sid".to_string()).extract(head, b"");
        assert_eq!(got.as_deref(), Some("abc123"));
    }

    #[test]
    fn header_token_is_extracted() {
        let head = b"HTTP/1.1 200 OK\r\nX-Token: zzz\r\n\r\n";
        assert_eq!(
            Extractor::Header("x-token".to_string())
                .extract(head, b"")
                .as_deref(),
            Some("zzz")
        );
    }

    #[test]
    fn delimited_token_is_extracted_from_the_body() {
        let body = b"<input name=csrf value=\"TOK-42\">";
        let got = Extractor::Delimited {
            after: "value=\"".to_string(),
            before: "\"".to_string(),
        }
        .extract(b"", body);
        assert_eq!(got.as_deref(), Some("TOK-42"));
    }

    #[test]
    fn regex_group_is_extracted() {
        let re = Regex::new(r#"token=([a-z0-9]+)"#).unwrap();
        let got = Extractor::Regex(Box::new(re), 1).extract(b"", b"...token=deadbeef...");
        assert_eq!(got.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn identical_tokens_have_no_entropy() {
        let a = analyze(&["aaaa".to_string(), "aaaa".to_string(), "aaaa".to_string()]);
        assert_eq!(a.count, 3);
        assert_eq!(a.distinct, 1);
        assert_eq!(a.total_bits, 0.0);
    }

    #[test]
    fn a_varying_position_carries_entropy() {
        // One position flips evenly between two symbols: 1 bit there.
        let tokens = vec!["xa".to_string(), "xb".to_string()];
        let a = analyze(&tokens);
        assert_eq!(a.min_len, 2);
        assert_eq!(a.per_position_bits[0], 0.0); // 'x' fixed
        assert!((a.per_position_bits[1] - 1.0).abs() < 1e-9); // a/b even
        assert!((a.total_bits - 1.0).abs() < 1e-9);
    }

    #[test]
    fn empty_set_is_all_zero() {
        let a = analyze(&[]);
        assert_eq!(a.count, 0);
        assert_eq!(a.total_bits, 0.0);
        assert!(a.per_position_bits.is_empty());
    }
}
