// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Intruder's plan: payload positions in a request, payload sets, the four
//! attack types, payload processing, and what grep looks for in responses.
//!
//! Nothing here opens a socket. The engine asks a [`Plan`] for request `n` and
//! sends it through Repeater's path, so every request passes the scope gate
//! and is recorded in history. Any request can be built from its number, so an
//! attack holds no more in memory than the payload lists the operator gave.
//!
//! Positions are marked in the request with `§`: `id=§1§` makes `1` the
//! position's default value, kept in every request that does not test it.

use std::fmt;

use regex::{Regex, RegexBuilder};
use sha2::{Digest, Sha256};

/// Marks the start and end of a payload position.
pub const MARKER: char = '§';
pub const MAX_POSITIONS: usize = 50;
/// Requests in one attack, so results fit in memory and an attack ends.
pub const MAX_ATTACK_REQUESTS: u64 = 100_000;
pub const MAX_LIST_ITEMS: usize = 100_000;
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
pub const MAX_RULES_PER_SET: usize = 20;
pub const MAX_GREP_TERMS: usize = 20;
pub const MAX_GREP_TERM_BYTES: usize = 1024;
/// Characters of an extracted value kept for the results table.
pub const MAX_EXTRACT_CHARS: usize = 200;
const MAX_REGEX_SIZE: usize = 1 << 20;

/// Why an attack cannot run as configured. Nothing was sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PlanError(pub String);

fn fail<T>(reason: impl Into<String>) -> Result<T, PlanError> {
    Err(PlanError(reason.into()))
}

/// How payloads are placed in the positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttackType {
    /// One set; each position in turn gets each payload, the others at default.
    Sniper,
    /// One set; every position gets the same payload.
    BatteringRam,
    /// One set per position, used in step; stops at the shortest set.
    Pitchfork,
    /// One set per position; every combination, the first set changing fastest.
    ClusterBomb,
}

/// Where a set's payloads come from.
#[derive(Clone, PartialEq, Eq)]
pub enum Source {
    List(Vec<String>),
    /// `from` to `to` inclusive, by `step` (which may be negative), optionally
    /// hex and zero-padded to at least `min_digits`.
    Numbers {
        from: i64,
        to: i64,
        step: i64,
        hex: bool,
        min_digits: u8,
    },
    /// The empty payload `count` times, to repeat the base request.
    Null(u64),
}

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::List(items) => f.debug_tuple("List").field(&items.len()).finish(),
            Self::Numbers { from, to, step, .. } => f
                .debug_struct("Numbers")
                .field("from", from)
                .field("to", to)
                .field("step", step)
                .finish_non_exhaustive(),
            Self::Null(n) => f.debug_tuple("Null").field(n).finish(),
        }
    }
}

/// A request text split at its positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// Text around the positions: one more than there are positions.
    literals: Vec<String>,
    defaults: Vec<String>,
}

impl Template {
    pub fn parse(text: &str) -> Result<Self, PlanError> {
        let pieces: Vec<&str> = text.split(MARKER).collect();
        if pieces.len().is_multiple_of(2) {
            return fail(format!(
                "the request has an odd number of {MARKER} marks: each position needs one on each side"
            ));
        }
        let positions = pieces.len() / 2;
        if positions == 0 {
            return fail(format!(
                "mark at least one payload position with {MARKER} on each side"
            ));
        }
        if positions > MAX_POSITIONS {
            return fail(format!("at most {MAX_POSITIONS} payload positions"));
        }
        let mut literals = Vec::with_capacity(positions + 1);
        let mut defaults = Vec::with_capacity(positions);
        for (i, piece) in pieces.iter().enumerate() {
            if i % 2 == 0 {
                literals.push((*piece).to_owned());
            } else {
                defaults.push((*piece).to_owned());
            }
        }
        Ok(Self { literals, defaults })
    }

    #[must_use]
    pub fn positions(&self) -> usize {
        self.defaults.len()
    }

    fn fill(&self, values: &[String]) -> String {
        let mut out = String::new();
        for (i, literal) in self.literals.iter().enumerate() {
            out.push_str(literal);
            if let Some(value) = values.get(i) {
                out.push_str(value);
            }
        }
        out
    }
}

/// One payload processing step, applied in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Prefix(String),
    Suffix(String),
    /// A regular expression; `$1` in the replacement is its first group.
    Replace {
        pattern: String,
        replacement: String,
    },
    UrlEncodeAll,
    UrlDecode,
    Base64Encode,
    Base64Decode,
    HtmlEncode,
    Lowercase,
    Uppercase,
    Sha256Hex,
    Reverse,
}

/// A payload set as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetSpec {
    pub source: Source,
    pub rules: Vec<Rule>,
    /// URL-encode the characters Burp encodes by default in the final payload.
    pub url_encode: bool,
}

enum CompiledRule {
    Plain(Rule),
    Replace(Regex, String),
}

struct Set {
    source: Source,
    rules: Vec<CompiledRule>,
    url_encode: bool,
    len: u64,
}

fn source_len(source: &Source) -> Result<u64, PlanError> {
    match source {
        Source::List(items) => {
            if items.is_empty() {
                return fail("a payload list is empty");
            }
            if items.len() > MAX_LIST_ITEMS {
                return fail(format!(
                    "a payload list holds at most {MAX_LIST_ITEMS} items"
                ));
            }
            if items.iter().any(|p| p.len() > MAX_PAYLOAD_BYTES) {
                return fail(format!("a payload is over {MAX_PAYLOAD_BYTES} bytes"));
            }
            Ok(items.len() as u64)
        }
        Source::Numbers {
            from,
            to,
            step,
            min_digits,
            ..
        } => {
            if *step == 0 {
                return fail("the number step cannot be 0");
            }
            if (to - from).signum() * step.signum() < 0 {
                return fail("the step goes away from the last number");
            }
            if *min_digits > 20 {
                return fail("at most 20 digits");
            }
            let count = (i128::from(*to) - i128::from(*from)) / i128::from(*step) + 1;
            u64::try_from(count).or_else(|_| fail("too many numbers"))
        }
        Source::Null(count) => {
            if *count == 0 {
                return fail("null payloads need a count of at least 1");
            }
            Ok(*count)
        }
    }
}

fn source_get(source: &Source, i: u64) -> String {
    match source {
        Source::List(items) => usize::try_from(i)
            .ok()
            .and_then(|i| items.get(i))
            .cloned()
            .unwrap_or_default(),
        Source::Numbers {
            from,
            step,
            hex,
            min_digits,
            ..
        } => {
            let value = i128::from(*from) + i128::from(*step) * i128::from(i);
            let width = usize::from(*min_digits);
            let digits = if *hex {
                format!("{:0width$x}", value.unsigned_abs())
            } else {
                format!("{:0width$}", value.unsigned_abs())
            };
            if value < 0 {
                format!("-{digits}")
            } else {
                digits
            }
        }
        Source::Null(_) => String::new(),
    }
}

fn compile_rules(rules: &[Rule]) -> Result<Vec<CompiledRule>, PlanError> {
    if rules.len() > MAX_RULES_PER_SET {
        return fail(format!(
            "at most {MAX_RULES_PER_SET} processing rules per set"
        ));
    }
    rules
        .iter()
        .map(|rule| match rule {
            Rule::Replace {
                pattern,
                replacement,
            } => {
                if pattern.is_empty() {
                    return fail("a match-and-replace processing rule needs a pattern");
                }
                RegexBuilder::new(pattern)
                    .size_limit(MAX_REGEX_SIZE)
                    .build()
                    .map(|re| CompiledRule::Replace(re, replacement.clone()))
                    .map_err(|e| PlanError(format!("a processing pattern is not valid: {e}")))
            }
            Rule::Prefix(t) | Rule::Suffix(t) if t.len() > MAX_PAYLOAD_BYTES => fail(format!(
                "a prefix or suffix is over {MAX_PAYLOAD_BYTES} bytes"
            )),
            other => Ok(CompiledRule::Plain(other.clone())),
        })
        .collect()
}

const URL_SPECIAL: &str = "/\\=<>?+&*;:\"{}|^`# ";

fn percent(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(char::from(HEX[usize::from(byte >> 4)]));
    out.push(char::from(HEX[usize::from(byte & 15)]));
}

/// Encodes the characters Burp encodes by default, and anything that is not
/// printable ASCII.
fn url_encode_special(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if b.is_ascii_graphic() && !URL_SPECIAL.as_bytes().contains(&b) && b != b'%' {
            out.push(char::from(b));
        } else {
            percent(&mut out, b);
        }
    }
    out
}

fn url_encode_all(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for &b in text.as_bytes() {
        percent(&mut out, b);
    }
    out
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let hex = |b: u8| char::from(b).to_digit(16);
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(u8::try_from(h * 16 + l).unwrap_or(b'?'));
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for k in 0..4 {
            if k <= chunk.len() {
                out.push(char::from(B64[((n >> (18 - 6 * k)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes standard or URL-safe base64, padded or not; `None` when not base64.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        }))
    };
    let clean: Vec<u8> = text
        .trim()
        .trim_end_matches('=')
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks(4) {
        let mut n = 0u32;
        for (k, &c) in chunk.iter().enumerate() {
            n |= value(c)? << (18 - 6 * k);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

fn html_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn process(rules: &[CompiledRule], payload: String) -> String {
    rules.iter().fold(payload, |p, rule| match rule {
        CompiledRule::Replace(re, with) => re.replace_all(&p, with.as_str()).into_owned(),
        CompiledRule::Plain(rule) => match rule {
            Rule::Prefix(t) => format!("{t}{p}"),
            Rule::Suffix(t) => format!("{p}{t}"),
            Rule::UrlEncodeAll => url_encode_all(&p),
            Rule::UrlDecode => url_decode(&p),
            Rule::Base64Encode => base64_encode(p.as_bytes()),
            Rule::Base64Decode => {
                base64_decode(&p).map_or(p, |b| String::from_utf8_lossy(&b).into_owned())
            }
            Rule::HtmlEncode => html_encode(&p),
            Rule::Lowercase => p.to_lowercase(),
            Rule::Uppercase => p.to_uppercase(),
            Rule::Sha256Hex => Sha256::digest(p.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            Rule::Reverse => p.chars().rev().collect(),
            Rule::Replace { .. } => p,
        },
    })
}

/// One request of an attack.
#[derive(Clone, PartialEq, Eq)]
pub struct Generated {
    pub request: String,
    /// The payloads as listed, one per set used.
    pub payloads: Vec<String>,
    /// The payloads as placed, after processing and before URL encoding; grep
    /// looks for these when asked.
    pub placed: Vec<String>,
    /// For Sniper: the position (from 1) this request tests.
    pub position: Option<u32>,
}

impl fmt::Debug for Generated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generated")
            .field("request_bytes", &self.request.len())
            .field("payloads", &self.payloads.len())
            .field("position", &self.position)
            .finish()
    }
}

/// A checked attack: every request it will send can be built from its number.
pub struct Plan {
    template: Template,
    attack: AttackType,
    sets: Vec<Set>,
    total: u64,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("positions", &self.template.positions())
            .field("attack", &self.attack)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}

impl Plan {
    /// Checks the attack and counts its requests.
    pub fn new(template: &str, attack: AttackType, sets: &[SetSpec]) -> Result<Self, PlanError> {
        let template = Template::parse(template)?;
        let positions = template.positions();
        let wanted = match attack {
            AttackType::Sniper | AttackType::BatteringRam => 1,
            AttackType::Pitchfork | AttackType::ClusterBomb => positions,
        };
        if sets.len() != wanted {
            return fail(match attack {
                AttackType::Sniper | AttackType::BatteringRam => {
                    "this attack type uses one payload set".to_owned()
                }
                _ => format!(
                    "this attack type needs one payload set per position: {positions} positions, {} sets",
                    sets.len()
                ),
            });
        }
        let mut compiled = Vec::with_capacity(sets.len());
        for spec in sets {
            compiled.push(Set {
                len: source_len(&spec.source)?,
                rules: compile_rules(&spec.rules)?,
                source: spec.source.clone(),
                url_encode: spec.url_encode,
            });
        }
        let lens = compiled.iter().map(|s| s.len);
        let total = match attack {
            AttackType::Sniper => compiled[0].len.checked_mul(positions as u64),
            AttackType::BatteringRam => Some(compiled[0].len),
            AttackType::Pitchfork => lens.min(),
            AttackType::ClusterBomb => compiled
                .iter()
                .map(|s| s.len)
                .try_fold(1u64, u64::checked_mul),
        };
        let total = match total {
            Some(t) if t <= MAX_ATTACK_REQUESTS => t,
            _ => {
                return fail(format!(
                    "the attack would send over {MAX_ATTACK_REQUESTS} requests"
                ));
            }
        };
        Ok(Self {
            template,
            attack,
            sets: compiled,
            total,
        })
    }

    #[must_use]
    pub fn total(&self) -> u64 {
        self.total
    }

    #[must_use]
    pub fn positions(&self) -> usize {
        self.template.positions()
    }

    fn payload(&self, set: usize, i: u64) -> (String, String, String) {
        let s = &self.sets[set];
        let listed = source_get(&s.source, i);
        let placed = process(&s.rules, listed.clone());
        let injected = if s.url_encode {
            url_encode_special(&placed)
        } else {
            placed.clone()
        };
        (listed, placed, injected)
    }

    /// Request `n`, from 0. `None` past the end.
    #[must_use]
    pub fn request(&self, n: u64) -> Option<Generated> {
        if n >= self.total {
            return None;
        }
        let positions = self.template.positions();
        let mut values = self.template.defaults.clone();
        let mut payloads = Vec::new();
        let mut placed = Vec::new();
        let mut position = None;
        match self.attack {
            AttackType::Sniper => {
                let len = self.sets[0].len;
                let at = usize::try_from(n / len).ok()?;
                let (l, p, inj) = self.payload(0, n % len);
                values[at] = inj;
                payloads.push(l);
                placed.push(p);
                position = u32::try_from(at + 1).ok();
            }
            AttackType::BatteringRam => {
                let (l, p, inj) = self.payload(0, n);
                values = vec![inj; positions];
                payloads.push(l);
                placed.push(p);
            }
            AttackType::Pitchfork => {
                for (k, value) in values.iter_mut().enumerate() {
                    let (l, p, inj) = self.payload(k, n);
                    *value = inj;
                    payloads.push(l);
                    placed.push(p);
                }
            }
            AttackType::ClusterBomb => {
                let mut rest = n;
                for (k, value) in values.iter_mut().enumerate().take(positions) {
                    let len = self.sets[k].len;
                    let (l, p, inj) = self.payload(k, rest % len);
                    rest /= len;
                    *value = inj;
                    payloads.push(l);
                    placed.push(p);
                }
            }
        }
        Some(Generated {
            request: self.template.fill(&values),
            payloads,
            placed,
            position,
        })
    }
}

/// What grep looks for in each response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrepSpec {
    /// Literal terms; each gives a yes or no column.
    pub matches: Vec<String>,
    pub match_case: bool,
    /// Regular expressions; each gives a column with its first group, or the
    /// whole match when it has no group.
    pub extracts: Vec<String>,
    /// Whether the response contains the payload as placed.
    pub payloads: bool,
}

/// Compiled grep settings.
pub struct Grep {
    matches: Vec<String>,
    match_case: bool,
    extracts: Vec<Regex>,
    payloads: bool,
}

impl fmt::Debug for Grep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grep")
            .field("matches", &self.matches.len())
            .field("extracts", &self.extracts.len())
            .field("payloads", &self.payloads)
            .finish_non_exhaustive()
    }
}

/// What grep found in one response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    pub matches: Vec<bool>,
    pub extracts: Vec<Option<String>>,
    /// Some placed payload appears in the response.
    pub reflected: bool,
}

impl Grep {
    pub fn new(spec: &GrepSpec) -> Result<Self, PlanError> {
        if spec.matches.len() > MAX_GREP_TERMS || spec.extracts.len() > MAX_GREP_TERMS {
            return fail(format!("at most {MAX_GREP_TERMS} grep terms of each kind"));
        }
        if spec
            .matches
            .iter()
            .chain(&spec.extracts)
            .any(|t| t.is_empty() || t.len() > MAX_GREP_TERM_BYTES)
        {
            return fail(format!(
                "a grep term must hold 1 to {MAX_GREP_TERM_BYTES} bytes"
            ));
        }
        let extracts = spec
            .extracts
            .iter()
            .map(|p| {
                RegexBuilder::new(p)
                    .size_limit(MAX_REGEX_SIZE)
                    .build()
                    .map_err(|e| PlanError(format!("a grep extract pattern is not valid: {e}")))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            matches: if spec.match_case {
                spec.matches.clone()
            } else {
                spec.matches.iter().map(|m| m.to_lowercase()).collect()
            },
            match_case: spec.match_case,
            extracts,
            payloads: spec.payloads,
        })
    }

    /// Looks in a response given as text (head, blank line, decoded body).
    #[must_use]
    pub fn scan(&self, response: &str, placed: &[String]) -> Found {
        let folded =
            (!self.match_case && !self.matches.is_empty()).then(|| response.to_lowercase());
        let haystack = folded.as_deref().unwrap_or(response);
        let matches = self
            .matches
            .iter()
            .map(|m| haystack.contains(m.as_str()))
            .collect();
        let extracts = self
            .extracts
            .iter()
            .map(|re| {
                re.captures(response).map(|c| {
                    let m = c.get(1).or_else(|| c.get(0)).map_or("", |m| m.as_str());
                    m.chars().take(MAX_EXTRACT_CHARS).collect()
                })
            })
            .collect();
        let reflected = self.payloads
            && placed
                .iter()
                .any(|p| !p.is_empty() && response.contains(p.as_str()));
        Found {
            matches,
            extracts,
            reflected,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    fn list(items: &[&str]) -> SetSpec {
        SetSpec {
            source: Source::List(items.iter().map(|s| (*s).to_owned()).collect()),
            rules: Vec::new(),
            url_encode: false,
        }
    }

    fn all(plan: &Plan) -> Vec<String> {
        (0..plan.total())
            .map(|n| plan.request(n).unwrap().request)
            .collect()
    }

    #[test]
    fn the_four_attack_types_place_payloads_as_burp_does() {
        let t = "a=§x§&b=§y§";
        let sniper = Plan::new(t, AttackType::Sniper, &[list(&["1", "2"])]).unwrap();
        assert_eq!(all(&sniper), ["a=1&b=y", "a=2&b=y", "a=x&b=1", "a=x&b=2"]);
        assert_eq!(sniper.request(2).unwrap().position, Some(2));
        assert!(sniper.request(4).is_none());

        let ram = Plan::new(t, AttackType::BatteringRam, &[list(&["1", "2"])]).unwrap();
        assert_eq!(all(&ram), ["a=1&b=1", "a=2&b=2"]);

        let fork = Plan::new(
            t,
            AttackType::Pitchfork,
            &[list(&["1", "2", "3"]), list(&["p", "q"])],
        )
        .unwrap();
        assert_eq!(all(&fork), ["a=1&b=p", "a=2&b=q"]);
        assert_eq!(fork.request(1).unwrap().payloads, ["2", "q"]);

        let bomb = Plan::new(
            t,
            AttackType::ClusterBomb,
            &[list(&["1", "2"]), list(&["p", "q"])],
        )
        .unwrap();
        assert_eq!(all(&bomb), ["a=1&b=p", "a=2&b=p", "a=1&b=q", "a=2&b=q"]);
    }

    #[test]
    fn bad_plans_are_refused_with_a_reason() {
        let bad = |t: &str, a: AttackType, s: &[SetSpec]| Plan::new(t, a, s).unwrap_err().0;
        assert!(bad("a=§x", AttackType::Sniper, &[list(&["1"])]).contains("odd number"));
        assert!(bad("a=x", AttackType::Sniper, &[list(&["1"])]).contains("at least one"));
        assert!(bad("§a§§b§", AttackType::Pitchfork, &[list(&["1"])]).contains("per position"));
        assert!(bad("§a§", AttackType::Sniper, &[list(&[])]).contains("empty"));
        let huge = SetSpec {
            source: Source::Numbers {
                from: 0,
                to: 1_000_000,
                step: 1,
                hex: false,
                min_digits: 0,
            },
            rules: Vec::new(),
            url_encode: false,
        };
        assert!(bad("§a§", AttackType::Sniper, &[huge]).contains("over 100000"));
    }

    #[test]
    fn number_and_null_sources() {
        let numbers = SetSpec {
            source: Source::Numbers {
                from: 8,
                to: 12,
                step: 2,
                hex: true,
                min_digits: 2,
            },
            rules: vec![Rule::Prefix("id-".into()), Rule::Uppercase],
            url_encode: false,
        };
        let plan = Plan::new("§x§", AttackType::Sniper, &[numbers]).unwrap();
        assert_eq!(all(&plan), ["ID-08", "ID-0A", "ID-0C"]);
        assert_eq!(plan.request(1).unwrap().payloads, ["0a"]);

        let down = SetSpec {
            source: Source::Numbers {
                from: 1,
                to: -1,
                step: -1,
                hex: false,
                min_digits: 0,
            },
            rules: Vec::new(),
            url_encode: false,
        };
        assert_eq!(
            all(&Plan::new("§x§", AttackType::Sniper, &[down]).unwrap()),
            ["1", "0", "-1"]
        );

        let null = SetSpec {
            source: Source::Null(3),
            rules: Vec::new(),
            url_encode: false,
        };
        assert_eq!(
            all(&Plan::new("x=§1§", AttackType::Sniper, &[null]).unwrap()),
            ["x=", "x=", "x="]
        );
    }

    #[test]
    fn processing_and_url_encoding() {
        let encoded = SetSpec {
            source: Source::List(vec!["<a b>".into()]),
            rules: vec![
                Rule::Replace {
                    pattern: "a (b)".into(),
                    replacement: "$1".into(),
                },
                Rule::Suffix("&".into()),
            ],
            url_encode: true,
        };
        let plan = Plan::new("q=§x§", AttackType::Sniper, &[encoded]).unwrap();
        let g = plan.request(0).unwrap();
        assert_eq!(g.request, "q=%3Cb%3E%26");
        assert_eq!(g.placed, ["<b>&"]);

        let rules = |r: Vec<Rule>, p: &str| process(&compile_rules(&r).unwrap(), p.to_owned());
        assert_eq!(rules(vec![Rule::Base64Encode], "admin:pw"), "YWRtaW46cHc=");
        assert_eq!(rules(vec![Rule::Base64Decode], "YWRtaW46cHc"), "admin:pw");
        assert_eq!(
            rules(vec![Rule::Base64Encode, Rule::Base64Decode], "ab"),
            "ab"
        );
        assert_eq!(rules(vec![Rule::UrlEncodeAll], "a/"), "%61%2F");
        assert_eq!(rules(vec![Rule::UrlDecode], "a%2Fb+c%zz"), "a/b c%zz");
        assert_eq!(
            rules(vec![Rule::HtmlEncode], "<'&\">"),
            "&lt;&#x27;&amp;&quot;&gt;"
        );
        assert_eq!(rules(vec![Rule::Reverse], "abc"), "cba");
        assert_eq!(
            rules(vec![Rule::Sha256Hex], "abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn grep_matches_extracts_and_finds_reflected_payloads() {
        let grep = Grep::new(&GrepSpec {
            matches: vec!["Welcome".into(), "error".into()],
            match_case: false,
            extracts: vec!["token=([a-z0-9]+)".into(), "HTTP/1.1 \\d+".into()],
            payloads: true,
        })
        .unwrap();
        let found = grep.scan(
            "HTTP/1.1 200 OK\r\n\r\nWELCOME back, token=abc123; you sent <x>",
            &["<x>".to_owned()],
        );
        assert_eq!(found.matches, [true, false]);
        assert_eq!(
            found.extracts,
            [Some("abc123".to_owned()), Some("HTTP/1.1 200".to_owned())]
        );
        assert!(found.reflected);
        assert!(
            Grep::new(&GrepSpec {
                extracts: vec!["(".into()],
                ..GrepSpec::default()
            })
            .is_err()
        );
    }
}
