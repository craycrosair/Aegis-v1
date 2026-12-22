// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Match and replace: rules that change requests and responses as they pass
//! through the proxy, before Intercept shows them.
//!
//! Rules work on the text form of a message (its head exactly, then the body
//! without transfer coding). A head rule is tried on each line of the head;
//! a line it empties is removed, and a rule with an empty pattern adds its
//! replacement as a new line. A body rule is tried on the whole body as
//! received, so a compressed body does not match. The connection's
//! destination never changes: a rewritten Host that names another host is
//! refused when the message is checked, and the original is forwarded.

use std::fmt;

use regex::bytes::{Regex, RegexBuilder};

use crate::intercept::Direction;

pub const MAX_RULES: usize = 100;
pub const MAX_PATTERN_BYTES: usize = 4096;
pub const MAX_REPLACEMENT_BYTES: usize = 16 * 1024;
/// Compiled size bound per pattern, so a rule cannot make the proxy slow.
const MAX_COMPILED_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteTarget {
    RequestHead,
    RequestBody,
    ResponseHead,
    ResponseBody,
}

impl RewriteTarget {
    fn direction(self) -> Direction {
        match self {
            Self::RequestHead | Self::RequestBody => Direction::Request,
            Self::ResponseHead | Self::ResponseBody => Direction::Response,
        }
    }

    fn is_head(self) -> bool {
        matches!(self, Self::RequestHead | Self::ResponseHead)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RewriteRule {
    pub enabled: bool,
    pub target: RewriteTarget,
    /// The pattern is a regular expression; otherwise it is matched literally.
    pub regex: bool,
    pub pattern: String,
    /// With `regex`, `$1` and `${name}` refer to capture groups.
    pub replacement: String,
}

impl fmt::Debug for RewriteRule {
    // Patterns and replacements can hold tokens; keep them out of logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RewriteRule")
            .field("enabled", &self.enabled)
            .field("target", &self.target)
            .field("regex", &self.regex)
            .field("pattern_bytes", &self.pattern.len())
            .field("replacement_bytes", &self.replacement.len())
            .finish()
    }
}

struct Compiled {
    target: RewriteTarget,
    /// None for an empty head pattern, which adds a line.
    regex: Option<Regex>,
    replacement: Vec<u8>,
}

/// A checked, compiled rule set.
#[derive(Default)]
pub struct Rewriter {
    rules: Vec<Compiled>,
}

impl fmt::Debug for Rewriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rewriter")
            .field("rules", &self.rules.len())
            .finish()
    }
}

/// Why a rule set cannot be used: the rule's position (from 1) and the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("rule {position}: {reason}")]
pub struct RuleError {
    pub position: usize,
    pub reason: String,
}

impl Rewriter {
    /// Checks and compiles the rules. Disabled rules are checked too, so a
    /// rule can be switched on later without surprises.
    pub fn new(rules: &[RewriteRule]) -> Result<Self, RuleError> {
        if rules.len() > MAX_RULES {
            return Err(RuleError {
                position: MAX_RULES + 1,
                reason: format!("at most {MAX_RULES} rules"),
            });
        }
        let mut compiled = Vec::new();
        for (i, rule) in rules.iter().enumerate() {
            let fail = |reason: String| RuleError {
                position: i + 1,
                reason,
            };
            if rule.pattern.len() > MAX_PATTERN_BYTES {
                return Err(fail(format!(
                    "the pattern is over {MAX_PATTERN_BYTES} bytes"
                )));
            }
            if rule.replacement.len() > MAX_REPLACEMENT_BYTES {
                return Err(fail(format!(
                    "the replacement is over {} KiB",
                    MAX_REPLACEMENT_BYTES / 1024
                )));
            }
            if rule.target.is_head() && rule.replacement.contains(['\r', '\n', '\0']) {
                return Err(fail(
                    "a head replacement cannot hold line breaks; add one rule per line".to_owned(),
                ));
            }
            if rule.pattern.is_empty() && !rule.target.is_head() {
                return Err(fail("a body rule needs a pattern".to_owned()));
            }
            if rule.pattern.is_empty() && rule.replacement.trim().is_empty() {
                return Err(fail(
                    "a rule with no pattern adds its replacement as a line, so give one".to_owned(),
                ));
            }
            let regex = if rule.pattern.is_empty() {
                None
            } else {
                let source = if rule.regex {
                    rule.pattern.clone()
                } else {
                    regex::escape(&rule.pattern)
                };
                Some(
                    RegexBuilder::new(&source)
                        .size_limit(MAX_COMPILED_BYTES)
                        .dfa_size_limit(MAX_COMPILED_BYTES)
                        .build()
                        .map_err(|e| fail(format!("the pattern is not valid: {e}")))?,
                )
            };
            if rule.enabled {
                compiled.push(Compiled {
                    target: rule.target,
                    regex,
                    // A literal rule replaces with the text as written.
                    replacement: if rule.regex {
                        rule.replacement.clone().into_bytes()
                    } else {
                        rule.replacement.replace('$', "$$").into_bytes()
                    },
                });
            }
        }
        Ok(Self { rules: compiled })
    }

    /// True when any enabled rule changes messages going this way.
    pub fn applies_to(&self, direction: Direction) -> bool {
        self.rules.iter().any(|r| r.target.direction() == direction)
    }

    /// True when a rule changes the bodies of messages going this way, which
    /// then have to be read whole.
    pub fn changes_bodies(&self, direction: Direction) -> bool {
        self.rules
            .iter()
            .any(|r| r.target.direction() == direction && !r.target.is_head())
    }

    /// The message text with every rule for this direction applied in order,
    /// or None when nothing changed.
    pub fn apply(&self, direction: Direction, text: &[u8]) -> Option<Vec<u8>> {
        self.apply_where(text, |target| target.direction() == direction)
    }

    /// [`Self::apply`] with the head rules alone, for a head whose body is
    /// passed on as it comes.
    pub fn apply_head(&self, direction: Direction, head: &[u8]) -> Option<Vec<u8>> {
        self.apply_where(head, |target| {
            target.direction() == direction && target.is_head()
        })
    }

    fn apply_where(&self, text: &[u8], wanted: impl Fn(RewriteTarget) -> bool) -> Option<Vec<u8>> {
        let rules: Vec<&Compiled> = self.rules.iter().filter(|r| wanted(r.target)).collect();
        if rules.is_empty() {
            return None;
        }
        let (head, body) = split(text);
        let eol: &[u8] = if head.contains(&b'\r') {
            b"\r\n"
        } else {
            b"\n"
        };
        let mut lines: Vec<Vec<u8>> = head
            .split(|b| *b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec())
            .collect();
        let mut body = body.to_vec();
        for rule in rules {
            if rule.target.is_head() {
                match &rule.regex {
                    None => lines.push(rule.replacement.clone()),
                    Some(regex) => {
                        let mut kept = Vec::with_capacity(lines.len());
                        for (i, line) in lines.into_iter().enumerate() {
                            let new = regex.replace_all(&line, rule.replacement.as_slice());
                            // The first line is never removed.
                            if new.is_empty() && i > 0 {
                                continue;
                            }
                            if new.is_empty() {
                                kept.push(line);
                            } else {
                                kept.push(new.into_owned());
                            }
                        }
                        lines = kept;
                    }
                }
            } else if let Some(regex) = &rule.regex {
                body = regex
                    .replace_all(&body, rule.replacement.as_slice())
                    .into_owned();
            }
        }
        let mut out = lines.join(eol);
        out.extend_from_slice(eol);
        out.extend_from_slice(eol);
        out.extend_from_slice(&body);
        (out != text).then_some(out)
    }
}

/// The head lines (without the blank line) and the body.
fn split(text: &[u8]) -> (&[u8], &[u8]) {
    if let Some(i) = text.windows(4).position(|w| w == b"\r\n\r\n") {
        return (&text[..i], &text[i + 4..]);
    }
    if let Some(i) = text.windows(2).position(|w| w == b"\n\n") {
        return (&text[..i], &text[i + 2..]);
    }
    (
        text.strip_suffix(b"\r\n")
            .or_else(|| text.strip_suffix(b"\n"))
            .unwrap_or(text),
        &[],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(target: RewriteTarget, regex: bool, pattern: &str, replacement: &str) -> RewriteRule {
        RewriteRule {
            enabled: true,
            target,
            regex,
            pattern: pattern.to_owned(),
            replacement: replacement.to_owned(),
        }
    }

    const REQ: &[u8] =
        b"GET /a?x=1 HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: Firefox\r\nCookie: sid=1\r\n\r\nbody=old";

    #[test]
    fn head_rules_work_line_by_line() {
        let r = Rewriter::new(&[
            rule(
                RewriteTarget::RequestHead,
                true,
                "^User-Agent:.*$",
                "User-Agent: Aegis",
            ),
            rule(RewriteTarget::RequestHead, true, "^Cookie:.*$", ""),
            rule(RewriteTarget::RequestHead, false, "", "X-Test: 1"),
            rule(RewriteTarget::RequestBody, false, "old", "new$1"),
        ])
        .unwrap();
        let out = r.apply(Direction::Request, REQ).unwrap();
        assert_eq!(
            out,
            b"GET /a?x=1 HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: Aegis\r\nX-Test: 1\r\n\r\nbody=new$1"
                .to_vec()
        );
        assert!(
            r.apply(Direction::Response, b"HTTP/1.1 200 OK\r\n\r\n")
                .is_none()
        );
        assert!(r.applies_to(Direction::Request));
        assert!(!r.applies_to(Direction::Response));
    }

    #[test]
    fn regex_groups_and_unchanged_messages() {
        let r = Rewriter::new(&[rule(
            RewriteTarget::ResponseBody,
            true,
            r#""admin":(false)"#,
            r#""admin":true"#,
        )])
        .unwrap();
        let out = r
            .apply(Direction::Response, b"HTTP/1.1 200 OK\n\n{\"admin\":false}")
            .unwrap();
        assert_eq!(out, b"HTTP/1.1 200 OK\n\n{\"admin\":true}".to_vec());
        assert!(
            r.apply(Direction::Response, b"HTTP/1.1 200 OK\n\n{}")
                .is_none()
        );
        // The first line is never removed.
        let r = Rewriter::new(&[rule(RewriteTarget::RequestHead, true, "^GET.*$", "")]).unwrap();
        assert!(r.apply(Direction::Request, REQ).is_none());
    }

    #[test]
    fn bad_rules_are_refused_with_their_position() {
        let bad = |rules: &[RewriteRule]| Rewriter::new(rules).unwrap_err();
        let ok = rule(RewriteTarget::RequestBody, false, "a", "b");
        assert_eq!(
            bad(&[ok.clone(), rule(RewriteTarget::RequestBody, true, "(", "")]).position,
            2
        );
        assert!(
            bad(&[rule(RewriteTarget::RequestBody, false, "", "x")])
                .reason
                .contains("pattern")
        );
        assert!(
            bad(&[rule(RewriteTarget::RequestHead, false, "a", "b\r\nc")])
                .reason
                .contains("line")
        );
        assert!(
            bad(&[rule(RewriteTarget::RequestHead, false, "", " ")])
                .reason
                .contains("replacement")
        );
        let mut off = rule(RewriteTarget::ResponseHead, true, "x", "y");
        off.enabled = false;
        let r = Rewriter::new(&[off]).unwrap();
        assert!(!r.applies_to(Direction::Response));
    }
}
