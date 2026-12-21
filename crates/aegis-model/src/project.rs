// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Projects, scope rules and history records.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use ts_rs::TS;

/// A project identifier: a lowercase hyphenated UUID. The format is checked
/// because it becomes a directory name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, TS)]
#[ts(type = "string")]
pub struct ProjectId(String);

impl ProjectId {
    /// Returns `None` unless `value` has the exact UUID text form.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let valid = value.len() == 36
            && value.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
            });
        valid.then(|| Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ProjectId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Deserialising goes through [`ProjectId::parse`], so input cannot skip it.
impl<'de> Deserialize<'de> for ProjectId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).ok_or_else(|| D::Error::custom("not a project id"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct Project {
    pub id: ProjectId,
    pub name: String,
    /// Unix milliseconds, UTC.
    #[ts(type = "number")]
    pub created_at: i64,
    pub archived: bool,
}

/// Limits the network layer applies to this project's requests.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ProjectSettings {
    /// Requests per second to one host, 0.1 to 100.
    pub rate_per_sec: f64,
    /// Redirect hops followed when following is asked for, 0 to 20.
    pub max_redirects: u8,
    /// Deadline for one request including its redirects, 1 to 300.
    pub timeout_secs: u16,
}

impl Default for ProjectSettings {
    fn default() -> Self {
        Self {
            rate_per_sec: 10.0,
            max_redirects: 5,
            timeout_secs: 30,
        }
    }
}

impl ProjectSettings {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        (0.1..=100.0).contains(&self.rate_per_sec)
            && self.max_redirects <= 20
            && (1..=300).contains(&self.timeout_secs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Include,
    Exclude,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    /// One hostname or one IP address.
    Exact,
    /// Names below a domain, not the domain itself.
    Subdomains,
    /// An address range. Matches IP-literal targets, never hostnames.
    Cidr,
}

/// A scope rule as the operator writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ScopeRuleInput {
    pub action: RuleAction,
    /// `None` matches both.
    pub scheme: Option<Scheme>,
    pub host_kind: HostKind,
    pub host: String,
    /// `None` matches any port.
    pub port: Option<u16>,
    pub path_prefix: Option<String>,
    /// Permits loopback, private and link-local addresses. Include rules only.
    pub allow_private: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScopeRule {
    #[ts(type = "number")]
    pub id: i64,
    pub rule: ScopeRuleInput,
}

/// Everything the UI shows for one project.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ProjectDetail {
    pub project: Project,
    pub settings: ProjectSettings,
    pub rules: Vec<ScopeRule>,
    #[ts(type = "number")]
    pub scope_revision: i64,
    #[ts(type = "number")]
    pub history_count: i64,
}

/// A project read from an archive, with what it brought that decides what
/// Aegis sends or where (ADR-0041 rule 6). The operator sees this before the
/// project opens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ImportedProject {
    pub project: Project,
    /// In force as the archive had it.
    pub scope: Vec<ScopeRule>,
    /// Every one arrived turned off.
    pub match_rules: Vec<crate::MatchRule>,
    /// The upstream proxies with their hosts, and the rules that choose them,
    /// which arrived turned off. No archive carries a password.
    pub upstream: crate::UpstreamSettings,
    /// The names of the session-handling rules, which arrived turned off.
    pub session_rules: Vec<String>,
    /// The Collaborator server's poll address, when the archive named one; it
    /// arrived turned off.
    pub collaborator: Option<String>,
}

/// The answer to "would this URL be allowed?". No DNS lookup is involved, so an
/// allowed name can still be refused when its addresses are checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScopeVerdict {
    pub allowed: bool,
    /// The URL as Aegis understands it, when it could be parsed.
    pub canonical: Option<String>,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_ids_cannot_name_other_paths() {
        assert!(ProjectId::parse("123e4567-e89b-12d3-a456-426614174000").is_some());
        for bad in [
            "",
            "..",
            "../../../../../../../../../../etc/xx",
            "123E4567-e89b-12d3-a456-426614174000",
            "123e4567-e89b-12d3-a456-42661417400/",
            "123e4567e89b12d3a456426614174000",
        ] {
            assert!(ProjectId::parse(bad).is_none(), "{bad}");
        }
        assert!(serde_json::from_str::<ProjectId>("\"../x\"").is_err());
    }

    #[test]
    fn default_settings_are_valid() {
        assert!(ProjectSettings::default().is_valid());
    }
}
