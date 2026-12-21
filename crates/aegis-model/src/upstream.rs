// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Upstream proxies and the per-host rules that choose them (ADR-0044).
//!
//! An upstream only relays bytes: Aegis still resolves the target, checks its
//! addresses against scope and verifies TLS against the target's name. These
//! types are what the operator writes; `aegis-net` turns them into a route.
//! Passwords are never part of them; they live in the desktop keyring.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Upstream proxies one project may define.
pub const MAX_UPSTREAM_PROXIES: usize = 10;
/// Rules one project may define.
pub const MAX_UPSTREAM_RULES: usize = 100;
/// Longest proxy name.
pub const MAX_UPSTREAM_NAME: usize = 64;
/// Longest user name or password. SOCKS5 carries each in one length byte.
pub const MAX_CREDENTIAL: usize = 255;

/// How Aegis talks to an upstream proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamKind {
    /// An HTTP proxy, reached over plain TCP; tunnels are opened with CONNECT.
    Http,
    /// An HTTP proxy reached over TLS, verified against the proxy's name.
    Https,
    /// A SOCKS5 proxy (RFC 1928), with no authentication or a user name and
    /// password (RFC 1929).
    Socks5,
}

impl UpstreamKind {
    /// A user name and password sent to this kind travel unencrypted.
    #[must_use]
    pub const fn sends_credentials_in_clear(self) -> bool {
        matches!(self, Self::Http | Self::Socks5)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            "socks5" => Some(Self::Socks5),
            _ => None,
        }
    }
}

/// An upstream proxy as the operator writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct UpstreamProxyInput {
    /// Shown in rules and in history.
    pub name: String,
    pub kind: UpstreamKind,
    /// A host name or an IP address, without a port or brackets.
    pub host: String,
    pub port: u16,
    /// Lets a user name and password go unencrypted to an upstream that is not
    /// on this machine (HTTP and SOCKS5 proxies). Off by default.
    pub allow_cleartext_credentials: bool,
}

/// A saved upstream proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct UpstreamProxy {
    #[ts(type = "number")]
    pub id: i64,
    pub proxy: UpstreamProxyInput,
    /// A user name and password are stored for it in the keyring.
    pub has_credentials: bool,
}

/// A user name and password for an upstream. Goes to the keyring only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct UpstreamCredentials {
    pub user: String,
    pub password: String,
}

/// The password is never printed.
impl std::fmt::Debug for UpstreamCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamCredentials")
            .field("user_bytes", &self.user.len())
            .finish_non_exhaustive()
    }
}

/// What to do with an upstream's stored user name and password when it is
/// saved.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum UpstreamCredentialChange {
    /// Leave what the keyring holds.
    Keep,
    /// Remove them from the keyring.
    Clear,
    /// Store these in the keyring, replacing any before.
    Set { user: String, password: String },
}

/// The password is never printed.
impl std::fmt::Debug for UpstreamCredentialChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Keep => f.write_str("Keep"),
            Self::Clear => f.write_str("Clear"),
            Self::Set { .. } => f.write_str("Set { .. }"),
        }
    }
}

/// Which target hosts a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamHostMatch {
    /// Every host.
    Any,
    /// One host name or IP address.
    Exact,
    /// A domain and every name below it.
    Domain,
}

impl UpstreamHostMatch {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Exact => "exact",
            Self::Domain => "domain",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "any" => Some(Self::Any),
            "exact" => Some(Self::Exact),
            "domain" => Some(Self::Domain),
            _ => None,
        }
    }
}

/// A rule as the operator writes it. Rules are tried in order and the first
/// that matches decides; a target no rule matches is connected directly.
/// Rules choose how an in-scope connection travels and never change scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct UpstreamRuleInput {
    pub host_match: UpstreamHostMatch,
    /// Empty for `any`.
    pub host: String,
    /// `None` matches any port.
    pub port: Option<u16>,
    /// The upstream to use, or `None` to connect directly.
    #[ts(type = "number | null")]
    pub upstream: Option<i64>,
    /// A rule that is off is skipped, as if it were not in the list. Rules
    /// read from a project archive arrive off (ADR-0041 rule 6).
    pub enabled: bool,
}

/// Every upstream proxy and rule of one project.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct UpstreamSettings {
    pub proxies: Vec<UpstreamProxy>,
    /// In the order they are tried.
    pub rules: Vec<UpstreamRuleInput>,
}

/// Why an upstream setting was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamInputError {
    Name,
    Host,
    Port,
    User,
    Password,
    RuleHost(&'static str),
    RuleAnyHost,
    RulePort,
    RuleUpstream,
    TooManyProxies,
    TooManyRules,
}

impl std::fmt::Display for UpstreamInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Name => write!(
                f,
                "give the upstream proxy a name of 1 to {MAX_UPSTREAM_NAME} characters"
            ),
            Self::Host => f.write_str(
                "the upstream proxy's host must be a host name or an IP address, without a port",
            ),
            Self::Port => f.write_str("the upstream proxy's port must be between 1 and 65535"),
            Self::User => write!(
                f,
                "the user name must be 1 to {MAX_CREDENTIAL} bytes, without ':' or line breaks"
            ),
            Self::Password => write!(
                f,
                "the password must be 1 to {MAX_CREDENTIAL} bytes, without line breaks"
            ),
            Self::RuleHost(kind) => {
                write!(f, "a rule for {kind} hosts needs a host name or IP address")
            }
            Self::RuleAnyHost => f.write_str("a rule that matches every host takes no host"),
            Self::RulePort => f.write_str("a rule's port must be between 1 and 65535"),
            Self::RuleUpstream => f.write_str("a rule names an upstream proxy that does not exist"),
            Self::TooManyProxies => write!(f, "at most {MAX_UPSTREAM_PROXIES} upstream proxies"),
            Self::TooManyRules => write!(f, "at most {MAX_UPSTREAM_RULES} rules"),
        }
    }
}

impl std::error::Error for UpstreamInputError {}

/// Lowercase, no trailing dot; an IP address in its canonical form. `None`
/// for anything that is neither a plain host name nor an address.
#[must_use]
pub fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim();
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(ip.to_canonical().to_string());
    }
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    (!name.is_empty() && name.len() <= 253 && name.split('.').all(label_ok)).then_some(name)
}

impl UpstreamProxyInput {
    /// Checks the input and returns it with its host normalised.
    pub fn validated(&self) -> Result<Self, UpstreamInputError> {
        let name = self.name.trim();
        if name.is_empty()
            || name.chars().count() > MAX_UPSTREAM_NAME
            || name.chars().any(char::is_control)
        {
            return Err(UpstreamInputError::Name);
        }
        let host = normalize_host(&self.host).ok_or(UpstreamInputError::Host)?;
        if self.port == 0 {
            return Err(UpstreamInputError::Port);
        }
        Ok(Self {
            name: name.to_owned(),
            kind: self.kind,
            host,
            port: self.port,
            allow_cleartext_credentials: self.allow_cleartext_credentials,
        })
    }
}

impl UpstreamCredentials {
    /// A user name may not hold ':' (HTTP Basic separates on it), and neither
    /// part may hold line breaks or be empty or longer than SOCKS5 can carry.
    pub fn validate(&self) -> Result<(), UpstreamInputError> {
        let bad = |s: &str| s.is_empty() || s.len() > MAX_CREDENTIAL || s.contains(['\r', '\n']);
        if bad(&self.user) || self.user.contains(':') {
            return Err(UpstreamInputError::User);
        }
        if bad(&self.password) {
            return Err(UpstreamInputError::Password);
        }
        Ok(())
    }
}

impl UpstreamRuleInput {
    /// Checks the rule against the proxies it may name, and returns it with
    /// its host normalised.
    pub fn validated(&self, proxies: &[i64]) -> Result<Self, UpstreamInputError> {
        let host = match self.host_match {
            UpstreamHostMatch::Any => {
                if !self.host.trim().is_empty() {
                    return Err(UpstreamInputError::RuleAnyHost);
                }
                String::new()
            }
            UpstreamHostMatch::Exact => {
                normalize_host(&self.host).ok_or(UpstreamInputError::RuleHost("exact"))?
            }
            UpstreamHostMatch::Domain => {
                let host = normalize_host(self.host.trim().trim_start_matches("*."))
                    .ok_or(UpstreamInputError::RuleHost("domain"))?;
                if host.parse::<IpAddr>().is_ok() {
                    return Err(UpstreamInputError::RuleHost("domain"));
                }
                host
            }
        };
        if self.port == Some(0) {
            return Err(UpstreamInputError::RulePort);
        }
        if let Some(id) = self.upstream
            && !proxies.contains(&id)
        {
            return Err(UpstreamInputError::RuleUpstream);
        }
        Ok(Self {
            host_match: self.host_match,
            host,
            port: self.port,
            upstream: self.upstream,
            enabled: self.enabled,
        })
    }

    /// Whether this rule matches a target, given the target's host as
    /// `normalize_host` writes it.
    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.port.is_some_and(|p| p != port) {
            return false;
        }
        match self.host_match {
            UpstreamHostMatch::Any => true,
            UpstreamHostMatch::Exact => self.host == host,
            UpstreamHostMatch::Domain => {
                host == self.host
                    || host
                        .strip_suffix(self.host.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn rule(host_match: UpstreamHostMatch, host: &str, port: Option<u16>) -> UpstreamRuleInput {
        UpstreamRuleInput {
            host_match,
            host: host.to_owned(),
            port,
            upstream: None,
            enabled: true,
        }
        .validated(&[])
        .unwrap()
    }

    #[test]
    fn hosts_are_normalised_or_refused() {
        assert_eq!(normalize_host("Example.COM.").unwrap(), "example.com");
        assert_eq!(normalize_host("[::1]").unwrap(), "::1");
        assert_eq!(normalize_host("::ffff:127.0.0.1").unwrap(), "127.0.0.1");
        for bad in [
            "",
            "a b",
            "proxy:8080",
            "http://proxy",
            "proxy/x",
            "a..b",
            "x\r\ny",
        ] {
            assert!(normalize_host(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_domain_rule_matches_the_domain_and_names_below_it_only() {
        let r = rule(UpstreamHostMatch::Domain, "*.Example.com", None);
        assert_eq!(r.host, "example.com");
        assert!(r.matches("example.com", 443));
        assert!(r.matches("a.b.example.com", 80));
        assert!(!r.matches("badexample.com", 443));
        assert!(!r.matches("example.com.evil.test", 443));
        let exact = rule(UpstreamHostMatch::Exact, "10.0.0.1", Some(8443));
        assert!(exact.matches("10.0.0.1", 8443));
        assert!(!exact.matches("10.0.0.1", 443));
        assert!(rule(UpstreamHostMatch::Any, "", None).matches("anything", 1));
    }

    #[test]
    fn rules_and_proxies_are_checked() {
        let named = UpstreamRuleInput {
            host_match: UpstreamHostMatch::Any,
            host: String::new(),
            port: None,
            upstream: Some(7),
            enabled: true,
        };
        assert_eq!(named.validated(&[1]), Err(UpstreamInputError::RuleUpstream));
        assert!(named.validated(&[7]).is_ok());
        let domain_ip = UpstreamRuleInput {
            host_match: UpstreamHostMatch::Domain,
            host: "10.0.0.1".to_owned(),
            port: None,
            upstream: None,
            enabled: true,
        };
        assert!(domain_ip.validated(&[]).is_err());

        let proxy = UpstreamProxyInput {
            name: " corp ".to_owned(),
            kind: UpstreamKind::Http,
            host: "Proxy.Corp.".to_owned(),
            port: 3128,
            allow_cleartext_credentials: false,
        };
        let ok = proxy.validated().unwrap();
        assert_eq!((ok.name.as_str(), ok.host.as_str()), ("corp", "proxy.corp"));
        let no_port = UpstreamProxyInput { port: 0, ..proxy };
        assert_eq!(no_port.validated(), Err(UpstreamInputError::Port));
    }

    #[test]
    fn credentials_that_cannot_be_sent_safely_are_refused() {
        let ok = UpstreamCredentials {
            user: "u".to_owned(),
            password: "p:w".to_owned(),
        };
        assert!(ok.validate().is_ok());
        for (user, password) in [("a:b", "p"), ("", "p"), ("u", ""), ("u", "p\r\nX: y")] {
            let c = UpstreamCredentials {
                user: user.to_owned(),
                password: password.to_owned(),
            };
            assert!(c.validate().is_err(), "{user:?}");
        }
        let long = UpstreamCredentials {
            user: "u".to_owned(),
            password: "x".repeat(256),
        };
        assert!(long.validate().is_err());
        assert!(!format!("{ok:?}").contains("p:w"));
    }
}
