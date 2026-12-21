// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Scope rules: validation to canonical form and matching.

use std::net::IpAddr;

use aegis_model::{HostKind, RuleAction, ScopeRule, ScopeRuleInput};
use ipnet::IpNet;

use crate::destination::{Destination, Host, parse_rule_host};

pub const MAX_RULES: usize = 500;
const MAX_NOTE_BYTES: usize = 200;
/// Broader include ranges would amount to wildcard authorisation.
const MIN_INCLUDE_PREFIX_V4: u8 = 8;
const MIN_INCLUDE_PREFIX_V6: u8 = 16;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error("the host is not valid for this rule type")]
    Host,
    #[error("wildcards are not accepted; choose the subdomains rule type")]
    Wildcard,
    #[error("a subdomain rule needs a domain with at least two labels")]
    TooBroadDomain,
    #[error(
        "this domain is a public suffix, so the rule would include other owners' hosts; \
         use the registrable domain or an exact host"
    )]
    PublicSuffix,
    #[error("write the range as address/prefix with no host bits set")]
    Cidr,
    #[error("this include range is too broad")]
    TooBroadRange,
    #[error("the port must be 1 to 65535")]
    Port,
    #[error("the path prefix must start with / and be in plain canonical form")]
    PathPrefix,
    #[error("only include rules can allow private addresses")]
    PrivateOnExclude,
    #[error("the note is too long")]
    Note,
    #[error("a project can have at most 500 rules")]
    TooMany,
}

/// Whether `host` is itself a public suffix (`co.uk`, `github.io`, `uk`), by the
/// Public Suffix List compiled into the `psl` crate, private section included.
/// `host` must be in canonical form: lowercase ASCII, punycode for IDNs. A suffix
/// added to the list after this build of `psl` is not known until it is updated.
#[must_use]
pub fn is_public_suffix(host: &str) -> bool {
    psl::domain(host.as_bytes()).is_none()
}

/// Whether a path can be compared reliably. A server may read any other form
/// differently from us.
#[must_use]
pub(crate) fn path_is_canonical(path: &str) -> bool {
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains([';', '\\', '?', '#'])
        || path.split('/').any(|s| s == "." || s == "..")
    {
        return false;
    }
    let mut rest = path;
    while let Some(at) = rest.find('%') {
        let Some(value) = rest
            .get(at + 1..at + 3)
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|h| u8::from_str_radix(h, 16).ok())
        else {
            return false;
        };
        // Encoded separators, a second layer of encoding, control bytes, and
        // characters that never need encoding.
        if value < 0x20
            || value == 0x7f
            || value.is_ascii_alphanumeric()
            || b"-._~/\\%;".contains(&value)
        {
            return false;
        }
        rest = &rest[at + 3..];
    }
    true
}

#[derive(Debug, Clone)]
enum HostMatch {
    Name(String),
    Below(String),
    Address(IpAddr),
    Range(IpNet),
}

#[derive(Debug, Clone)]
pub(crate) struct Rule {
    pub(crate) input: ScopeRuleInput,
    host: HostMatch,
}

/// Checks a rule and returns it in canonical form.
pub fn validate_rule(input: &ScopeRuleInput) -> Result<ScopeRuleInput, RuleError> {
    compile(input).map(|rule| rule.input)
}

pub(crate) fn compile(input: &ScopeRuleInput) -> Result<Rule, RuleError> {
    let mut input = input.clone();
    if input.host.contains('*') {
        return Err(RuleError::Wildcard);
    }
    let (host, canonical) = match input.host_kind {
        HostKind::Exact => match parse_rule_host(&input.host).map_err(|_| RuleError::Host)? {
            Host::Domain(name) => (HostMatch::Name(name.clone()), name),
            Host::Ip(ip) => (HostMatch::Address(ip), ip.to_string()),
        },
        HostKind::Subdomains => match parse_rule_host(&input.host).map_err(|_| RuleError::Host)? {
            Host::Domain(name) if name.contains('.') => {
                // An include below a public suffix (`co.uk`, `github.io`) would
                // put unrelated owners' hosts in scope (SEC-2). Excludes only
                // narrow the scope, so they stay unrestricted.
                if input.action == RuleAction::Include && is_public_suffix(&name) {
                    return Err(RuleError::PublicSuffix);
                }
                (HostMatch::Below(name.clone()), name)
            }
            Host::Domain(_) => return Err(RuleError::TooBroadDomain),
            Host::Ip(_) => return Err(RuleError::Host),
        },
        HostKind::Cidr => {
            let net: IpNet = input.host.parse().map_err(|_| RuleError::Cidr)?;
            if net.trunc() != net {
                return Err(RuleError::Cidr);
            }
            if let IpAddr::V6(v6) = net.addr()
                && v6.to_ipv4_mapped().is_some()
            {
                return Err(RuleError::Cidr);
            }
            let minimum = match net {
                IpNet::V4(_) => MIN_INCLUDE_PREFIX_V4,
                IpNet::V6(_) => MIN_INCLUDE_PREFIX_V6,
            };
            if input.action == RuleAction::Include && net.prefix_len() < minimum {
                return Err(RuleError::TooBroadRange);
            }
            (HostMatch::Range(net), net.to_string())
        }
    };
    input.host = canonical;
    if input.port == Some(0) {
        return Err(RuleError::Port);
    }
    if let Some(prefix) = &input.path_prefix
        && (!prefix.is_ascii()
            || prefix.chars().any(|c| c.is_ascii_control() || c == ' ')
            || !path_is_canonical(prefix))
    {
        return Err(RuleError::PathPrefix);
    }
    if input.action == RuleAction::Exclude && input.allow_private {
        return Err(RuleError::PrivateOnExclude);
    }
    if input
        .note
        .as_ref()
        .is_some_and(|n| n.len() > MAX_NOTE_BYTES)
    {
        return Err(RuleError::Note);
    }
    Ok(Rule { input, host })
}

pub(crate) fn compile_all(rules: &[ScopeRule]) -> Result<Vec<Rule>, RuleError> {
    if rules.len() > MAX_RULES {
        return Err(RuleError::TooMany);
    }
    rules.iter().map(|r| compile(&r.rule)).collect()
}

fn under(path: &str, prefix: &str) -> bool {
    path.len() >= prefix.len()
        && path.as_bytes()[..prefix.len()] == *prefix.as_bytes()
        && (path.len() == prefix.len()
            || prefix.ends_with('/')
            || path.as_bytes()[prefix.len()] == b'/')
}

impl Rule {
    fn scheme_and_port_match(&self, to: &Destination) -> bool {
        self.input.scheme.is_none_or(|s| s == to.scheme())
            && self.input.port.is_none_or(|p| p == to.port())
    }

    /// Whether this rule names any address of this machine: a loopback
    /// address or a range that overlaps loopback (IPv4, `::1`, or IPv4-mapped
    /// loopback), or `localhost` or a name below it (RFC 6761 keeps those on
    /// loopback). A program listening on loopback is usually reachable on
    /// every loopback address, so for a poll address they are one host.
    pub(crate) fn names_loopback(&self) -> bool {
        fn overlaps(a: &IpNet, b: &IpNet) -> bool {
            a.contains(b) || b.contains(a)
        }
        let loopback: [IpNet; 3] = [
            "127.0.0.0/8".parse().unwrap_or_else(|_| unreachable!()),
            "::1/128".parse().unwrap_or_else(|_| unreachable!()),
            "::ffff:127.0.0.0/104"
                .parse()
                .unwrap_or_else(|_| unreachable!()),
        ];
        let local_name = |name: &str| name == "localhost" || name.ends_with(".localhost");
        match &self.host {
            HostMatch::Address(ip) => ip.to_canonical().is_loopback(),
            HostMatch::Range(net) => loopback.iter().any(|lo| overlaps(net, lo)),
            HostMatch::Name(name) | HostMatch::Below(name) => local_name(name),
        }
    }

    /// Whether this rule covers `port`: it names no port, or that one.
    pub(crate) fn port_matches(&self, port: u16) -> bool {
        self.input.port.is_none_or(|p| p == port)
    }

    pub(crate) fn host_matches(&self, host: &Host) -> bool {
        match (&self.host, host) {
            (HostMatch::Name(rule), Host::Domain(name)) => rule == name,
            (HostMatch::Below(rule), Host::Domain(name)) => name
                .strip_suffix(rule.as_str())
                .is_some_and(|front| front.ends_with('.')),
            (HostMatch::Address(rule), Host::Ip(ip)) => rule == ip,
            // A range never admits a name.
            (HostMatch::Range(net), Host::Ip(ip)) => net.contains(ip),
            _ => false,
        }
    }

    /// An include with a path prefix applies only to canonical paths under it.
    pub(crate) fn includes(&self, to: &Destination) -> bool {
        self.scheme_and_port_match(to)
            && self.host_matches(to.host())
            && self
                .input
                .path_prefix
                .as_deref()
                .is_none_or(|prefix| path_is_canonical(to.path()) && under(to.path(), prefix))
    }

    /// The part of an exclude that does not depend on the host. Paths compare
    /// without case, and a path that cannot be compared counts as excluded.
    pub(crate) fn exclusion_applies(&self, to: &Destination) -> bool {
        self.scheme_and_port_match(to)
            && self.input.path_prefix.as_deref().is_none_or(|prefix| {
                !path_is_canonical(to.path())
                    || under(
                        &to.path().to_ascii_lowercase(),
                        &prefix.to_ascii_lowercase(),
                    )
            })
    }

    pub(crate) fn excludes(&self, to: &Destination) -> bool {
        self.exclusion_applies(to) && self.host_matches(to.host())
    }

    /// The address range this rule names, if it names addresses.
    pub(crate) fn address_range(&self) -> Option<IpNet> {
        match self.host {
            HostMatch::Range(net) => Some(net),
            HostMatch::Address(ip) => Some(IpNet::from(ip)),
            HostMatch::Name(_) | HostMatch::Below(_) => None,
        }
    }

    /// Whether this rule covers any name below `domain` (or `domain` itself),
    /// whatever scheme, port or path it is limited to.
    pub(crate) fn covers_names_below(&self, domain: &str) -> bool {
        match &self.host {
            HostMatch::Name(name) => {
                name == domain
                    || name
                        .strip_suffix(domain)
                        .is_some_and(|front| front.ends_with('.'))
            }
            HostMatch::Below(rule) => {
                // *.rule covers names below domain when one is below the other.
                rule == domain
                    || rule
                        .strip_suffix(domain)
                        .is_some_and(|front| front.ends_with('.'))
                    || domain
                        .strip_suffix(rule.as_str())
                        .is_some_and(|front| front.ends_with('.'))
            }
            HostMatch::Address(_) | HostMatch::Range(_) => false,
        }
    }

    /// Larger is more specific.
    pub(crate) fn specificity(&self) -> (u8, usize, bool, bool, usize) {
        let (kind, size) = match &self.host {
            HostMatch::Name(_) | HostMatch::Address(_) => (2, 0),
            HostMatch::Range(net) => (1, usize::from(net.prefix_len())),
            HostMatch::Below(domain) => (0, domain.len()),
        };
        (
            kind,
            size,
            self.input.port.is_some(),
            self.input.scheme.is_some(),
            self.input.path_prefix.as_ref().map_or(0, String::len),
        )
    }
}
