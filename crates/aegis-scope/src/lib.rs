// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Every authorisation decision Aegis makes. Pure: no I/O.
//!
//! Two stages, each yielding a type that only this crate can construct:
//!
//! 1. [`Scope::admit`] matches a parsed destination against the project's rules
//!    and yields a [`ScopedRequest`].
//! 2. [`ScopedRequest::authorize_addresses`] checks every resolved address and
//!    yields an [`AuthorizedTarget`], which `aegis-net` requires to connect.
//!
//! Everything is denied unless a rule admits it. An exclude beats any include.

mod address;
mod destination;
mod rules;

use std::net::{IpAddr, SocketAddr};

use aegis_lease::Grant;
use aegis_model::{ErrorCode, ProjectId, RuleAction, ScopeRule};
use ipnet::IpNet;

pub use address::{AddressClass, classify, embedded_ipv4};
pub use destination::{Destination, Host, ParseError};
// Only the opaque, unforgeable handle: whatever makes one stays in `aegis-lease`.
pub use aegis_lease::{Lease, Revoked, Withdrawn};
pub use rules::{MAX_RULES, RuleError, is_public_suffix, validate_rule};

use rules::Rule;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    #[error("the scope has no rules")]
    NoRules,
    #[error("no include rule matches this destination")]
    NotIncluded,
    #[error("an exclude rule matches this destination")]
    Excluded,
    #[error("the name did not resolve to any address")]
    NoAddress,
    #[error("{0} is {class}; no include rule allows private addresses", class = classify(*.0).describe())]
    PrivateAddress(IpAddr),
    #[error("{0} is {class} and can never be a destination", class = classify(*.0).describe())]
    ForbiddenAddress(IpAddr),
    #[error("{0} is excluded by an address rule")]
    ExcludedAddress(IpAddr),
    #[error("{0} is one of Aegis's own listeners")]
    OwnListener(IpAddr),
    #[error("{0} does not match the address in the URL")]
    AddressMismatch(IpAddr),
}

impl Denied {
    pub const fn code(&self) -> ErrorCode {
        ErrorCode::OutOfScope
    }
}

/// The addresses and ranges a scope's include rules name.
#[derive(Debug, Clone, Default)]
pub struct IncludedAddresses(Vec<IpNet>);

impl IncludedAddresses {
    /// Whether `ip`, or the IPv4 address it carries, falls in one of them.
    #[must_use]
    pub fn names(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let carried = embedded_ipv4(ip).map(IpAddr::from);
        self.0
            .iter()
            .any(|net| net.contains(&ip) || carried.is_some_and(|c| net.contains(&c)))
    }
}

/// The scope of one project at one revision.
#[derive(Debug)]
pub struct Scope {
    project: ProjectId,
    revision: i64,
    rules: Vec<Rule>,
    lease: Option<Lease>,
}

impl Scope {
    /// Fails if any rule is invalid: a scope that cannot be read in full
    /// authorises nothing.
    pub fn new(project: ProjectId, revision: i64, rules: &[ScopeRule]) -> Result<Self, RuleError> {
        Ok(Self {
            project,
            revision,
            rules: rules::compile_all(rules)?,
            lease: None,
        })
    }

    /// Attaches the permission this scope was read under. The [`Grant`] must be
    /// taken before the rules are read (`Authority::read_under_lease`); only the
    /// engine can make one, and a lease cloned from another scope is not one.
    /// Without a grant the scope can be consulted but nothing can be sent on its
    /// say-so.
    #[must_use]
    pub fn leased(mut self, grant: Grant) -> Self {
        self.lease = Some(grant.into_lease());
        self
    }

    #[must_use]
    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    #[must_use]
    pub fn project(&self) -> &ProjectId {
        &self.project
    }

    #[must_use]
    pub fn revision(&self) -> i64 {
        self.revision
    }

    fn rules_with(&self, action: RuleAction) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(move |r| r.input.action == action)
    }

    /// Whether any include rule names `host`, whatever scheme, port or path it
    /// is limited to. For infrastructure that must never be a target, such as
    /// a callback server's poll address (ADR-0038): excludes do not make a host
    /// safe here, since some of it is still a target.
    #[must_use]
    pub fn names_host(&self, host: &Host) -> bool {
        self.rules_with(RuleAction::Include)
            .any(|r| r.host_matches(host))
    }

    /// Whether any include rule names `host` on `port`: a rule for that host
    /// with no port, or with that port, whatever scheme or path it is limited
    /// to. For a callback server's poll address (ADR-0038, amended 21 December
    /// 2026): the poll never sends the secret, so another port of a target
    /// host is not a target, but a port the scope covers is. Excludes do not
    /// make a host safe here.
    #[must_use]
    pub fn names_host_on_port(&self, host: &Host, port: u16) -> bool {
        self.rules_with(RuleAction::Include)
            .any(|r| r.port_matches(port) && r.host_matches(host))
    }

    /// Whether any include rule names an address of this machine (any
    /// loopback address or range, or `localhost`) on `port`. A poll address
    /// on loopback is refused on such a port whichever loopback address or
    /// name it is written with, since a lab listening on loopback usually
    /// answers on all of them (ADR-0038, fifth amendment).
    #[must_use]
    pub fn names_loopback_on_port(&self, port: u16) -> bool {
        self.rules_with(RuleAction::Include)
            .any(|r| r.port_matches(port) && r.names_loopback())
    }

    /// The addresses and ranges of the include rules that cover `port` (no
    /// port, or that port), detached like [`Scope::included_addresses`], for
    /// checking what a poll name actually resolved to.
    #[must_use]
    pub fn included_addresses_on_port(&self, port: u16) -> IncludedAddresses {
        IncludedAddresses(
            self.rules_with(RuleAction::Include)
                .filter(|r| r.port_matches(port))
                .filter_map(Rule::address_range)
                .collect(),
        )
    }

    /// Whether any include rule names `domain` or a name below it, whatever
    /// scheme, port or path it is limited to.
    #[must_use]
    pub fn names_below(&self, domain: &str) -> bool {
        self.rules_with(RuleAction::Include)
            .any(|r| r.covers_names_below(domain))
    }

    /// Whether `ip` (or the IPv4 address it carries) is named by an include
    /// rule's address or range. Checked against what a name actually
    /// resolved to, for connections that must not reach a target.
    #[must_use]
    pub fn names_address(&self, ip: IpAddr) -> bool {
        self.included_addresses().names(ip)
    }

    /// The include rules' addresses and ranges, detached from this scope so a
    /// check can run later on another thread, such as at connect time.
    #[must_use]
    pub fn included_addresses(&self) -> IncludedAddresses {
        IncludedAddresses(
            self.rules_with(RuleAction::Include)
                .filter_map(Rule::address_range)
                .collect(),
        )
    }

    /// First stage: does the written destination fall inside the scope?
    pub fn admit(&self, to: &Destination) -> Result<ScopedRequest, Denied> {
        if self.rules.is_empty() {
            return Err(Denied::NoRules);
        }
        if self.rules_with(RuleAction::Exclude).any(|r| r.excludes(to)) {
            return Err(Denied::Excluded);
        }
        let matching: Vec<&Rule> = self
            .rules_with(RuleAction::Include)
            .filter(|r| r.includes(to))
            .collect();
        let best = matching
            .iter()
            .map(|r| r.specificity())
            .max()
            .ok_or(Denied::NotIncluded)?;
        // Only the most specific rules decide; among equals the stricter wins.
        let allow_private = matching
            .iter()
            .filter(|r| r.specificity() == best)
            .all(|r| r.input.allow_private);
        // Address excludes also apply to whatever a name resolves to.
        let excluded_ranges = self
            .rules_with(RuleAction::Exclude)
            .filter(|r| r.exclusion_applies(to))
            .filter_map(Rule::address_range)
            .collect();
        Ok(ScopedRequest {
            project: self.project.clone(),
            revision: self.revision,
            destination: to.clone(),
            allow_private,
            excluded_ranges,
            lease: self.lease.clone(),
        })
    }
}

/// A destination that matched the scope but whose addresses are unchecked.
#[derive(Debug)]
pub struct ScopedRequest {
    project: ProjectId,
    revision: i64,
    destination: Destination,
    allow_private: bool,
    excluded_ranges: Vec<IpNet>,
    lease: Option<Lease>,
}

/// Is `address` one of ours? A loopback or wildcard listener is reachable
/// through every loopback address.
fn is_own_listener(address: SocketAddr, listeners: &[SocketAddr]) -> bool {
    let carried = embedded_ipv4(address.ip()).map(IpAddr::from);
    listeners.iter().any(|own| {
        own.port() == address.port()
            && (own.ip().to_canonical() == address.ip()
                || carried == Some(own.ip().to_canonical())
                || classify(address.ip()) == AddressClass::Loopback
                    && (own.ip().is_unspecified() || own.ip().to_canonical().is_loopback()))
    })
}

impl ScopedRequest {
    #[must_use]
    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// Second stage. Every address must pass: one bad answer refuses the whole
    /// request, so a mixed DNS reply cannot be used to pick a target.
    pub fn authorize_addresses(
        self,
        resolved: &[IpAddr],
        own_listeners: &[SocketAddr],
    ) -> Result<AuthorizedTarget, Denied> {
        let mut addresses: Vec<SocketAddr> = Vec::new();
        for &raw in resolved {
            // An IPv4-mapped address reaches the IPv4 host, so treat it as one.
            let ip = raw.to_canonical();
            if let Host::Ip(literal) = self.destination.host()
                && *literal != ip
            {
                return Err(Denied::AddressMismatch(ip));
            }
            let class = classify(ip);
            if class.never_allowed() {
                return Err(Denied::ForbiddenAddress(ip));
            }
            if class.needs_allow_private() && !self.allow_private {
                return Err(Denied::PrivateAddress(ip));
            }
            let carried = embedded_ipv4(ip).map(IpAddr::from);
            if self
                .excluded_ranges
                .iter()
                .any(|net| net.contains(&ip) || carried.is_some_and(|inner| net.contains(&inner)))
            {
                return Err(Denied::ExcludedAddress(ip));
            }
            let address = SocketAddr::new(ip, self.destination.port());
            if is_own_listener(address, own_listeners) {
                return Err(Denied::OwnListener(ip));
            }
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        if addresses.is_empty() {
            return Err(Denied::NoAddress);
        }
        Ok(AuthorizedTarget {
            project: Some(self.project),
            revision: self.revision,
            destination: self.destination,
            addresses,
            lease: self.lease,
        })
    }
}

/// Where the client of a passthrough tunnel came from, and how the proxy that
/// accepted it is bound. Private and loopback destinations are allowed only when
/// both are loopback (ADR-0010): the browser could reach them without Aegis, but
/// a client on another machine could not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelClient {
    pub peer: SocketAddr,
    pub bind: SocketAddr,
}

impl TunnelClient {
    fn is_local(self) -> bool {
        self.peer.ip().to_canonical().is_loopback() && self.bind.ip().to_canonical().is_loopback()
    }
}

/// Permission to connect to exactly these addresses for this destination.
///
/// Two kinds exist. One made by [`ScopedRequest::authorize_addresses`] belongs
/// to a project and carries its lease. One made by [`AuthorizedTarget::passthrough`]
/// belongs to no project and carries no lease: it is an opaque tunnel for the
/// operator's own browser to a host outside the scope, never intercepted or
/// recorded, and it can never become a [`ScopedRequest`].
#[derive(Debug)]
pub struct AuthorizedTarget {
    project: Option<ProjectId>,
    revision: i64,
    destination: Destination,
    addresses: Vec<SocketAddr>,
    lease: Option<Lease>,
}

impl AuthorizedTarget {
    /// Reduced checks for an out-of-scope tunnel (ADR-0010, `docs/WP3_DESIGN.md`
    /// section 4.1). Refused: Aegis's own listeners, unspecified, multicast,
    /// reserved and link-local addresses. Loopback and private addresses only
    /// when the client and the listener are both loopback. Every address must
    /// pass, as for scoped requests.
    ///
    /// Only `aegis-proxy` may call this (checked by `check-boundaries.py`).
    pub fn passthrough(
        destination: Destination,
        resolved: &[IpAddr],
        client: TunnelClient,
        own_listeners: &[SocketAddr],
    ) -> Result<Self, Denied> {
        let mut addresses: Vec<SocketAddr> = Vec::new();
        for &raw in resolved {
            let ip = raw.to_canonical();
            if let Host::Ip(literal) = destination.host()
                && *literal != ip
            {
                return Err(Denied::AddressMismatch(ip));
            }
            let class = classify(ip);
            if class.never_allowed() || class == AddressClass::LinkLocal {
                return Err(Denied::ForbiddenAddress(ip));
            }
            if class.needs_allow_private() && !client.is_local() {
                return Err(Denied::PrivateAddress(ip));
            }
            let address = SocketAddr::new(ip, destination.port());
            if is_own_listener(address, own_listeners) {
                return Err(Denied::OwnListener(ip));
            }
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        if addresses.is_empty() {
            return Err(Denied::NoAddress);
        }
        Ok(Self {
            project: None,
            revision: 0,
            destination,
            addresses,
            lease: None,
        })
    }

    /// True for an out-of-scope tunnel made by [`AuthorizedTarget::passthrough`].
    #[must_use]
    pub fn is_passthrough(&self) -> bool {
        self.project.is_none()
    }

    /// The permission these addresses were checked under.
    #[must_use]
    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    /// The project whose scope admitted this target; none for a tunnel.
    #[must_use]
    pub fn project(&self) -> Option<&ProjectId> {
        self.project.as_ref()
    }

    #[must_use]
    pub fn scope_revision(&self) -> i64 {
        self.revision
    }

    #[must_use]
    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// Checked addresses, never empty, in the resolver's order.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
}
