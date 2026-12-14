// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Whatever the input, a decision to allow must respect the rules below.
//! Input: a URL, then a redirect target, then raw bytes for resolved addresses,
//! separated by newlines.

#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aegis_model::{HostKind, ProjectId, RuleAction, ScopeRule, ScopeRuleInput};
use aegis_scope::{
    AddressClass, Destination, Host, Scope, classify, is_public_suffix, validate_rule,
};
use libfuzzer_sys::fuzz_target;

fn scope() -> Scope {
    let rule = |id, action, host_kind, host: &str, path: Option<&str>| ScopeRule {
        id,
        rule: ScopeRuleInput {
            action,
            scheme: None,
            host_kind,
            host: host.to_owned(),
            port: None,
            path_prefix: path.map(str::to_owned),
            allow_private: false,
            note: None,
        },
    };
    use HostKind::{Cidr, Exact, Subdomains};
    use RuleAction::{Exclude, Include};
    let rules = [
        rule(1, Include, Exact, "example.com", None),
        rule(2, Include, Subdomains, "example.org", None),
        rule(3, Include, Cidr, "93.184.0.0/16", None),
        rule(4, Exclude, Exact, "example.com", Some("/admin")),
        rule(5, Exclude, Exact, "secret.example.org", None),
        rule(6, Exclude, Cidr, "93.184.216.0/24", None),
    ];
    let project = ProjectId::parse("00000000-0000-4000-8000-000000000000").unwrap();
    Scope::new(project, 1, &rules).unwrap()
}

fn addresses(raw: &[u8]) -> Vec<IpAddr> {
    raw.chunks(17)
        .filter_map(|c| match c {
            [flag, rest @ ..] if flag % 2 == 0 && rest.len() >= 4 => {
                Some(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]).into())
            }
            [_, rest @ ..] => <[u8; 16]>::try_from(rest)
                .ok()
                .map(|b| Ipv6Addr::from(b).into()),
            [] => None,
        })
        .collect()
}

fn check(scope: &Scope, to: &Destination, resolved: &[IpAddr]) {
    // The canonical form means the same thing.
    assert_eq!(Destination::parse(&to.url()).as_ref(), Ok(to));
    let Ok(scoped) = scope.admit(to) else { return };
    match to.host() {
        Host::Domain(name) => {
            assert!(
                name == "example.com" || name.ends_with(".example.org"),
                "{name}"
            );
            assert_ne!(name, "secret.example.org");
            if name == "example.com" {
                let path = to.path().to_ascii_lowercase();
                assert!(path != "/admin" && !path.starts_with("/admin/"), "{path}");
                assert!(!path.contains("/../") && !path.contains("%2f"), "{path}");
            }
        }
        Host::Ip(IpAddr::V4(ip)) => {
            let [a, b, c, _] = ip.octets();
            assert!(a == 93 && b == 184 && c != 216, "{ip}");
        }
        Host::Ip(ip) => panic!("no rule admits {ip}"),
    }
    if let Ok(target) = scoped.authorize_addresses(resolved, &[]) {
        assert!(!target.addresses().is_empty());
        for address in target.addresses() {
            assert_eq!(classify(address.ip()), AddressClass::Public);
            assert_eq!(address.port(), to.port());
            if let IpAddr::V4(v4) = address.ip() {
                assert_ne!(v4.octets()[..3], [93, 184, 216]);
            }
        }
    }
}

fn check_rule_invariants(host: &str) {
    let input = ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Subdomains,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: false,
        note: None,
    };
    if let Ok(accepted) = validate_rule(&input) {
        assert!(
            !is_public_suffix(&accepted.host),
            "accepted subdomain include is a public suffix: {}",
            accepted.host
        );
        let revalidated = validate_rule(&accepted);
        assert_eq!(revalidated, Ok(accepted));
    }
}

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(3, |&b| b == b'\n');
    let url = parts.next().unwrap_or_default();
    let location = parts.next().unwrap_or_default();
    let resolved = addresses(parts.next().unwrap_or_default());
    let Ok(url) = std::str::from_utf8(url) else {
        return;
    };
    check_rule_invariants(url);
    let Ok(to) = Destination::parse(url) else {
        return;
    };
    check_rule_invariants(&to.host().to_string());
    let scope = scope();
    check(&scope, &to, &resolved);
    if let Ok(location) = std::str::from_utf8(location)
        && let Ok(next) = to.join(location)
    {
        check_rule_invariants(&next.host().to_string());
        check(&scope, &next, &resolved);
    }
});
