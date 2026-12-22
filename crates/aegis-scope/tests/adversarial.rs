#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aegis_model::{HostKind, ProjectId, RuleAction, Scheme, ScopeRule, ScopeRuleInput};
use aegis_scope::{
    AddressClass, Denied, Destination, Host, MAX_RULES, ParseError, RuleError, Scope, classify,
    embedded_ipv4, validate_rule,
};
use proptest::prelude::*;

fn test_project_id() -> ProjectId {
    ProjectId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap()
}

fn rule_input(action: RuleAction, host_kind: HostKind, host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action,
        scheme: None,
        host_kind,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: false,
        note: None,
    }
}

fn include_exact(host: &str) -> ScopeRuleInput {
    rule_input(RuleAction::Include, HostKind::Exact, host)
}

fn include_subdomains(domain: &str) -> ScopeRuleInput {
    rule_input(RuleAction::Include, HostKind::Subdomains, domain)
}

fn include_cidr(cidr: &str) -> ScopeRuleInput {
    rule_input(RuleAction::Include, HostKind::Cidr, cidr)
}

fn exclude_exact(host: &str) -> ScopeRuleInput {
    rule_input(RuleAction::Exclude, HostKind::Exact, host)
}

fn exclude_subdomains(domain: &str) -> ScopeRuleInput {
    rule_input(RuleAction::Exclude, HostKind::Subdomains, domain)
}

fn exclude_cidr(cidr: &str) -> ScopeRuleInput {
    rule_input(RuleAction::Exclude, HostKind::Cidr, cidr)
}

fn with_scheme(mut rule: ScopeRuleInput, scheme: Scheme) -> ScopeRuleInput {
    rule.scheme = Some(scheme);
    rule
}

fn with_port(mut rule: ScopeRuleInput, port: u16) -> ScopeRuleInput {
    rule.port = Some(port);
    rule
}

fn with_path(mut rule: ScopeRuleInput, prefix: &str) -> ScopeRuleInput {
    rule.path_prefix = Some(prefix.to_owned());
    rule
}

fn with_allow_private(mut rule: ScopeRuleInput) -> ScopeRuleInput {
    rule.allow_private = true;
    rule
}

fn build_scope(inputs: Vec<ScopeRuleInput>) -> Scope {
    let rules: Vec<ScopeRule> = inputs
        .into_iter()
        .enumerate()
        .map(|(i, rule)| ScopeRule {
            id: i64::try_from(i + 1).unwrap(),
            rule,
        })
        .collect();
    Scope::new(test_project_id(), 1, &rules).unwrap()
}

fn parse(url: &str) -> Destination {
    Destination::parse(url).unwrap()
}

fn public_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
}

fn public_ip_2() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))
}

// ---------------------------------------------------------------------------
// 1. Default deny, empty scope, and invalid rule sets
// ---------------------------------------------------------------------------

#[test]
fn empty_scope_denies_everything() {
    let scope = build_scope(vec![]);
    for url in [
        "https://example.com/",
        "http://93.184.216.34/",
        "http://127.0.0.1/",
        "https://[::1]/",
    ] {
        assert_eq!(scope.admit(&parse(url)).unwrap_err(), Denied::NoRules);
    }
}

#[test]
fn exclude_only_scope_denies_everything() {
    let scope = build_scope(vec![exclude_exact("evil.test")]);
    assert_eq!(
        scope.admit(&parse("https://example.com/")).unwrap_err(),
        Denied::NotIncluded
    );
    assert_eq!(
        scope.admit(&parse("https://evil.test/")).unwrap_err(),
        Denied::Excluded
    );
}

#[test]
fn unmatched_scheme_port_or_host_is_denied() {
    let scope = build_scope(vec![with_port(
        with_scheme(include_exact("example.com"), Scheme::Https),
        8443,
    )]);
    assert_eq!(
        scope.admit(&parse("http://example.com:8443/")).unwrap_err(),
        Denied::NotIncluded
    );
    assert_eq!(
        scope.admit(&parse("https://example.com/")).unwrap_err(),
        Denied::NotIncluded
    );
    assert_eq!(
        scope.admit(&parse("https://other.com:8443/")).unwrap_err(),
        Denied::NotIncluded
    );
    assert!(scope.admit(&parse("https://example.com:8443/")).is_ok());
}

#[test]
fn scope_with_any_invalid_rule_fails_to_construct() {
    let rules = vec![
        ScopeRule {
            id: 1,
            rule: include_exact("example.com"),
        },
        ScopeRule {
            id: 2,
            rule: exclude_exact("bad host"),
        },
    ];
    assert_eq!(
        Scope::new(test_project_id(), 1, &rules).unwrap_err(),
        RuleError::Host
    );
}

#[test]
fn scope_enforces_max_rules_limit() {
    let rules: Vec<ScopeRule> = (0..=MAX_RULES)
        .map(|i| ScopeRule {
            id: i64::try_from(i + 1).unwrap(),
            rule: include_exact(&format!("h{i}.example.com")),
        })
        .collect();
    assert_eq!(
        Scope::new(test_project_id(), 1, &rules).unwrap_err(),
        RuleError::TooMany
    );
}

// ---------------------------------------------------------------------------
// 2. Exclude precedence (S-01 / Scope evaluation #1)
// ---------------------------------------------------------------------------

#[test]
fn broad_exclude_beats_more_specific_include() {
    let scope = build_scope(vec![
        with_path(
            with_port(
                with_scheme(include_exact("api.example.com"), Scheme::Https),
                8443,
            ),
            "/v1/items",
        ),
        exclude_subdomains("example.com"),
    ]);
    assert_eq!(
        scope
            .admit(&parse("https://api.example.com:8443/v1/items/1"))
            .unwrap_err(),
        Denied::Excluded
    );
}

#[test]
fn exact_and_cidr_excludes_beat_includes() {
    let scope = build_scope(vec![
        include_exact("example.com"),
        exclude_exact("example.com"),
        include_exact("93.184.216.34"),
        exclude_cidr("93.184.216.0/24"),
    ]);
    assert_eq!(
        scope.admit(&parse("https://example.com/")).unwrap_err(),
        Denied::Excluded
    );
    assert_eq!(
        scope.admit(&parse("https://93.184.216.34/")).unwrap_err(),
        Denied::Excluded
    );
}

#[test]
fn rule_validation_rejects_allow_private_on_exclude() {
    let mut bad = exclude_exact("example.com");
    bad.allow_private = true;
    assert_eq!(
        validate_rule(&bad).unwrap_err(),
        RuleError::PrivateOnExclude
    );
}

// ---------------------------------------------------------------------------
// 3. Subdomain look-alikes, trailing dots, and case
// ---------------------------------------------------------------------------

#[test]
fn subdomain_rule_rejects_lookalikes_and_apex() {
    let scope = build_scope(vec![include_subdomains("example.com")]);
    for denied in [
        "https://example.com/",
        "https://evil-example.com/",
        "https://example.com.evil.test/",
        "https://notexample.com/",
        "https://exampleXcom/",
    ] {
        assert_eq!(
            scope.admit(&parse(denied)).unwrap_err(),
            Denied::NotIncluded,
            "{denied}"
        );
    }
    assert!(scope.admit(&parse("https://api.example.com/")).is_ok());
    assert!(scope.admit(&parse("https://a.b.example.com/")).is_ok());
}

#[test]
fn exact_rule_does_not_include_subdomains() {
    let scope = build_scope(vec![include_exact("example.com")]);
    assert_eq!(
        scope.admit(&parse("https://sub.example.com/")).unwrap_err(),
        Denied::NotIncluded
    );
}

#[test]
fn wildcard_and_single_label_subdomain_rules_are_rejected() {
    assert_eq!(
        validate_rule(&include_exact("*.example.com")).unwrap_err(),
        RuleError::Wildcard
    );
    assert_eq!(
        validate_rule(&include_subdomains("*.example.com")).unwrap_err(),
        RuleError::Wildcard
    );
    assert_eq!(
        validate_rule(&include_subdomains("com")).unwrap_err(),
        RuleError::TooBroadDomain
    );
    assert_eq!(
        validate_rule(&include_subdomains("127.0.0.1")).unwrap_err(),
        RuleError::Host
    );
}

#[test]
fn trailing_dots_canonicalise_and_cannot_bypass_excludes() {
    let scope = build_scope(vec![
        include_subdomains("example.com"),
        exclude_exact("admin.example.com"),
    ]);
    assert_eq!(
        scope
            .admit(&parse("https://admin.example.com./"))
            .unwrap_err(),
        Denied::Excluded
    );
    assert_eq!(
        scope.admit(&parse("https://example.com./")).unwrap_err(),
        Denied::NotIncluded
    );

    let canonical = parse("https://api.example.com./");
    assert_eq!(
        canonical.host(),
        &Host::Domain("api.example.com".to_owned())
    );
    assert_eq!(canonical.url(), "https://api.example.com/");

    assert_eq!(
        Destination::parse("https://example.com../").unwrap_err(),
        ParseError::Host
    );
    assert_eq!(
        Destination::parse("https://./").unwrap_err(),
        ParseError::Host
    );
    assert_eq!(
        Destination::parse("https://93.184.216.34./").unwrap_err(),
        ParseError::AmbiguousAddress
    );
}

#[test]
fn scheme_and_host_case_cannot_bypass_excludes() {
    let scope = build_scope(vec![
        include_subdomains("example.com"),
        exclude_exact("ADMIN.EXAMPLE.COM"),
    ]);
    assert_eq!(
        scope
            .admit(&parse("HTTPS://AdMiN.eXaMpLe.CoM/"))
            .unwrap_err(),
        Denied::Excluded
    );
    let d = parse("HTTP://API.EXAMPLE.COM/");
    assert_eq!(d.scheme(), Scheme::Http);
    assert_eq!(d.host(), &Host::Domain("api.example.com".to_owned()));
}

// ---------------------------------------------------------------------------
// 4. IDN homographs, punycode, fullwidth, and ideographic-dot hosts (N4)
// ---------------------------------------------------------------------------

#[test]
fn idn_homograph_does_not_match_ascii_rule() {
    let scope = build_scope(vec![
        include_exact("example.com"),
        include_subdomains("example.com"),
    ]);
    // Cyrillic small letter 'а' (U+0430) homograph for Latin 'a'.
    let homograph = parse("https://ex\u{0430}mple.com/");
    assert_ne!(homograph.host(), &Host::Domain("example.com".to_owned()));
    assert_eq!(scope.admit(&homograph).unwrap_err(), Denied::NotIncluded);

    let sub_homograph = parse("https://sub.ex\u{0430}mple.com/");
    assert_eq!(
        scope.admit(&sub_homograph).unwrap_err(),
        Denied::NotIncluded
    );

    let puny = format!("https://{}/", homograph.host());
    assert_eq!(scope.admit(&parse(&puny)).unwrap_err(), Denied::NotIncluded);
}

#[test]
fn idn_and_punycode_canonicalise_identically_for_excludes() {
    let unicode_host = "ex\u{0430}mple.com";
    let validated = validate_rule(&exclude_exact(unicode_host)).unwrap();
    let punycode_host = validated.host.clone();
    assert!(punycode_host.starts_with("xn--"));

    let scope_from_unicode = build_scope(vec![
        include_exact(&punycode_host),
        exclude_exact(unicode_host),
    ]);
    assert_eq!(
        scope_from_unicode
            .admit(&parse(&format!("https://{punycode_host}/")))
            .unwrap_err(),
        Denied::Excluded
    );
    assert_eq!(
        scope_from_unicode
            .admit(&parse(&format!("https://{unicode_host}/")))
            .unwrap_err(),
        Denied::Excluded
    );

    assert_eq!(
        Destination::parse("https://xn--invalid-99999999999999.com/").unwrap_err(),
        ParseError::Host
    );
}

#[test]
fn fullwidth_and_ideographic_dot_hosts_cannot_bypass_scope_or_ip_checks() {
    // Fullwidth IPv4 digits and ideographic dots must be refused as ambiguous.
    for bad_ip in [
        "http://\u{ff11}\u{ff12}\u{ff17}.\u{ff10}.\u{ff10}.\u{ff11}/",
        "http://127\u{3002}0\u{3002}0\u{3002}1/",
        "http://127\u{ff0e}0\u{ff0e}0\u{ff0e}1/",
        "http://127\u{ff61}0\u{ff61}0\u{ff61}1/",
        "http://\u{ff11}\u{ff12}\u{ff17}\u{3002}\u{ff10}\u{3002}\u{ff10}\u{3002}\u{ff11}/",
    ] {
        assert_eq!(
            Destination::parse(bad_ip).unwrap_err(),
            ParseError::AmbiguousAddress,
            "{bad_ip}"
        );
    }

    // Fullwidth and ideographic-dot domains canonicalise to ASCII so excludes catch them
    // and unrelated includes reject them.
    let scope = build_scope(vec![
        include_exact("allowed.example"),
        exclude_exact("example.com"),
    ]);
    for tricky_domain in [
        "https://\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.com/",
        "https://example\u{3002}com/",
        "https://example\u{ff0e}com/",
        "https://example\u{ff61}com/",
    ] {
        let dest = parse(tricky_domain);
        assert_eq!(dest.host(), &Host::Domain("example.com".to_owned()));
        assert_eq!(
            scope.admit(&dest).unwrap_err(),
            Denied::Excluded,
            "{tricky_domain}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Decimal, octal, hex, and short IPv4 forms (N4)
// ---------------------------------------------------------------------------

#[test]
fn ambiguous_ipv4_encodings_are_rejected() {
    for raw in [
        "http://2130706433/",
        "http://3232235777/",
        "http://0/",
        "http://0177.0.0.1/",
        "http://0177.0000.0000.0001/",
        "http://127.0.0.01/",
        "http://127.00.0.1/",
        "http://127.0.0.08/",
        "http://0x7f000001/",
        "http://0X7F000001/",
        "http://0x7f.0.0.1/",
        "http://127.0.0.0x1/",
        "http://0x7f.0x0.0x0.0x1/",
        "http://127.0.0.0x/",
        "http://127.1/",
        "http://127.0.1/",
        "http://10.1/",
        "http://192.168.1/",
        "http://999.999.999.999/",
        "http://127.0.0.1./",
    ] {
        assert_eq!(
            Destination::parse(raw).unwrap_err(),
            ParseError::AmbiguousAddress,
            "{raw}"
        );
    }
}

// ---------------------------------------------------------------------------
// 6. IPv4-mapped/compatible IPv6, NAT64, 6to4, and zone IDs (N3)
// ---------------------------------------------------------------------------

#[test]
fn ipv4_mapped_ipv6_and_zone_ids_are_rejected_at_parse() {
    for mapped in [
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:7f00:1]/",
        "http://[0:0:0:0:0:ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:93.184.216.34]/",
    ] {
        assert_eq!(
            Destination::parse(mapped).unwrap_err(),
            ParseError::MappedAddress,
            "{mapped}"
        );
    }

    for zone in [
        "http://[fe80::1%eth0]/",
        "http://[fe80::1%25eth0]/",
        "http://[::1%lo]/",
    ] {
        assert_eq!(
            Destination::parse(zone).unwrap_err(),
            ParseError::Host,
            "{zone}"
        );
    }

    let mut mapped_cidr = exclude_cidr("::ffff:10.0.0.0/104");
    assert_eq!(validate_rule(&mapped_cidr).unwrap_err(), RuleError::Cidr);
    mapped_cidr.host = "::ffff:127.0.0.1".to_owned();
    mapped_cidr.host_kind = HostKind::Exact;
    assert_eq!(validate_rule(&mapped_cidr).unwrap_err(), RuleError::Host);
}

#[test]
fn ipv4_compatible_ipv6_is_forbidden() {
    let scope = build_scope(vec![with_allow_private(include_cidr("::/16"))]);
    for compat in ["http://[::127.0.0.1]/", "http://[::93.184.216.34]/"] {
        let dest = parse(compat);
        let Host::Ip(ip) = *dest.host() else {
            panic!("expected IP host");
        };
        assert_eq!(classify(ip), AddressClass::Reserved);
        let req = scope.admit(&dest).unwrap();
        assert_eq!(
            req.authorize_addresses(&[ip], &[]).unwrap_err(),
            Denied::ForbiddenAddress(ip)
        );
    }
}

#[test]
fn nat64_and_6to4_are_classified_and_checked_like_carried_ipv4() {
    assert_eq!(
        embedded_ipv4("64:ff9b::127.0.0.1".parse().unwrap()),
        Some(Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(
        embedded_ipv4("2002:7f00:0001::".parse().unwrap()),
        Some(Ipv4Addr::new(127, 0, 0, 1))
    );

    let scope = build_scope(vec![include_exact("example.com")]);
    for internal_v6 in [
        "64:ff9b::127.0.0.1",
        "64:ff9b::10.0.0.1",
        "64:ff9b::169.254.169.254",
        "2002:7f00:0001::",
        "2002:0a00:0001::",
        "2002:a9fe:a9fe::",
    ] {
        let ip: IpAddr = internal_v6.parse().unwrap();
        let req = scope.admit(&parse("https://example.com/")).unwrap();
        assert_eq!(
            req.authorize_addresses(&[ip], &[]).unwrap_err(),
            Denied::PrivateAddress(ip),
            "{internal_v6}"
        );
    }

    for forbidden_v6 in [
        "64:ff9b::0.0.0.0",
        "64:ff9b::224.0.0.1",
        "64:ff9b::192.0.2.1",
        "64:ff9b:1::127.0.0.1",
        "2002:0000:0000::",
        "2002:e000:0001::",
        "2002:c000:0201::",
    ] {
        let ip: IpAddr = forbidden_v6.parse().unwrap();
        let req = scope.admit(&parse("https://example.com/")).unwrap();
        assert_eq!(
            req.authorize_addresses(&[ip], &[]).unwrap_err(),
            Denied::ForbiddenAddress(ip),
            "{forbidden_v6}"
        );
    }

    // CIDR exclude on carried IPv4 rejects NAT64 and 6to4 public equivalents.
    let scope_with_exclude = build_scope(vec![
        include_exact("example.com"),
        exclude_cidr("93.184.216.0/24"),
    ]);
    for carried_excluded in ["64:ff9b::93.184.216.34", "2002:5db8:d822::"] {
        let ip: IpAddr = carried_excluded.parse().unwrap();
        let req = scope_with_exclude
            .admit(&parse("https://example.com/"))
            .unwrap();
        assert_eq!(
            req.authorize_addresses(&[ip], &[]).unwrap_err(),
            Denied::ExcludedAddress(ip),
            "{carried_excluded}"
        );
    }
}

// ---------------------------------------------------------------------------
// 7. Userinfo tricks, forbidden characters, percent-encoded hosts, ports, schemes
// ---------------------------------------------------------------------------

#[test]
fn userinfo_tricks_are_rejected() {
    for raw in [
        "https://example.com@evil.com/",
        "https://user:pass@example.com/",
        "https://@example.com/",
        "https://user%40evil.com@example.com/",
    ] {
        assert_eq!(
            Destination::parse(raw).unwrap_err(),
            ParseError::Userinfo,
            "{raw}"
        );
    }

    assert_eq!(
        Destination::parse("https://example.com%40evil.com/").unwrap_err(),
        ParseError::Host
    );

    // '@' after '?' or '#' is query/fragment, never authority.
    let frag = parse("https://example.com#@evil.com/");
    assert_eq!(frag.host(), &Host::Domain("example.com".to_owned()));
    assert_eq!(frag.url(), "https://example.com/");

    let query = parse("https://example.com?@evil.com");
    assert_eq!(query.host(), &Host::Domain("example.com".to_owned()));
    assert_eq!(query.url(), "https://example.com/?@evil.com");
}

#[test]
fn backslashes_tabs_newlines_spaces_and_percent_encoded_hosts_are_rejected() {
    for forbidden in [
        "https://example.com\\@evil.com/",
        "https://evil.com\\example.com/",
        "https://example.com/..\\admin",
        "https://example.com\t/",
        "https://example.com\n/",
        "https://example.com\r/",
        "https://example.com/\0",
        "https:// example.com/",
        "https://example.com/a b",
    ] {
        assert_eq!(
            Destination::parse(forbidden).unwrap_err(),
            ParseError::ForbiddenCharacter,
            "{forbidden}"
        );
    }

    for encoded_host in [
        "https://%65xample.com/",
        "https://example%2ecom/",
        "https://example.com%2f/",
        "https://127.0.0.%31/",
        "https://[::%31]/",
    ] {
        assert_eq!(
            Destination::parse(encoded_host).unwrap_err(),
            ParseError::Host,
            "{encoded_host}"
        );
    }
}

#[test]
fn invalid_ports_are_rejected() {
    for bad_port in [
        "https://example.com:0/",
        "https://example.com:65536/",
        "https://example.com:0443/",
        "https://example.com:0080/",
        "https://example.com:/",
        "https://example.com:+443/",
        "https://example.com:abc/",
        "https://[::1]:0/",
        "https://[::1]:65536/",
        "https://[::1]:0443/",
        "https://[::1]:/",
    ] {
        assert_eq!(
            Destination::parse(bad_port).unwrap_err(),
            ParseError::Port,
            "{bad_port}"
        );
    }

    assert_eq!(
        validate_rule(&with_port(include_exact("example.com"), 0)).unwrap_err(),
        RuleError::Port
    );
}

#[test]
fn non_http_schemes_and_scheme_relative_urls_are_rejected() {
    for bad_scheme in [
        "",
        "ftp://example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ws://example.com/",
        "wss://example.com/",
        "gopher://example.com/",
        "http:example.com",
        "//example.com/",
    ] {
        assert_eq!(
            Destination::parse(bad_scheme).unwrap_err(),
            ParseError::Scheme,
            "{bad_scheme}"
        );
    }
}

// ---------------------------------------------------------------------------
// 8. CIDR includes vs names, direct-IP bypass, CIDR excludes, mixed DNS (S-04, S-05, N2, N3)
// ---------------------------------------------------------------------------

#[test]
fn cidr_include_never_admits_hostname() {
    let scope = build_scope(vec![
        with_allow_private(include_cidr("93.184.216.0/24")),
        with_allow_private(include_cidr("127.0.0.0/8")),
        with_allow_private(include_cidr("2001:4860::/32")),
    ]);
    assert_eq!(
        scope.admit(&parse("https://example.com/")).unwrap_err(),
        Denied::NotIncluded
    );
    assert_eq!(
        scope.admit(&parse("http://localhost/")).unwrap_err(),
        Denied::NotIncluded
    );
    assert!(scope.admit(&parse("https://93.184.216.34/")).is_ok());
    assert!(scope.admit(&parse("http://127.0.0.1/")).is_ok());
}

#[test]
fn direct_ip_does_not_bypass_name_rule_and_mismatch_is_refused() {
    let scope = build_scope(vec![
        include_exact("example.com"),
        include_subdomains("example.com"),
    ]);
    assert_eq!(
        scope.admit(&parse("https://93.184.216.34/")).unwrap_err(),
        Denied::NotIncluded
    );

    let ip_scope = build_scope(vec![include_exact("93.184.216.34")]);
    assert_eq!(
        ip_scope.admit(&parse("https://example.com/")).unwrap_err(),
        Denied::NotIncluded
    );

    let req = ip_scope.admit(&parse("https://93.184.216.34/")).unwrap();
    assert_eq!(
        req.authorize_addresses(&[public_ip_2()], &[]).unwrap_err(),
        Denied::AddressMismatch(public_ip_2())
    );
}

#[test]
fn cidr_and_exact_ip_excludes_apply_to_resolved_addresses() {
    let scope = build_scope(vec![
        include_exact("example.com"),
        exclude_cidr("93.184.216.0/24"),
        exclude_exact("198.51.100.10"),
        exclude_exact("1.1.1.1"),
    ]);
    let req = scope.admit(&parse("https://example.com/")).unwrap();
    assert_eq!(
        req.authorize_addresses(&[public_ip()], &[]).unwrap_err(),
        Denied::ExcludedAddress(public_ip())
    );

    let req2 = scope.admit(&parse("https://example.com/")).unwrap();
    let one: IpAddr = "1.1.1.1".parse().unwrap();
    assert_eq!(
        req2.authorize_addresses(&[one], &[]).unwrap_err(),
        Denied::ExcludedAddress(one)
    );

    // IPv4-mapped IPv6 DNS answer is also caught by IPv4 CIDR exclude.
    let req3 = scope.admit(&parse("https://example.com/")).unwrap();
    let mapped_v4: IpAddr = "::ffff:93.184.216.34".parse().unwrap();
    assert_eq!(
        req3.authorize_addresses(&[mapped_v4], &[]).unwrap_err(),
        Denied::ExcludedAddress(public_ip())
    );
}

#[test]
fn mixed_public_and_private_dns_answers_fail_closed() {
    let scope = build_scope(vec![include_exact("example.com")]);
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let rfc1918: IpAddr = "10.0.0.1".parse().unwrap();
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    let unspecified: IpAddr = "0.0.0.0".parse().unwrap();

    for (first, second, expected) in [
        (public_ip(), loopback, Denied::PrivateAddress(loopback)),
        (loopback, public_ip(), Denied::PrivateAddress(loopback)),
        (public_ip(), rfc1918, Denied::PrivateAddress(rfc1918)),
        (public_ip(), metadata, Denied::PrivateAddress(metadata)),
        (
            public_ip(),
            "::ffff:127.0.0.1".parse().unwrap(),
            Denied::PrivateAddress(loopback),
        ),
        (
            public_ip(),
            unspecified,
            Denied::ForbiddenAddress(unspecified),
        ),
    ] {
        let req = scope.admit(&parse("https://example.com/")).unwrap();
        assert_eq!(
            req.authorize_addresses(&[first, second], &[]).unwrap_err(),
            expected
        );
    }

    let empty_req = scope.admit(&parse("https://example.com/")).unwrap();
    assert_eq!(
        empty_req.authorize_addresses(&[], &[]).unwrap_err(),
        Denied::NoAddress
    );
}

#[test]
fn allow_private_comes_only_from_most_specific_matching_include_and_never_allows_own_listener() {
    let scope = build_scope(vec![
        with_allow_private(include_subdomains("example.com")),
        include_exact("api.example.com"),
    ]);
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();

    // More specific include on api.example.com does NOT have allow_private.
    let req_api = scope.admit(&parse("https://api.example.com/")).unwrap();
    assert_eq!(
        req_api.authorize_addresses(&[loopback], &[]).unwrap_err(),
        Denied::PrivateAddress(loopback)
    );

    // Equal specificity: stricter (allow_private = false) wins.
    let tie_scope = build_scope(vec![
        with_allow_private(include_exact("tie.example.com")),
        include_exact("tie.example.com"),
    ]);
    let req_tie = tie_scope.admit(&parse("https://tie.example.com/")).unwrap();
    assert_eq!(
        req_tie.authorize_addresses(&[loopback], &[]).unwrap_err(),
        Denied::PrivateAddress(loopback)
    );

    // Even with allow_private = true, own listeners are refused on every loopback alias.
    let priv_scope = build_scope(vec![with_allow_private(include_subdomains("example.com"))]);
    let own_v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let own_wildcard: SocketAddr = "0.0.0.0:8443".parse().unwrap();

    let req1 = priv_scope
        .admit(&parse("https://dev.example.com/"))
        .unwrap();
    assert_eq!(
        req1.authorize_addresses(&["127.0.0.2".parse().unwrap()], &[own_v4])
            .unwrap_err(),
        Denied::OwnListener("127.0.0.2".parse().unwrap())
    );

    let req2 = priv_scope
        .admit(&parse("https://dev.example.com/"))
        .unwrap();
    assert_eq!(
        req2.authorize_addresses(&["::1".parse().unwrap()], &[own_v4])
            .unwrap_err(),
        Denied::OwnListener("::1".parse().unwrap())
    );

    let req3 = priv_scope
        .admit(&parse("https://dev.example.com:8443/"))
        .unwrap();
    assert_eq!(
        req3.authorize_addresses(&[loopback], &[own_wildcard])
            .unwrap_err(),
        Denied::OwnListener(loopback)
    );

    let own_v6: SocketAddr = "[::1]:443".parse().unwrap();
    let req4 = priv_scope
        .admit(&parse("https://dev.example.com/"))
        .unwrap();
    assert_eq!(
        req4.authorize_addresses(&[loopback], &[own_v6])
            .unwrap_err(),
        Denied::OwnListener(loopback)
    );

    let own_v6_wildcard: SocketAddr = "[::]:8443".parse().unwrap();
    let req5 = priv_scope
        .admit(&parse("https://dev.example.com:8443/"))
        .unwrap();
    assert_eq!(
        req5.authorize_addresses(&["::1".parse().unwrap()], &[own_v6_wildcard])
            .unwrap_err(),
        Denied::OwnListener("::1".parse().unwrap())
    );
}

// ---------------------------------------------------------------------------
// 9. Every special address range in IPv4 and IPv6
// ---------------------------------------------------------------------------

#[test]
fn classifies_every_ipv4_special_range() {
    let cases = [
        ("0.0.0.0", AddressClass::Unspecified),
        ("0.255.255.255", AddressClass::Unspecified),
        ("10.0.0.1", AddressClass::Private),
        ("10.255.255.254", AddressClass::Private),
        ("100.64.0.1", AddressClass::Private),
        ("100.127.255.254", AddressClass::Private),
        ("100.63.255.255", AddressClass::Public),
        ("100.128.0.0", AddressClass::Public),
        ("127.0.0.1", AddressClass::Loopback),
        ("127.255.255.254", AddressClass::Loopback),
        ("169.254.0.1", AddressClass::LinkLocal),
        ("169.254.169.254", AddressClass::LinkLocal),
        ("172.15.255.255", AddressClass::Public),
        ("172.16.0.1", AddressClass::Private),
        ("172.31.255.254", AddressClass::Private),
        ("172.32.0.1", AddressClass::Public),
        ("192.0.0.1", AddressClass::Reserved),
        ("192.0.2.1", AddressClass::Reserved),
        ("192.88.99.1", AddressClass::Reserved),
        ("192.168.0.1", AddressClass::Private),
        ("192.168.255.254", AddressClass::Private),
        ("198.18.0.1", AddressClass::Reserved),
        ("198.19.255.254", AddressClass::Reserved),
        ("198.51.100.1", AddressClass::Reserved),
        ("203.0.113.1", AddressClass::Reserved),
        ("224.0.0.1", AddressClass::Multicast),
        ("239.255.255.255", AddressClass::Multicast),
        ("240.0.0.1", AddressClass::Reserved),
        ("255.255.255.255", AddressClass::Reserved),
        ("1.1.1.1", AddressClass::Public),
        ("93.184.216.34", AddressClass::Public),
    ];

    let priv_scope = build_scope(vec![with_allow_private(include_exact("example.com"))]);
    for (addr, expected) in cases {
        let ip: IpAddr = addr.parse().unwrap();
        assert_eq!(classify(ip), expected, "{addr}");
        let req = priv_scope.admit(&parse("https://example.com/")).unwrap();
        let res = req.authorize_addresses(&[ip], &[]);
        if expected.never_allowed() {
            assert_eq!(res.unwrap_err(), Denied::ForbiddenAddress(ip), "{addr}");
        } else {
            assert!(res.is_ok(), "{addr} should succeed with allow_private");
        }
    }
}

#[test]
fn classifies_every_ipv6_special_range() {
    let cases = [
        ("::", AddressClass::Unspecified),
        ("::1", AddressClass::Loopback),
        ("::ffff:0.0.0.0", AddressClass::Unspecified),
        ("::ffff:127.0.0.1", AddressClass::Loopback),
        ("::ffff:10.0.0.1", AddressClass::Private),
        ("::ffff:169.254.169.254", AddressClass::LinkLocal),
        ("::ffff:224.0.0.1", AddressClass::Multicast),
        ("::ffff:192.0.2.1", AddressClass::Reserved),
        ("::ffff:93.184.216.34", AddressClass::Public),
        ("::127.0.0.1", AddressClass::Reserved),
        ("::93.184.216.34", AddressClass::Reserved),
        ("64:ff9b::127.0.0.1", AddressClass::Loopback),
        ("64:ff9b::10.0.0.1", AddressClass::Private),
        ("64:ff9b::169.254.169.254", AddressClass::LinkLocal),
        ("64:ff9b::93.184.216.34", AddressClass::Public),
        ("64:ff9b:1::1", AddressClass::Reserved),
        ("100::1", AddressClass::Reserved),
        ("2001::1", AddressClass::Reserved),
        ("2001:1::1", AddressClass::Reserved),
        ("2001:2::1", AddressClass::Reserved),
        ("2001:10::1", AddressClass::Reserved),
        ("2001:20::1", AddressClass::Reserved),
        ("2001:db8::1", AddressClass::Reserved),
        ("2002:7f00:1::", AddressClass::Loopback),
        ("2002:0a00:1::", AddressClass::Private),
        ("2002:a9fe:a9fe::", AddressClass::LinkLocal),
        ("2002:5db8:d822::", AddressClass::Public),
        ("3fff::1", AddressClass::Reserved),
        ("5f00::1", AddressClass::Reserved),
        ("fc00::1", AddressClass::Private),
        ("fd12:3456:789a::1", AddressClass::Private),
        ("fe80::1", AddressClass::LinkLocal),
        ("febf::1", AddressClass::LinkLocal),
        ("fec0::1", AddressClass::Reserved),
        ("ff02::1", AddressClass::Multicast),
        ("ff0e::1", AddressClass::Multicast),
        ("1000::1", AddressClass::Reserved),
        ("4000::1", AddressClass::Reserved),
        ("2606:4700:4700::1111", AddressClass::Public),
    ];

    for (addr, expected) in cases {
        let ip: IpAddr = addr.parse().unwrap();
        assert_eq!(classify(ip), expected, "{addr}");
    }
}

// ---------------------------------------------------------------------------
// 10. Path-prefix rules against ambiguous / non-canonical paths (Scope eval #5, N4)
// ---------------------------------------------------------------------------

#[test]
fn non_canonical_paths_never_match_path_limited_include_and_match_every_exclude() {
    let non_canonical_paths = [
        "/api/../api/users",
        "/api/./users",
        "/api/%2e/users",
        "/api/%2E%2E/users",
        "/api%2fusers",
        "/api%2Fusers",
        "/api%252fusers",
        "/api/%61dmin",
        "/api/%2D",
        "/api/%7E",
        "/api;jsessionid=1/users",
        "/api%3b/users",
        "/api//users",
        "//api/users",
        "/api/%00",
        "/api/%7f",
        "/api/%zz",
    ];

    // Path-limited include denies all non-canonical paths.
    let limited_include = build_scope(vec![with_path(include_exact("example.com"), "/api")]);
    for path in non_canonical_paths {
        let url = format!("https://example.com{path}");
        assert_eq!(
            limited_include.admit(&parse(&url)).unwrap_err(),
            Denied::NotIncluded,
            "{url}"
        );
    }

    // Whole-origin include + path-limited exclude: non-canonical paths match the exclude!
    let with_exclude = build_scope(vec![
        include_exact("example.com"),
        with_path(exclude_exact("example.com"), "/admin"),
    ]);
    for path in [
        "/public/../admin",
        "/public/./x",
        "/public/%2e%2e/admin",
        "/public%2fadmin",
        "/public%252fadmin",
        "/public;x=1",
        "/public//x",
        "/%70ublic",
    ] {
        let url = format!("https://example.com{path}");
        assert_eq!(
            with_exclude.admit(&parse(&url)).unwrap_err(),
            Denied::Excluded,
            "{url}"
        );
    }
}

/// E-20: a request target may hold what a URL may not. It is decided on, and
/// a rule for a path treats what servers read differently as ambiguous.
#[test]
fn a_request_target_is_decided_on_as_it_is_written() {
    let origin = parse("https://example.com/");
    let anywhere = build_scope(vec![include_exact("example.com")]);
    let limited = build_scope(vec![with_path(include_exact("example.com"), "/api")]);
    let but_logout = build_scope(vec![
        include_exact("example.com"),
        with_path(exclude_exact("example.com"), "/logout"),
    ]);
    let long = format!("/api?q={}", "a".repeat(20_000));
    for (target, in_api, not_logout) in [
        ("/api/caf\u{e9}?q=\u{65e5}", true, true),
        ("/api?f=..\\..\\win.ini", true, true),
        (long.as_str(), true, true),
        ("/api\\users", false, false),
        ("/api/../logout", false, false),
        ("/api/\t", false, false),
        ("/logout", false, false),
        ("/logout?now", false, false),
        ("logout", false, false),
        ("/logout/\u{e9}", false, false),
        ("*", false, true),
        ("", false, true),
    ] {
        let to = origin.with_target(target.as_bytes());
        assert_eq!(to.authority(), origin.authority());
        assert!(anywhere.admit(&to).is_ok(), "{target}");
        assert_eq!(limited.admit(&to).is_ok(), in_api, "{target}");
        assert_eq!(but_logout.admit(&to).is_ok(), not_logout, "{target}");
    }
}

#[test]
fn path_prefix_case_and_lookalike_boundaries() {
    let scope = build_scope(vec![
        with_path(include_exact("example.com"), "/admin"),
        with_path(exclude_exact("example.com"), "/admin/secret"),
    ]);

    assert!(scope.admit(&parse("https://example.com/admin")).is_ok());
    assert!(scope.admit(&parse("https://example.com/admin/")).is_ok());
    assert!(
        scope
            .admit(&parse("https://example.com/admin/users"))
            .is_ok()
    );

    // Look-alike prefix must not match /admin include.
    assert_eq!(
        scope
            .admit(&parse("https://example.com/administrator"))
            .unwrap_err(),
        Denied::NotIncluded
    );

    // Include path matching is case-sensitive.
    assert_eq!(
        scope
            .admit(&parse("https://example.com/ADMIN"))
            .unwrap_err(),
        Denied::NotIncluded
    );

    // Exclude path matching is case-insensitive.
    let origin_plus_exclude = build_scope(vec![
        include_exact("example.com"),
        with_path(exclude_exact("example.com"), "/admin"),
    ]);
    for bypassed in [
        "https://example.com/ADMIN",
        "https://example.com/Admin/panel",
        "https://example.com/aDmIn",
    ] {
        assert_eq!(
            origin_plus_exclude.admit(&parse(bypassed)).unwrap_err(),
            Denied::Excluded,
            "{bypassed}"
        );
    }
    // Look-alike /administrator is not under /admin exclude.
    assert!(
        origin_plus_exclude
            .admit(&parse("https://example.com/administrator"))
            .is_ok()
    );

    assert!(validate_rule(&with_path(include_exact("example.com"), "/admin/")).is_ok());

    // Non-canonical path prefixes on rules are rejected.
    for bad_prefix in [
        "admin",
        "/admin/../x",
        "/admin//x",
        "/admin%2fx",
        "/admin;x",
        "/admin?x=1",
        "/admin#x",
        "/admin x",
    ] {
        assert_eq!(
            validate_rule(&with_path(include_exact("example.com"), bad_prefix)).unwrap_err(),
            RuleError::PathPrefix,
            "{bad_prefix}"
        );
    }
}

// ---------------------------------------------------------------------------
// 11. Redirect Location resolution and revalidation (S-03, N1)
// ---------------------------------------------------------------------------

#[test]
fn redirect_locations_are_resolved_and_revalidated_against_scope() {
    let scope = build_scope(vec![with_path(
        with_scheme(include_exact("example.com"), Scheme::Https),
        "/app",
    )]);
    let base = parse("https://example.com/app/start?token=1");

    // Out-of-scope absolute redirect.
    let abs_out = base.join("https://evil.com/steal").unwrap();
    assert_eq!(scope.admit(&abs_out).unwrap_err(), Denied::NotIncluded);

    // Scheme downgrade to http.
    let downgrade = base.join("http://example.com/app/start").unwrap();
    assert_eq!(scope.admit(&downgrade).unwrap_err(), Denied::NotIncluded);

    // Scheme-relative redirect to another host or internal IP.
    let scheme_rel = base.join("//evil.com/app").unwrap();
    assert_eq!(scheme_rel.scheme(), Scheme::Https);
    assert_eq!(scope.admit(&scheme_rel).unwrap_err(), Denied::NotIncluded);

    let scheme_rel_ip = base.join("//127.0.0.1/app").unwrap();
    assert_eq!(
        scope.admit(&scheme_rel_ip).unwrap_err(),
        Denied::NotIncluded
    );

    // Relative redirect escaping /app via dot segments.
    let rel_escape = base.join("../admin").unwrap();
    assert_eq!(rel_escape.path(), "/admin");
    assert_eq!(scope.admit(&rel_escape).unwrap_err(), Denied::NotIncluded);

    // Absolute-path redirect with dot segments is also refused for path-limited include.
    let abs_dot = base.join("/app/../admin").unwrap();
    assert_eq!(scope.admit(&abs_dot).unwrap_err(), Denied::NotIncluded);

    // Relative redirect staying inside /app is admitted.
    let rel_ok = base.join("next/../step?ok=1").unwrap();
    assert_eq!(rel_ok.path(), "/app/step");
    assert!(scope.admit(&rel_ok).is_ok());

    // Dangerous or malformed Location values fail parsing.
    for bad_location in [
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "///evil.com",
        "//example.com/\\evil",
        "https://user@example.com/app",
        "https://127.0.0.1/app\nX-Injected: 1",
    ] {
        assert!(base.join(bad_location).is_err(), "{bad_location}");
    }
}

// ---------------------------------------------------------------------------
// 12. Property tests (proptest)
// ---------------------------------------------------------------------------

fn arb_scheme_text() -> impl Strategy<Value = &'static str> {
    prop_oneof![Just("http"), Just("https"), Just("HTTP"), Just("HtTpS")]
}

fn arb_domain_text() -> impl Strategy<Value = String> {
    let label = "[a-km-z][a-z0-9]{0,7}";
    let tld = "[a-zA-Z]{2,6}";
    let normal = (prop::collection::vec(label, 0..=3), tld, any::<bool>()).prop_map(
        |(mut parts, tld, trailing_dot)| {
            parts.push(tld.to_owned());
            let mut host = parts.join(".");
            if trailing_dot {
                host.push('.');
            }
            host
        },
    );
    prop_oneof![
        normal,
        Just("ex\u{0430}mple.com".to_owned()),
        Just("example\u{3002}com".to_owned()),
        Just("\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.com".to_owned()),
    ]
}

fn arb_ipv4() -> impl Strategy<Value = Ipv4Addr> {
    prop::array::uniform4(any::<u8>()).prop_map(Ipv4Addr::from)
}

fn arb_ipv6_non_mapped() -> impl Strategy<Value = Ipv6Addr> {
    prop::array::uniform8(any::<u16>()).prop_map(|mut segs| {
        if Ipv6Addr::from(segs).to_ipv4_mapped().is_some() {
            segs[5] = 0;
        }
        Ipv6Addr::from(segs)
    })
}

fn arb_host_text() -> impl Strategy<Value = String> {
    prop_oneof![
        arb_domain_text(),
        arb_ipv4().prop_map(|ip| ip.to_string()),
        arb_ipv6_non_mapped().prop_map(|ip| format!("[{ip}]")),
    ]
}

fn arb_valid_url() -> impl Strategy<Value = String> {
    (
        arb_scheme_text(),
        arb_host_text(),
        prop::option::of(1u16..=65535u16),
        prop_oneof![
            Just(String::new()),
            "/[a-zA-Z0-9._~-]{0,16}(/[a-zA-Z0-9._~-]{0,16}){0,2}"
        ],
        prop::option::of("[a-zA-Z0-9=&_-]{0,16}"),
        prop::option::of("[a-zA-Z0-9_-]{0,10}"),
    )
        .prop_map(|(scheme, host, port, path, query, frag)| {
            let mut out = format!("{scheme}://{host}");
            if let Some(p) = port {
                out.push_str(&format!(":{p}"));
            }
            out.push_str(&path);
            if let Some(q) = query {
                out.push('?');
                out.push_str(&q);
            }
            if let Some(f) = frag {
                out.push('#');
                out.push_str(&f);
            }
            out
        })
}

fn arb_candidate_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        arb_ipv4().prop_map(IpAddr::V4),
        arb_ipv6_non_mapped().prop_map(IpAddr::V6),
        arb_ipv4().prop_map(|v4| IpAddr::V6(v4.to_ipv6_mapped())),
        arb_ipv4().prop_map(|v4| {
            let [a, b, c, d] = v4.octets();
            IpAddr::V6(Ipv6Addr::new(
                0x64,
                0xff9b,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([a, b]),
                u16::from_be_bytes([c, d]),
            ))
        }),
        arb_ipv4().prop_map(|v4| {
            let [a, b, c, d] = v4.octets();
            IpAddr::V6(Ipv6Addr::new(
                0x2002,
                u16::from_be_bytes([a, b]),
                u16::from_be_bytes([c, d]),
                0,
                0,
                0,
                0,
                1,
            ))
        }),
    ]
}

proptest! {
    #[test]
    fn prop_parse_and_join_never_panic(raw in any::<String>(), loc in any::<String>()) {
        let base = parse("https://example.com/app/start?q=1");
        let _ = Destination::parse(&raw);
        let _ = base.join(&loc);
    }

    #[test]
    fn prop_canonical_url_round_trips(raw in arb_valid_url()) {
        let parsed = Destination::parse(&raw).unwrap();
        let reparsed = Destination::parse(&parsed.url()).unwrap();
        prop_assert_eq!(reparsed, parsed);
    }

    #[test]
    fn prop_empty_scope_admits_nothing(raw in arb_valid_url()) {
        let dest = Destination::parse(&raw).unwrap();
        let scope = build_scope(vec![]);
        prop_assert_eq!(scope.admit(&dest).unwrap_err(), Denied::NoRules);
    }

    #[test]
    fn prop_authorized_without_allow_private_is_always_public(
        ips in prop::collection::vec(arb_candidate_ip(), 0..=8)
    ) {
        let scope = build_scope(vec![include_exact("target.example")]);
        let req = scope.admit(&parse("https://target.example/")).unwrap();
        if let Ok(authorized) = req.authorize_addresses(&ips, &[]) {
            prop_assert!(!authorized.addresses().is_empty());
            for addr in authorized.addresses() {
                prop_assert_eq!(classify(addr.ip()), AddressClass::Public);
            }
        }
    }
}

#[test]
fn a_redirect_cannot_grow_a_url_past_the_limit() {
    let base = Destination::parse(&format!("https://example.com/{}", "a".repeat(8000))).unwrap();
    let location = format!("?{}", "b".repeat(8000));
    assert_eq!(base.join(&location), Err(aegis_scope::ParseError::TooLong));
}

#[test]
fn own_listeners_are_recognised_through_translation_prefixes() {
    let project = aegis_model::ProjectId::parse("00000000-0000-4000-8000-000000000000").unwrap();
    let rule = aegis_model::ScopeRule {
        id: 1,
        rule: aegis_model::ScopeRuleInput {
            action: aegis_model::RuleAction::Include,
            scheme: None,
            host_kind: aegis_model::HostKind::Exact,
            host: "target.test".to_owned(),
            port: None,
            path_prefix: None,
            allow_private: true,
            note: None,
        },
    };
    let scope = Scope::new(project, 1, &[rule]).unwrap();
    let to = Destination::parse("http://target.test:8080/").unwrap();
    let listeners = ["192.168.1.50:8080".parse().unwrap()];
    for translated in ["64:ff9b::c0a8:132", "2002:c0a8:132::1"] {
        let result = scope
            .admit(&to)
            .unwrap()
            .authorize_addresses(&[translated.parse().unwrap()], &listeners);
        assert!(result.is_err(), "{translated} reaches our listener");
    }
}

#[test]
fn include_ranges_wider_than_the_minimum_are_refused() {
    for cidr in ["0.0.0.0/0", "10.0.0.0/7", "::/0", "2000::/15"] {
        assert_eq!(
            validate_rule(&include_cidr(cidr)).unwrap_err(),
            RuleError::TooBroadRange,
            "{cidr}"
        );
    }
    for cidr in ["10.0.0.0/8", "2a00::/16"] {
        assert!(validate_rule(&include_cidr(cidr)).is_ok(), "{cidr}");
    }
    // Excluding everything only ever narrows the scope.
    let everything = rule_input(RuleAction::Exclude, HostKind::Cidr, "0.0.0.0/0");
    assert!(validate_rule(&everything).is_ok());
}

// ---------------------------------------------------------------------------
// 13. Public-suffix subdomain rules (SEC-2)
// ---------------------------------------------------------------------------

#[test]
fn public_suffix_subdomain_includes_are_refused() {
    for domain in [
        "co.uk",
        "com.au",
        "github.io",
        "s3.amazonaws.com",
        "blogspot.com",
        "CO.UK",
        // `parse_rule_host` strips a single trailing dot via `strip_suffix('.')`,
        // canonicalising `co.uk.` to `co.uk`, which is then caught as a public suffix.
        "co.uk.",
        "xn--55qx5d.cn",
        "\u{516c}\u{53f8}.cn",
    ] {
        assert_eq!(
            validate_rule(&include_subdomains(domain)).unwrap_err(),
            RuleError::PublicSuffix,
            "{domain}"
        );
    }

    // Single-label suffixes (`uk`, `xn--fiqs8s` for `.中国`) are public suffixes,
    // but the two-label check (`name.contains('.')`) runs before `is_public_suffix`,
    // so `validate_rule` refuses them with `RuleError::TooBroadDomain`.
    for single_label_suffix in ["uk", "xn--fiqs8s"] {
        assert!(aegis_scope::is_public_suffix(single_label_suffix));
        assert_eq!(
            validate_rule(&include_subdomains(single_label_suffix)).unwrap_err(),
            RuleError::TooBroadDomain,
            "{single_label_suffix}"
        );
    }
}

#[test]
fn registrable_domain_subdomain_includes_are_accepted() {
    for domain in [
        "example.co.uk",
        "example.com.au",
        "foo.github.io",
        "mybucket.s3.amazonaws.com",
        "example.com",
        "lab.test",
        "10.example.org",
        "xn--bcher-kva.example",
    ] {
        let validated = validate_rule(&include_subdomains(domain)).unwrap();
        assert_eq!(validated.host, domain, "{domain}");
    }
}

#[test]
fn excludes_exact_and_cidr_rules_are_unaffected_by_public_suffix_check() {
    for excluded_suffix in ["co.uk", "github.io", "s3.amazonaws.com", "CO.UK", "co.uk."] {
        assert!(
            validate_rule(&exclude_subdomains(excluded_suffix)).is_ok(),
            "{excluded_suffix}"
        );
    }

    assert!(validate_rule(&include_exact("co.uk")).is_ok());
    let exact_scope = build_scope(vec![include_exact("co.uk")]);
    assert!(exact_scope.admit(&parse("https://co.uk/")).is_ok());
    assert_eq!(
        exact_scope.admit(&parse("https://sub.co.uk/")).unwrap_err(),
        Denied::NotIncluded
    );

    assert!(validate_rule(&include_cidr("93.184.0.0/16")).is_ok());
}

#[test]
fn scope_with_public_suffix_include_fails_as_a_whole() {
    let rules = vec![
        ScopeRule {
            id: 1,
            rule: include_exact("example.com"),
        },
        ScopeRule {
            id: 2,
            rule: include_subdomains("co.uk"),
        },
    ];
    assert_eq!(
        Scope::new(test_project_id(), 1, &rules).unwrap_err(),
        RuleError::PublicSuffix
    );
}

fn arb_subdomain_host() -> impl Strategy<Value = String> {
    let psl_label = prop_oneof![
        Just("co".to_owned()),
        Just("uk".to_owned()),
        Just("com".to_owned()),
        Just("au".to_owned()),
        Just("github".to_owned()),
        Just("io".to_owned()),
        Just("blogspot".to_owned()),
        Just("s3".to_owned()),
        Just("amazonaws".to_owned()),
        Just("org".to_owned()),
    ];
    let label = prop_oneof![
        3 => "[a-z0-9-]{1,12}",
        1 => psl_label,
    ];
    prop::collection::vec(label, 1..=4).prop_map(|labels| labels.join("."))
}

proptest! {
    #[test]
    fn prop_accepted_subdomain_include_is_never_a_public_suffix(host in arb_subdomain_host()) {
        if let Ok(rule) = validate_rule(&include_subdomains(&host)) {
            prop_assert!(!aegis_scope::is_public_suffix(&rule.host));
        }
    }
}

/// ADR-0038: infrastructure that must never be a target (a callback server's
/// poll host, a payload domain) is checked against what any include rule
/// names, whatever scheme, port or path that rule is limited to.
#[test]
fn naming_checks_ignore_scheme_port_and_path_limits() {
    let host = |s: &str| parse(&format!("http://{s}/")).host().clone();
    let limited = build_scope(vec![
        with_port(include_exact("poll.test"), 9999),
        with_scheme(include_exact("other.test"), Scheme::Https),
        with_port(include_subdomains("example.org"), 8443),
        include_cidr("10.9.0.0/16"),
        exclude_exact("gone.test"),
    ]);
    assert!(limited.names_host(&host("poll.test")));
    assert!(limited.names_host(&host("other.test")));
    assert!(limited.names_host(&host("a.example.org")));
    assert!(!limited.names_host(&host("gone.test")));
    assert!(!limited.names_host(&host("elsewhere.test")));

    // A domain is named when it, or any name below it, could be a target.
    assert!(limited.names_below("example.org"));
    assert!(limited.names_below("cb.example.org"));
    assert!(limited.names_below("test") && limited.names_below("poll.test"));
    assert!(!limited.names_below("cb.example.net"));
    assert!(!limited.names_below("example.org.evil"));

    // Addresses, including the IPv4 an IPv6 address carries.
    let in_range: IpAddr = "10.9.4.2".parse().unwrap();
    assert!(limited.names_address(in_range));
    assert!(limited.names_address("::ffff:10.9.4.2".parse().unwrap()));
    assert!(!limited.names_address("10.10.0.1".parse().unwrap()));
    let detached = limited.included_addresses();
    assert!(detached.names(in_range) && !detached.names(public_ip()));
}

/// ADR-0038 as amended on 21 December 2026: a callback server's poll address
/// is refused only on a port the scope covers. The owner's lab was
/// 127.0.0.1:8000 with aegis-oob polled on 127.0.0.1:8899.
#[test]
fn poll_checks_are_port_aware_and_agree_across_address_forms() {
    let host = |s: &str| parse(&format!("http://{s}/")).host().clone();
    let scope = build_scope(vec![
        with_port(include_exact("127.0.0.1"), 8000),
        with_port(include_exact("::1"), 8000),
        with_port(include_exact("lab.test"), 443),
        include_exact("all.test"),
        with_port(include_cidr("10.9.0.0/16"), 8000),
        include_cidr("10.8.0.0/16"),
    ]);
    // Same host, covered port: refused. Same host, another port: allowed.
    assert!(scope.names_host_on_port(&host("127.0.0.1"), 8000));
    assert!(!scope.names_host_on_port(&host("127.0.0.1"), 8899));
    assert!(scope.names_host_on_port(&host("[::1]"), 8000));
    assert!(!scope.names_host_on_port(&host("[::1]"), 8899));
    assert!(scope.names_host_on_port(&host("lab.test"), 443));
    assert!(!scope.names_host_on_port(&host("lab.test"), 8899));
    // A rule with no port covers every port.
    assert!(scope.names_host_on_port(&host("all.test"), 1));
    assert!(scope.names_host_on_port(&host("all.test"), 8899));
    assert!(!scope.names_host_on_port(&host("other.test"), 8000));

    // What a name resolves to is judged the same way as the literal: the
    // IPv4 form, the IPv4-mapped IPv6 form and a range all agree.
    let on = |port: u16, ip: &str| {
        scope
            .included_addresses_on_port(port)
            .names(ip.parse().unwrap())
    };
    for ip in ["127.0.0.1", "::ffff:127.0.0.1", "::1"] {
        assert!(on(8000, ip), "{ip} on 8000");
        assert!(!on(8899, ip), "{ip} on 8899");
    }
    assert!(on(8000, "10.9.1.1") && !on(8001, "10.9.1.1"));
    assert!(on(8001, "10.8.1.1") && on(8001, "::ffff:10.8.1.1"));
    // The port-blind checks are unchanged for every other use.
    assert!(scope.names_host(&host("127.0.0.1")));
    assert!(
        scope
            .included_addresses()
            .names("127.0.0.1".parse().unwrap())
    );
}

fn arb_poll_rule() -> impl Strategy<Value = ScopeRuleInput> {
    (
        prop_oneof![
            Just(("127.0.0.1", HostKind::Exact)),
            Just(("::1", HostKind::Exact)),
            Just(("127.0.0.0/8", HostKind::Cidr)),
            Just(("lab.test", HostKind::Exact)),
            Just(("lab.test", HostKind::Subdomains)),
        ],
        proptest::option::of(prop_oneof![Just(8000u16), Just(8666u16), Just(443u16)]),
        proptest::option::of(prop_oneof![Just(Scheme::Http), Just(Scheme::Https)]),
        proptest::option::of(Just("/app/".to_owned())),
    )
        .prop_map(|((host, kind), port, scheme, path)| ScopeRuleInput {
            port,
            scheme,
            path_prefix: path,
            allow_private: true,
            ..rule_input(RuleAction::Include, kind, host)
        })
}

proptest! {
    /// Whatever the scope could send to on a host and port, the poll check
    /// names: a poll address is never somewhere the scope admits traffic to,
    /// on any scheme or path. And the port-aware check is never looser than
    /// asking whether the host is named at all.
    #[test]
    fn prop_poll_check_covers_everything_the_scope_admits(
        rules in prop::collection::vec(arb_poll_rule(), 1..4),
        host in prop_oneof![
            Just("127.0.0.1"), Just("[::1]"), Just("127.0.0.9"), Just("lab.test"), Just("a.lab.test"), Just("b.test")
        ],
        port in prop_oneof![Just(8000u16), Just(8666u16), Just(443u16), Just(9000u16)],
        https in any::<bool>(),
        app in any::<bool>(),
    ) {
        let scope = build_scope(rules);
        let scheme = if https { "https" } else { "http" };
        let path = if app { "/app/x" } else { "/" };
        let to = parse(&format!("{scheme}://{host}:{port}{path}"));
        let on_port = scope.names_host_on_port(to.host(), port)
            || matches!(to.host(), aegis_scope::Host::Ip(ip)
                if scope.included_addresses_on_port(port).names(*ip));
        let admitted = scope.admit(&to).is_ok();
        if admitted {
            prop_assert!(on_port, "admitted but not named: {to:?}");
        }
        if scope.names_host_on_port(to.host(), port) {
            prop_assert!(scope.names_host(to.host()));
        }
    }
}

/// ADR-0038 fifth amendment (check P-1): for a poll on this machine every
/// loopback address and `localhost` are one host on a covered port.
#[test]
fn every_loopback_address_and_localhost_count_as_one_host_on_a_covered_port() {
    for rule in [
        with_port(include_exact("127.0.0.1"), 8000),
        with_port(include_exact("127.0.0.2"), 8000),
        with_port(include_exact("::1"), 8000),
        with_port(include_exact("localhost"), 8000),
        with_port(include_exact("app.localhost"), 8000),
        with_port(include_cidr("127.5.0.0/16"), 8000),
        with_port(include_cidr("::/16"), 8000),
        include_exact("127.0.0.1"),
    ] {
        let scope = build_scope(vec![rule.clone()]);
        assert!(scope.names_loopback_on_port(8000), "{rule:?}");
    }
    for rule in [
        with_port(include_exact("127.0.0.1"), 8001),
        with_port(include_exact("lab.test"), 8000),
        with_port(include_cidr("10.0.0.0/8"), 8000),
        with_port(include_exact("192.168.1.10"), 8000),
    ] {
        let scope = build_scope(vec![rule.clone()]);
        assert!(!scope.names_loopback_on_port(8000), "{rule:?}");
    }
}
