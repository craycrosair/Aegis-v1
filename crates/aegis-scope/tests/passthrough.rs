#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary

//! Out-of-scope tunnels (ADR-0010): reduced checks, no project, no lease.

use std::net::{IpAddr, SocketAddr};

use aegis_scope::{AuthorizedTarget, Denied, Destination, TunnelClient};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn local() -> TunnelClient {
    TunnelClient {
        peer: "127.0.0.1:50000".parse().unwrap(),
        bind: "127.0.0.1:8080".parse().unwrap(),
    }
}

fn remote() -> TunnelClient {
    TunnelClient {
        peer: "192.0.2.10:50000".parse().unwrap(),
        bind: "0.0.0.0:8080".parse().unwrap(),
    }
}

fn dest(s: &str) -> Destination {
    Destination::parse(s).unwrap()
}

#[test]
fn public_addresses_pass_and_carry_no_project_or_lease() {
    let target = AuthorizedTarget::passthrough(
        dest("https://example.org/"),
        &[ip("93.184.215.14"), ip("93.184.215.14")],
        remote(),
        &[],
    )
    .unwrap();
    assert!(target.is_passthrough());
    assert!(target.project().is_none());
    assert!(target.lease().is_none());
    assert_eq!(
        target.addresses(),
        &["93.184.215.14:443".parse::<SocketAddr>().unwrap()]
    );
}

#[test]
fn private_and_loopback_only_for_a_local_client() {
    for address in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "::1"] {
        assert!(
            AuthorizedTarget::passthrough(
                dest("https://intranet.test/"),
                &[ip(address)],
                local(),
                &[]
            )
            .is_ok(),
            "{address}"
        );
        assert!(matches!(
            AuthorizedTarget::passthrough(
                dest("https://intranet.test/"),
                &[ip(address)],
                remote(),
                &[]
            ),
            Err(Denied::PrivateAddress(_))
        ));
    }
}

#[test]
fn forbidden_classes_are_refused_even_locally() {
    for address in [
        "0.0.0.0",
        "169.254.169.254",
        "224.0.0.1",
        "fe80::1",
        "240.0.0.1",
    ] {
        assert!(
            matches!(
                AuthorizedTarget::passthrough(
                    dest("https://x.test/"),
                    &[ip(address)],
                    local(),
                    &[]
                ),
                Err(Denied::ForbiddenAddress(_))
            ),
            "{address}"
        );
    }
}

#[test]
fn one_bad_address_refuses_the_whole_tunnel() {
    let result = AuthorizedTarget::passthrough(
        dest("https://x.test/"),
        &[ip("93.184.215.14"), ip("169.254.169.254")],
        local(),
        &[],
    );
    assert!(matches!(result, Err(Denied::ForbiddenAddress(_))));
}

#[test]
fn own_listeners_mismatched_literals_and_empty_results_are_refused() {
    let own: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    assert!(matches!(
        AuthorizedTarget::passthrough(
            dest("http://127.0.0.1:8080/"),
            &[ip("127.0.0.1")],
            local(),
            &[own]
        ),
        Err(Denied::OwnListener(_))
    ));
    assert!(matches!(
        AuthorizedTarget::passthrough(
            dest("https://93.184.215.14/"),
            &[ip("93.184.215.15")],
            remote(),
            &[]
        ),
        Err(Denied::AddressMismatch(_))
    ));
    assert!(matches!(
        AuthorizedTarget::passthrough(dest("https://x.test/"), &[], local(), &[]),
        Err(Denied::NoAddress)
    ));
}
