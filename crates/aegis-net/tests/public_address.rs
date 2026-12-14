// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Public-address behaviour without any real network. Run only through
//! `scripts/test-netns.sh`, which gives these addresses to the loopback device
//! of an isolated network namespace.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use aegis_model::{HostKind, RuleAction};
use aegis_net::NetError;
use aegis_scope::Denied;
use support::*;

const PUBLIC_A: &str = "93.184.216.34";
const PUBLIC_B: &str = "93.184.216.35";
const PUBLIC_V6: &str = "2606:4700:4700::1111";

fn strict(host: &str) -> aegis_model::ScopeRuleInput {
    rule(RuleAction::Include, HostKind::Exact, host, false)
}

#[tokio::test]
#[ignore = "needs the isolated network namespace of scripts/test-netns.sh"]
async fn public_answers_are_pinned_and_rebinding_to_private_is_refused() {
    let a = Server::http(PUBLIC_A, 0, Behaviour::Reply(ok("a"))).await;
    let b = Server::http(PUBLIC_B, a.port(), Behaviour::Reply(ok("b"))).await;
    let local = Server::http("127.0.0.1", a.port(), Behaviour::Reply(ok("local"))).await;
    // First lookup public; later lookups point somewhere else.
    let resolver = ScriptedResolver::new(&[&[PUBLIC_B], &["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let policy = TestPolicy::new(vec![strict("public.test")]);
    let url = format!("http://public.test:{}/", a.port());

    let first = send(&egress, &policy, get(&url)).await.unwrap();
    assert_eq!(first.hops[0].connected, b.address);
    assert_eq!(resolver.call_count(), 1);

    let second = send(&egress, &policy, get(&url)).await.unwrap_err();
    assert_eq!(
        second,
        NetError::Denied(Denied::PrivateAddress(ip("127.0.0.1")))
    );
    assert_eq!(
        (a.connections(), b.connections(), local.connections()),
        (0, 1, 0)
    );
}

#[tokio::test]
#[ignore = "needs the isolated network namespace of scripts/test-netns.sh"]
async fn a_mixed_public_and_private_answer_connects_nowhere() {
    let public = Server::http(PUBLIC_A, 0, Behaviour::Reply(ok("a"))).await;
    let local = Server::http("127.0.0.1", public.port(), Behaviour::Reply(ok("l"))).await;
    let policy = TestPolicy::new(vec![strict("mixed.test")]);
    let url = format!("http://mixed.test:{}/", public.port());
    for answer in [
        [PUBLIC_A, "127.0.0.1"],
        ["127.0.0.1", PUBLIC_A],
        [PUBLIC_A, "::1"],
    ] {
        let egress = egress(ScriptedResolver::new(&[&answer]));
        let error = send(&egress, &policy, get(&url)).await.unwrap_err();
        assert!(matches!(error, NetError::Denied(_)), "{answer:?}: {error}");
    }
    assert_eq!((public.connections(), local.connections()), (0, 0));
}

#[tokio::test]
#[ignore = "needs the isolated network namespace of scripts/test-netns.sh"]
async fn public_ipv6_with_tls_needs_no_private_permission() {
    let authority = Authority::new("trusted");
    let server = Server::https(
        PUBLIC_V6,
        &authority.certificate(&["six.test"]),
        Behaviour::Reply(ok("six")),
    )
    .await;
    let egress = aegis_net::Egress::new(
        ScriptedResolver::new(&[&[PUBLIC_V6]]),
        authority.roots(),
        Vec::new(),
    )
    .unwrap();
    let policy = TestPolicy::new(vec![strict("six.test")]);
    let url = format!("https://six.test:{}/", server.port());
    let response = send(&egress, &policy, get(&url)).await.unwrap();
    assert_eq!(response.hops[0].connected, server.address);
}

#[tokio::test]
#[ignore = "needs the isolated network namespace of scripts/test-netns.sh"]
async fn the_system_resolver_answer_is_checked_too() {
    // The namespace's /etc/hosts maps this name to a public and a private address.
    let public = Server::http(PUBLIC_A, 0, Behaviour::Reply(ok("a"))).await;
    let egress = aegis_net::Egress::new(
        std::sync::Arc::new(aegis_net::SystemResolver),
        rustls::RootCertStore::empty(),
        Vec::new(),
    )
    .unwrap();
    let policy = TestPolicy::new(vec![
        strict("hosts-public.test"),
        strict("hosts-mixed.test"),
    ]);

    let url = format!("http://hosts-public.test:{}/", public.port());
    let response = send(&egress, &policy, get(&url)).await.unwrap();
    assert_eq!(response.hops[0].connected, public.address);

    let url = format!("http://hosts-mixed.test:{}/", public.port());
    let error = send(&egress, &policy, get(&url)).await.unwrap_err();
    assert!(matches!(error, NetError::Denied(_)), "{error}");
    assert_eq!(public.connections(), 1);
}
