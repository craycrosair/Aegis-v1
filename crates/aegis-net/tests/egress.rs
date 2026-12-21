// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! P8 and SR-01 to SR-05, SR-09: real sockets against local fixtures.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::{sync::atomic::Ordering, time::Duration};

use aegis_model::{HostKind, ProjectId, RuleAction};
use aegis_net::{CancellationToken, Egress, NetError, TlsFailure};
use aegis_scope::Denied;
use support::*;

/// Two servers on the same port at different addresses: only the address that
/// was checked may be contacted.
async fn twins() -> (Server, Server) {
    let one = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("one"))).await;
    let two = Server::http("127.0.0.2", one.port(), Behaviour::Reply(ok("two"))).await;
    (one, two)
}

#[tokio::test]
async fn the_checked_address_is_the_connected_address() {
    let (one, two) = twins().await;
    // A second lookup would answer differently; there must not be one.
    let resolver = ScriptedResolver::new(&[&["127.0.0.2"], &["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let policy = TestPolicy::new(vec![lab("pinned.test")]);
    let url = format!("http://pinned.test:{}/x", one.port());

    let response = send(&egress, &policy, get(&url)).await.unwrap();

    assert_eq!(response.body, b"two");
    assert_eq!(response.hops[0].connected, two.address);
    assert_eq!(resolver.call_count(), 1);
    assert_eq!((one.connections(), two.connections()), (0, 1));
    let request = two.requests().remove(0);
    assert!(request.starts_with("GET /x HTTP/1.1\r\n"), "{request}");
    assert!(request.contains(&format!("host: pinned.test:{}\r\n", one.port())));
}

#[tokio::test]
async fn a_rebound_name_is_checked_again_and_refused() {
    let (one, two) = twins().await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.2"], &["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let policy = TestPolicy::new(vec![
        lab("rebind.test"),
        rule(RuleAction::Exclude, HostKind::Cidr, "127.0.0.1/32", false),
    ]);
    let url = format!("http://rebind.test:{}/", one.port());

    send(&egress, &policy, get(&url)).await.unwrap();
    let second = send(&egress, &policy, get(&url)).await.unwrap_err();

    assert_eq!(
        second,
        NetError::Denied(Denied::ExcludedAddress(ip("127.0.0.1")))
    );
    assert_eq!((one.connections(), two.connections()), (0, 1));
}

#[tokio::test]
async fn private_and_forbidden_answers_never_reach_a_socket() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("no"))).await;
    let policy = TestPolicy::new(vec![rule(
        RuleAction::Include,
        HostKind::Exact,
        "public.test",
        false,
    )]);
    let url = format!("http://public.test:{}/", server.port());
    for answer in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "fe80::1",
        "fd00::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "240.0.0.1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
    ] {
        let egress = egress(ScriptedResolver::new(&[&[answer]]));
        let error = send(&egress, &policy, get(&url)).await.unwrap_err();
        assert!(matches!(error, NetError::Denied(_)), "{answer}: {error}");
    }
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn one_bad_address_refuses_the_whole_answer() {
    let (one, _two) = twins().await;
    let policy = TestPolicy::new(vec![lab("mixed.test")]);
    let url = format!("http://mixed.test:{}/", one.port());
    for bad in ["0.0.0.0", "224.0.0.1"] {
        let egress = egress(ScriptedResolver::new(&[&["127.0.0.1", bad]]));
        let error = send(&egress, &policy, get(&url)).await.unwrap_err();
        assert_eq!(error, NetError::Denied(Denied::ForbiddenAddress(ip(bad))));
    }
    assert_eq!(one.connections(), 0);
}

#[tokio::test]
async fn nothing_is_sent_without_a_usable_scope() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("no"))).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let url = format!("http://target.test:{}/", server.port());
    let direct = format!("http://127.0.0.1:{}/", server.port());

    let empty = TestPolicy::new(Vec::new());
    let error = send(&egress, &empty, get(&url)).await.unwrap_err();
    assert_eq!(error, NetError::Denied(Denied::NoRules));

    // A name rule does not admit the address behind it.
    let named = TestPolicy::new(vec![lab("target.test")]);
    let error = send(&egress, &named, get(&direct)).await.unwrap_err();
    assert_eq!(error, NetError::Denied(Denied::NotIncluded));

    let broken = TestPolicy::new(vec![lab("target.test")]);
    *broken.broken.lock().unwrap() = true;
    let error = send(&egress, &broken, get(&url)).await.unwrap_err();
    assert_eq!(error, NetError::PolicyUnavailable);

    let invalid = TestPolicy::new(vec![lab("*.test")]);
    let error = send(&egress, &invalid, get(&url)).await.unwrap_err();
    assert_eq!(error, NetError::PolicyUnavailable);

    assert_eq!((server.connections(), resolver.call_count()), (0, 0));
}

#[tokio::test]
async fn own_listeners_are_refused() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("no"))).await;
    let egress = Egress::new(
        ScriptedResolver::new(&[&["127.0.0.2"]]),
        rustls::RootCertStore::empty(),
        vec![format!("0.0.0.0:{}", server.port()).parse().unwrap()],
    )
    .unwrap();
    let policy = TestPolicy::new(vec![lab("self.test")]);
    let url = format!("http://self.test:{}/", server.port());
    let error = send(&egress, &policy, get(&url)).await.unwrap_err();
    assert_eq!(
        error,
        NetError::Denied(Denied::OwnListener(ip("127.0.0.2")))
    );
}

#[tokio::test]
async fn ipv6_literals_connect_to_that_address() {
    // Some CI and container hosts have no IPv6 loopback. Say so rather than fail
    // for a reason that has nothing to do with the code under test.
    if !support::ipv6_loopback_available() {
        return;
    }
    let server = Server::http("::1", 0, Behaviour::Reply(ok("six"))).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let policy = TestPolicy::new(vec![lab("::1")]);
    let url = format!("http://[::1]:{}/", server.port());
    let response = send(&egress, &policy, get(&url)).await.unwrap();
    assert_eq!(response.hops[0].connected, server.address);
    assert_eq!(resolver.call_count(), 0, "a literal is never resolved");
}

// --- TLS ---------------------------------------------------------------------

async fn https_attempt(
    authority: &Authority,
    certificate: Certificate,
    url_host: &str,
) -> (Result<aegis_net::Response, NetError>, Server) {
    let server = Server::https("127.0.0.1", &certificate, Behaviour::Reply(ok("secure"))).await;
    let egress = Egress::new(
        ScriptedResolver::new(&[&["127.0.0.1"]]),
        authority.roots(),
        Vec::new(),
    )
    .unwrap();
    let policy = TestPolicy::new(vec![lab(url_host)]);
    let url = format!("https://{url_host}:{}/", server.port());
    (send(&egress, &policy, get(&url)).await, server)
}

#[tokio::test]
async fn a_valid_certificate_is_accepted_through_a_pinned_address() {
    let authority = Authority::new("trusted");
    let certificate = authority.certificate(&["secure.test"]);
    let (result, server) = https_attempt(&authority, certificate, "secure.test").await;
    let response = result.unwrap();
    assert_eq!(response.body, b"secure");
    assert_eq!(response.hops[0].connected, server.address);
    assert_eq!(
        *server.seen.sni.lock().unwrap(),
        [Some("secure.test".to_owned())],
        "SNI carries the name, not the address"
    );
}

#[tokio::test]
async fn bad_certificates_are_rejected_and_nothing_is_sent() {
    let authority = Authority::new("trusted");
    let stranger = Authority::new("stranger");
    // Claims the trusted authority's name but holds another key.
    let impostor = Authority::new("trusted");
    for (case, certificate, expected) in [
        (
            "wrong name",
            authority.certificate(&["other.test"]),
            TlsFailure::NameMismatch,
        ),
        // A certificate for the address does not stand in for the name.
        (
            "address only",
            authority.certificate(&["127.0.0.1"]),
            TlsFailure::NameMismatch,
        ),
        (
            "expired",
            authority.expired(&["secure.test"]),
            TlsFailure::Expired,
        ),
        (
            "untrusted",
            stranger.certificate(&["secure.test"]),
            TlsFailure::UntrustedIssuer,
        ),
        (
            "forged",
            impostor.certificate(&["secure.test"]),
            TlsFailure::BadSignature,
        ),
    ] {
        let (result, server) = https_attempt(&authority, certificate, "secure.test").await;
        let Err(NetError::Tls(reason)) = result else {
            panic!("{case}: expected a TLS error, got {result:?}");
        };
        assert_eq!(reason, expected, "{case}");
        // F-11: what people read is a sentence, not the TLS library's text.
        let shown = NetError::Tls(reason).to_string();
        assert!(shown.starts_with("the server"), "{case}: {shown}");
        for raw in [
            "UnknownIssuer",
            "NotValidForName",
            "BadSignature",
            "invalid peer",
        ] {
            assert!(!shown.contains(raw), "{case}: {shown}");
        }
        assert!(server.requests().is_empty(), "{case}: a request was sent");
    }
}

#[tokio::test]
async fn address_urls_are_verified_against_the_address() {
    let authority = Authority::new("trusted");
    let good = authority.certificate(&["127.0.0.1"]);
    let (result, _server) = https_attempt(&authority, good, "127.0.0.1").await;
    assert_eq!(result.unwrap().status, 200);
    let named = authority.certificate(&["secure.test"]);
    let (result, _server) = https_attempt(&authority, named, "127.0.0.1").await;
    assert!(matches!(result, Err(NetError::Tls(_))), "{result:?}");
}

// --- Redirects ---------------------------------------------------------------

#[tokio::test]
async fn redirects_are_not_followed_unless_asked() {
    let server = Server::http(
        "127.0.0.1",
        0,
        Behaviour::Reply(redirect("http://elsewhere.test/")),
    )
    .await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let policy = TestPolicy::new(vec![lab("start.test"), lab("elsewhere.test")]);
    let url = format!("http://start.test:{}/", server.port());
    let response = send(&egress, &policy, get(&url)).await.unwrap();
    assert_eq!((response.status, response.hops.len()), (302, 1));
    assert_eq!(resolver.call_count(), 1);
}

#[tokio::test]
async fn each_hop_is_resolved_checked_and_pinned_again() {
    let end = Server::http("127.0.0.2", 0, Behaviour::Reply(ok("end"))).await;
    let location = format!("http://second.test:{}/landing", end.port());
    let start = Server::http("127.0.0.1", 0, Behaviour::Reply(redirect(&location))).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"], &["127.0.0.2"]]);
    let egress = egress(resolver.clone());
    let policy = TestPolicy::new(vec![lab("first.test"), lab("second.test")]);
    let url = format!("http://first.test:{}/", start.port());

    let response = send(&egress, &policy, follow(&url)).await.unwrap();

    assert_eq!(response.body, b"end");
    let connected: Vec<_> = response.hops.iter().map(|h| h.connected).collect();
    assert_eq!(connected, [start.address, end.address]);
    assert_eq!(
        *resolver.calls.lock().unwrap(),
        ["first.test", "second.test"]
    );
}

#[tokio::test]
async fn redirects_cannot_leave_the_scope() {
    let forbidden = Server::http("127.0.0.2", 0, Behaviour::Reply(ok("secret"))).await;
    let port = forbidden.port();
    for (location, rules) in [
        // Not included.
        (
            format!("http://outside.test:{port}/"),
            vec![lab("start.test")],
        ),
        (format!("http://127.0.0.2:{port}/"), vec![lab("start.test")]),
        (format!("//outside.test:{port}/"), vec![lab("start.test")]),
        // Included by name, but it resolves to an excluded address.
        (
            format!("http://inside.test:{port}/"),
            vec![
                lab("start.test"),
                lab("inside.test"),
                rule(RuleAction::Exclude, HostKind::Cidr, "127.0.0.2/32", false),
            ],
        ),
        // Included, but without permission for private addresses.
        (
            format!("http://inside.test:{port}/"),
            vec![
                lab("start.test"),
                rule(RuleAction::Include, HostKind::Exact, "inside.test", false),
            ],
        ),
    ] {
        let start = Server::http("127.0.0.1", 0, Behaviour::Reply(redirect(&location))).await;
        let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"], &["127.0.0.2"]]));
        let policy = TestPolicy::new(rules);
        let url = format!("http://start.test:{}/", start.port());
        let error = send(&egress, &policy, follow(&url)).await.unwrap_err();
        assert!(matches!(error, NetError::Denied(_)), "{location}: {error}");
    }
    assert_eq!(forbidden.connections(), 0);
}

#[tokio::test]
async fn unsafe_redirect_values_are_refused() {
    for (headers, expected_ambiguous) in [
        (vec!["Location: javascript:alert(1)"], false),
        (vec!["Location: file:///etc/passwd"], false),
        (vec!["Location: http://user@start.test/"], false),
        (vec!["Location: http://2130706433/"], false),
        (vec!["Location: http:\\\\start.test\\"], false),
        (
            vec!["Location: http://a.test/", "Location: http://b.test/"],
            true,
        ),
    ] {
        let server = Server::http(
            "127.0.0.1",
            0,
            Behaviour::Reply(reply("302 Found", &headers, "")),
        )
        .await;
        let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
        let policy = TestPolicy::new(vec![lab("start.test")]);
        let url = format!("http://start.test:{}/", server.port());
        let error = send(&egress, &policy, follow(&url)).await.unwrap_err();
        if expected_ambiguous {
            assert_eq!(error, NetError::AmbiguousRedirect);
        } else {
            assert!(
                matches!(error, NetError::BadRedirect(_)),
                "{headers:?}: {error}"
            );
        }
        assert_eq!(server.connections(), 1);
    }
}

#[tokio::test]
async fn redirect_loops_stop_at_the_project_limit() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(redirect("/again"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("loop.test")]);
    let url = format!("http://loop.test:{}/", server.port());
    let error = send(&egress, &policy, follow(&url)).await.unwrap_err();
    assert_eq!(error, NetError::TooManyRedirects);
    assert_eq!(server.connections(), 4, "the first request and 3 redirects");
}

#[tokio::test]
async fn a_scope_change_applies_to_the_next_hop() {
    let server = Server::http(
        "127.0.0.1",
        0,
        Behaviour::Slow(Duration::from_millis(300), redirect("/next")),
    )
    .await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("live.test")]);
    let url = format!("http://live.test:{}/", server.port());
    let revoke = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        policy.rules.lock().unwrap().clear();
    };
    let (result, ()) = tokio::join!(send(&egress, &policy, follow(&url)), revoke);
    // The hop in flight is stopped too (SEC-1), so no redirect is ever read.
    // `revocation.rs` covers a change made between two hops.
    assert_eq!(result.unwrap_err(), NetError::Revoked);
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn an_https_redirect_is_verified_against_its_own_name() {
    let authority = Authority::new("trusted");
    let wrong = Server::https(
        "127.0.0.2",
        &authority.certificate(&["first.test"]),
        Behaviour::Reply(ok("no")),
    )
    .await;
    let location = format!("https://second.test:{}/", wrong.port());
    let start = Server::https(
        "127.0.0.1",
        &authority.certificate(&["first.test"]),
        Behaviour::Reply(redirect(&location)),
    )
    .await;
    let egress = Egress::new(
        ScriptedResolver::new(&[&["127.0.0.1"], &["127.0.0.2"]]),
        authority.roots(),
        Vec::new(),
    )
    .unwrap();
    let policy = TestPolicy::new(vec![lab("first.test"), lab("second.test")]);
    let url = format!("https://first.test:{}/", start.port());
    let error = send(&egress, &policy, follow(&url)).await.unwrap_err();
    assert!(matches!(error, NetError::Tls(_)), "{error}");
    assert!(wrong.requests().is_empty());
}

// --- Time, cancellation and size limits ---------------------------------------

#[tokio::test]
async fn silent_servers_time_out_including_during_the_tls_handshake() {
    let silent = Server::http("127.0.0.1", 0, Behaviour::Silence).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("slow.test")]);
    policy.settings.lock().unwrap().timeout_secs = 1;
    for scheme in ["http", "https"] {
        let url = format!("{scheme}://slow.test:{}/", silent.port());
        let started = std::time::Instant::now();
        let error = send(&egress, &policy, get(&url)).await.unwrap_err();
        assert_eq!(error, NetError::Timeout, "{scheme}");
        assert!(started.elapsed() < Duration::from_secs(3), "{scheme}");
    }
}

#[tokio::test]
async fn cancelling_closes_the_connection() {
    let silent = Server::http("127.0.0.1", 0, Behaviour::Silence).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("slow.test")]);
    let url = format!("http://slow.test:{}/", silent.port());
    let cancel = CancellationToken::new();
    let trigger = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        cancel.cancel();
    };
    let (result, ()) = tokio::join!(egress.send(&*policy, get(&url), &cancel), trigger);
    assert_eq!(result.unwrap_err(), NetError::Cancelled);
    for _ in 0..100 {
        if silent.seen.open.load(Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        silent.seen.open.load(Ordering::SeqCst),
        0,
        "socket left open"
    );

    // An already cancelled token sends nothing.
    let error = egress.send(&*policy, get(&url), &cancel).await.unwrap_err();
    assert_eq!(error, NetError::Cancelled);
    assert_eq!(silent.connections(), 1);
}

/// A policy read that never finishes (storage stalled, or waiting for a place on
/// the blocking pool) must not hold a cancelled request: it returns `Cancelled`
/// without waiting for the read, and without having sent anything.
#[tokio::test]
async fn cancelling_while_the_policy_is_read_returns_at_once() {
    struct Stalled;
    impl aegis_net::Policy for Stalled {
        fn current(&self) -> aegis_net::PolicyRead<'_> {
            Box::pin(std::future::pending())
        }
    }
    let silent = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("never"))).await;
    let url = format!("http://lab.test:{}/", silent.port());
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let cancel = CancellationToken::new();
    let trigger = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(egress.send(&Stalled, get(&url), &cancel), trigger)
    })
    .await
    .expect("a stalled policy read held a cancelled request");
    assert_eq!(result.unwrap_err(), NetError::Cancelled);
    assert_eq!(silent.connections(), 0);
}

#[tokio::test]
async fn bodies_and_headers_are_bounded() {
    let big = Server::http("127.0.0.1", 0, Behaviour::Reply(ok(&"x".repeat(100_000)))).await;
    let egress_small = egress(ScriptedResolver::new(&[&["127.0.0.1"]])).with_max_body(1000);
    let policy = TestPolicy::new(vec![lab("big.test")]);
    let url = format!("http://big.test:{}/", big.port());
    let response = send(&egress_small, &policy, get(&url)).await.unwrap();
    assert_eq!((response.body.len(), response.body_truncated), (1000, true));

    let many: Vec<String> = (0..200).map(|i| format!("X-{i}: y")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let long = format!("X-Long: {}", "y".repeat(200_000));
    for headers in [many, vec![long.as_str()]] {
        let server = Server::http(
            "127.0.0.1",
            0,
            Behaviour::Reply(reply("200 OK", &headers, "")),
        )
        .await;
        let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
        let url = format!("http://big.test:{}/", server.port());
        let error = send(&egress, &policy, get(&url)).await.unwrap_err();
        assert_eq!(error, NetError::Http);
    }
}

#[tokio::test]
async fn requests_to_a_host_are_rate_limited() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("r"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("rate.test")]);
    policy.settings.lock().unwrap().rate_per_sec = 5.0;
    let url = format!("http://rate.test:{}/", server.port());
    let started = std::time::Instant::now();
    for _ in 0..4 {
        send(&egress, &policy, get(&url)).await.unwrap();
    }
    assert!(
        started.elapsed() >= Duration::from_millis(590),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_connections_are_capped() {
    let server = Server::http(
        "127.0.0.1",
        0,
        Behaviour::Slow(Duration::from_millis(800), ok("c")),
    )
    .await;
    let egress = std::sync::Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let policy = TestPolicy::new(vec![lab("busy.test")]);
    let url = format!("http://busy.test:{}/", server.port());
    let tasks: Vec<_> = (0..30)
        .map(|_| {
            let (egress, policy, url) = (egress.clone(), policy.clone(), url.clone());
            tokio::spawn(async move { send(&egress, &policy, get(&url)).await.map(|_| ()) })
        })
        .collect();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(server.connections(), 30);
    assert!(server.seen.peak_open.load(Ordering::SeqCst) <= 20);
}

#[tokio::test]
async fn printed_forms_carry_no_secrets() {
    let server = Server::http(
        "127.0.0.1",
        0,
        Behaviour::Reply(reply("200 OK", &["Set-Cookie: sid=TOPSECRET"], "TOPSECRET")),
    )
    .await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("log.test")]);
    let url = format!(
        "http://log.test:{}/p/TOPSECRET?token=TOPSECRET",
        server.port()
    );
    let request = get(&url);
    assert!(!format!("{request:?}").contains("TOPSECRET"));
    let response = send(&egress, &policy, request).await.unwrap();
    assert!(!format!("{response:?}").contains("TOPSECRET"));
}

#[tokio::test]
async fn revoking_while_a_request_is_queued_stops_it() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("q"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("queued.test")]);
    policy.settings.lock().unwrap().rate_per_sec = 2.0;
    let url = format!("http://queued.test:{}/", server.port());
    send(&egress, &policy, get(&url)).await.unwrap();
    // The second request waits about 500 ms for its turn.
    let revoke = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        policy.rules.lock().unwrap().clear();
    };
    let (result, ()) = tokio::join!(send(&egress, &policy, get(&url)), revoke);
    assert_eq!(result.unwrap_err(), NetError::Denied(Denied::NoRules));
    assert_eq!(server.connections(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_host_does_not_starve_the_others() {
    let slow = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("s"))).await;
    let other = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("o"))).await;
    let egress = std::sync::Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let policy = TestPolicy::new(vec![lab("slow.test"), lab("other.test")]);
    policy.settings.lock().unwrap().rate_per_sec = 0.5;
    // More queued requests than there are connection slots.
    let queued: Vec<_> = (0..25)
        .map(|_| {
            let (egress, policy) = (egress.clone(), policy.clone());
            let url = format!("http://slow.test:{}/", slow.port());
            tokio::spawn(async move { send(&egress, &policy, get(&url)).await.map(|_| ()) })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let url = format!("http://other.test:{}/", other.port());
    let started = std::time::Instant::now();
    send(&egress, &policy, get(&url)).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    for task in queued {
        task.abort();
    }
}

#[tokio::test]
async fn cancelled_requests_leave_no_rate_limit_debt() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("d"))).await;
    let egress = std::sync::Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let policy = TestPolicy::new(vec![lab("debt.test")]);
    policy.settings.lock().unwrap().rate_per_sec = 2.0;
    let url = format!("http://debt.test:{}/", server.port());
    send(&egress, &policy, get(&url)).await.unwrap();
    let queued: Vec<_> = (0..10)
        .map(|_| {
            let (egress, policy, url) = (egress.clone(), policy.clone(), url.clone());
            tokio::spawn(async move { send(&egress, &policy, get(&url)).await.map(|_| ()) })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(100)).await;
    for task in queued {
        task.abort();
    }
    // Only the one request that was sent should hold the next one back.
    let started = std::time::Instant::now();
    send(&egress, &policy, get(&url)).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn every_https_connection_does_a_full_handshake() {
    let authority = Authority::new("trusted");
    let certificate = authority.certificate(&["secure.test"]);
    let server = Server::https("127.0.0.1", &certificate, Behaviour::Reply(ok("s"))).await;
    let egress = Egress::new(
        ScriptedResolver::new(&[&["127.0.0.1"]]),
        authority.roots(),
        Vec::new(),
    )
    .unwrap();
    let policy = TestPolicy::new(vec![lab("secure.test")]);
    let url = format!("https://secure.test:{}/", server.port());
    for _ in 0..2 {
        send(&egress, &policy, get(&url)).await.unwrap();
    }
    assert_eq!(server.connections(), 2);
    // A resumed session would skip certificate verification.
    assert_eq!(server.seen.resumed.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn limits_outside_their_range_send_nothing() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("l"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let url = format!("http://limits.test:{}/", server.port());
    for (rate_per_sec, max_redirects, timeout_secs) in [
        (0.0, 3, 5),
        (1000.0, 3, 5),
        (f64::NAN, 3, 5),
        (10.0, 21, 5),
        (10.0, 3, 0),
        (10.0, 3, 301),
    ] {
        let policy = TestPolicy::new(vec![lab("limits.test")]);
        *policy.settings.lock().unwrap() = aegis_model::ProjectSettings {
            rate_per_sec,
            max_redirects,
            timeout_secs,
        };
        let result = send(&egress, &policy, get(&url)).await;
        assert_eq!(result.unwrap_err(), NetError::PolicyUnavailable);
    }
    assert_eq!(server.connections(), 0);
}

/// Grants the last read before the connection, then revokes everything, as an
/// operator removing a rule while the target stalls the handshake would.
struct RevokedAfter {
    inner: std::sync::Arc<TestPolicy>,
    reads: std::sync::atomic::AtomicUsize,
}

impl aegis_net::Policy for RevokedAfter {
    fn current(&self) -> aegis_net::PolicyRead<'_> {
        Box::pin(async move {
            let answer = self.inner.current().await;
            // Reads: the time limit, the early refusal, the final decision.
            if self.reads.fetch_add(1, Ordering::SeqCst) == 2 {
                self.inner.rules.lock().unwrap().clear();
            }
            answer
        })
    }
}

#[tokio::test]
async fn revocation_after_the_last_read_stops_the_request() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("r"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = RevokedAfter {
        inner: TestPolicy::new(vec![lab("revoked.test")]),
        reads: std::sync::atomic::AtomicUsize::new(0),
    };
    let url = format!("http://revoked.test:{}/", server.port());
    let result = egress
        .send(&policy, get(&url), &CancellationToken::new())
        .await;
    assert!(
        result.is_err(),
        "the request was still sent after revocation"
    );
}

#[tokio::test]
async fn slow_rate_limit_in_one_project_does_not_delay_another_project() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("ok"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let slow_policy = TestPolicy::new(vec![lab("shared.test")]);
    slow_policy.settings.lock().unwrap().rate_per_sec = 0.2; // 5 seconds per request

    let fast_policy = TestPolicy::with_project(
        ProjectId::parse("123e4567-e89b-12d3-a456-426614174002").unwrap(),
        vec![lab("shared.test")],
    );
    fast_policy.settings.lock().unwrap().rate_per_sec = 100.0;

    let url = format!("http://shared.test:{}/", server.port());
    // First request in slow_policy sets a 5s cooldown for slow_policy on shared.test.
    assert!(send(&egress, &slow_policy, get(&url)).await.is_ok());
    // fast_policy targeting the same host must complete immediately rather than wait 5s.
    let started = std::time::Instant::now();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            send(&egress, &fast_policy, get(&url)),
        )
        .await
        .expect("project B was delayed by project A's rate limit")
        .is_ok()
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}
