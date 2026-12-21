// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! `Egress::open`: a raw stream to an in-scope destination, for the proxy and
//! Repeater. Same checks as `send`, then the caller owns the bytes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use aegis_model::{HostKind, RuleAction};
use aegis_net::{Alpn, CancellationToken, Egress, NetError, Protocol};
use aegis_scope::{AuthorizedTarget, Denied, Destination, TunnelClient};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn open(
    egress: &Egress,
    policy: &TestPolicy,
    url: &str,
    alpn: Alpn,
) -> Result<aegis_net::Opened, NetError> {
    egress
        .open(
            policy,
            &Destination::parse(url).unwrap(),
            alpn,
            &CancellationToken::new(),
        )
        .await
}

#[tokio::test]
async fn an_open_stream_carries_raw_bytes_exactly() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("hi"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("raw.test")]);
    let mut opened = open(
        &egress,
        &policy,
        &format!("http://raw.test:{}/", server.port()),
        Alpn::Http1,
    )
    .await
    .unwrap();
    assert_eq!(opened.protocol, Protocol::Http1);
    assert_eq!(opened.connected, server.address);
    // Duplicate lengths are sent as written: Repeater is for crafted requests.
    let request =
        b"GET /x HTTP/1.1\r\nHost: raw.test\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
    opened.stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    opened.stream.read_to_end(&mut response).await.unwrap();
    assert!(response.ends_with(b"hi"));
    assert_eq!(
        server.requests(),
        vec![String::from_utf8_lossy(request).into_owned()]
    );
}

#[tokio::test]
async fn alpn_is_negotiated_as_asked() {
    let authority = Authority::new("Open Test CA");
    let certificate = authority.certificate(&["alpn.test"]);
    let h2 = Server::https_alpn(
        "127.0.0.1",
        &certificate,
        &[b"h2", b"http/1.1"],
        Behaviour::Silence,
    )
    .await;
    let h1 = Server::https_alpn(
        "127.0.0.1",
        &certificate,
        &[b"http/1.1"],
        Behaviour::Silence,
    )
    .await;
    let egress = Egress::new(
        ScriptedResolver::new(&[&["127.0.0.1"]]),
        authority.roots(),
        Vec::new(),
    )
    .unwrap();
    let policy = TestPolicy::new(vec![lab("alpn.test")]);

    let offered = |port: u16| format!("https://alpn.test:{port}/");
    let both = open(&egress, &policy, &offered(h2.port()), Alpn::H2OrHttp1)
        .await
        .unwrap();
    assert_eq!(both.protocol, Protocol::H2);
    let only_h1 = open(&egress, &policy, &offered(h2.port()), Alpn::Http1)
        .await
        .unwrap();
    assert_eq!(only_h1.protocol, Protocol::Http1);
    let fallback = open(&egress, &policy, &offered(h1.port()), Alpn::H2OrHttp1)
        .await
        .unwrap();
    assert_eq!(fallback.protocol, Protocol::Http1);
}

#[tokio::test]
async fn upstream_certificates_are_verified() {
    let trusted = Authority::new("Trusted");
    let other = Authority::new("Other");
    let server = Server::https(
        "127.0.0.1",
        &other.certificate(&["tls.test"]),
        Behaviour::Silence,
    )
    .await;
    let egress = Egress::new(
        ScriptedResolver::new(&[&["127.0.0.1"]]),
        trusted.roots(),
        Vec::new(),
    )
    .unwrap();
    let policy = TestPolicy::new(vec![lab("tls.test")]);
    let result = open(
        &egress,
        &policy,
        &format!("https://tls.test:{}/", server.port()),
        Alpn::Http1,
    )
    .await;
    assert!(matches!(result, Err(NetError::Tls(_))), "{result:?}");
}

#[tokio::test]
async fn out_of_scope_is_refused_before_any_packet() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("no"))).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let policy = TestPolicy::new(vec![lab("in.test")]);
    let result = open(
        &egress,
        &policy,
        &format!("http://out.test:{}/", server.port()),
        Alpn::Http1,
    )
    .await;
    assert!(
        matches!(result, Err(NetError::Denied(Denied::NotIncluded))),
        "{result:?}"
    );
    assert_eq!(resolver.call_count(), 0);
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_scope_change_stops_an_open_stream() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Silence).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("live.test")]);
    let mut opened = open(
        &egress,
        &policy,
        &format!("http://live.test:{}/", server.port()),
        Alpn::Http1,
    )
    .await
    .unwrap();
    opened
        .stream
        .write_all(b"GET / HTTP/1.1\r\nHost: live.test\r\n\r\n")
        .await
        .unwrap();
    policy.rules.lock().unwrap().push(rule(
        RuleAction::Exclude,
        HostKind::Exact,
        "other.test",
        false,
    ));
    let error = opened.stream.write_all(b"more").await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    let mut buffer = [0u8; 8];
    assert!(opened.stream.read(&mut buffer).await.is_err());
}

#[tokio::test]
async fn a_tunnel_connects_only_to_its_checked_address() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("tunnel"))).await;
    let egress = Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let destination =
        Destination::parse(&format!("https://elsewhere.test:{}/", server.port())).unwrap();
    let resolved = egress
        .resolve_tunnel(
            destination.host(),
            destination.port(),
            &aegis_net::Routes::direct(),
        )
        .await
        .unwrap();
    let client = TunnelClient {
        peer: "127.0.0.1:40000".parse().unwrap(),
        bind: "127.0.0.1:8080".parse().unwrap(),
    };
    let target = AuthorizedTarget::passthrough(destination, &resolved, client, &[]).unwrap();
    let (mut stream, connected) = egress
        .connect_tunnel(&target, &aegis_net::Routes::direct())
        .await
        .unwrap();
    assert_eq!(connected, server.address);
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert!(response.ends_with(b"tunnel"));
}

#[tokio::test]
async fn own_listeners_are_never_opened() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("me"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    egress.set_own_listeners(vec![server.address]);
    let policy = TestPolicy::new(vec![lab("self.test")]);
    let result = open(
        &egress,
        &policy,
        &format!("http://self.test:{}/", server.port()),
        Alpn::Http1,
    )
    .await;
    assert!(
        matches!(result, Err(NetError::Denied(Denied::OwnListener(_)))),
        "{result:?}"
    );
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn tool_opens_keep_to_the_projects_rate_and_browser_opens_do_not() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Silence).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = TestPolicy::new(vec![lab("paced.test")]);
    policy.settings.lock().unwrap().rate_per_sec = 5.0;
    let destination = Destination::parse(&format!("http://paced.test:{}/", server.port())).unwrap();
    let open_as = |pacing| {
        let (egress, policy, destination) = (&egress, &policy, &destination);
        async move {
            egress
                .open_paced(
                    &**policy,
                    destination,
                    Alpn::Http1,
                    pacing,
                    &CancellationToken::new(),
                )
                .await
                .unwrap()
        }
    };
    let started = std::time::Instant::now();
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(open_as(aegis_net::Pacing::Browser).await);
    }
    assert!(
        started.elapsed() < std::time::Duration::from_millis(150),
        "{:?}",
        started.elapsed()
    );
    let started = std::time::Instant::now();
    for _ in 0..3 {
        held.push(open_as(aegis_net::Pacing::Tool).await);
    }
    // Three tool opens at 5 per second: at least two 200 ms gaps.
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(380),
        "{:?}",
        started.elapsed()
    );
}

/// A scope change while a tool open waits for its turn decides it again.
#[tokio::test]
async fn a_tool_open_waiting_for_its_turn_is_decided_again_after_a_scope_change() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Silence).await;
    let egress = Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let policy = TestPolicy::new(vec![lab("paced.test")]);
    policy.settings.lock().unwrap().rate_per_sec = 0.5;
    let destination = Destination::parse(&format!("http://paced.test:{}/", server.port())).unwrap();
    let first = egress
        .open_paced(
            &*policy,
            &destination,
            Alpn::Http1,
            aegis_net::Pacing::Tool,
            &CancellationToken::new(),
        )
        .await;
    assert!(first.is_ok());
    let waiting = {
        let (egress, policy, destination) = (egress.clone(), policy.clone(), destination.clone());
        tokio::spawn(async move {
            egress
                .open_paced(
                    &*policy,
                    &destination,
                    Alpn::Http1,
                    aegis_net::Pacing::Tool,
                    &CancellationToken::new(),
                )
                .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    policy.rules.lock().unwrap().clear();
    let second = waiting.await.unwrap();
    assert!(matches!(second, Err(NetError::Denied(_))), "{second:?}");
    assert_eq!(server.connections(), 1);
}
