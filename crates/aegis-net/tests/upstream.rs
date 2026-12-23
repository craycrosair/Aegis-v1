// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Upstream proxies (ADR-0044) against real proxies on loopback: the
//! upstream relays to the address scope checked, rules never widen scope,
//! Aegis's own listeners and unsafe password sends are refused, and the
//! connection stays under the target's lease.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, atomic::Ordering},
};

use aegis_model::{
    HostKind, RuleAction, UpstreamHostMatch, UpstreamKind, UpstreamProxy, UpstreamProxyInput,
    UpstreamRuleInput, UpstreamSettings,
};
use aegis_net::{
    Alpn, CancellationToken, Egress, NetError, Policy, PolicyRead, ProxyCredentials, Resolver,
    Routes, RoutesRead, UpstreamFailure, UpstreamRoute, UpstreamSecret,
};
use aegis_scope::{AuthorizedTarget, Destination, TunnelClient};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Names resolve from a table; anything else fails to resolve.
#[derive(Debug)]
struct Names(HashMap<String, Vec<IpAddr>>);

impl Names {
    fn new(entries: &[(&str, &str)]) -> Arc<Self> {
        let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (name, address) in entries {
            map.entry((*name).to_owned()).or_default().push(ip(address));
        }
        Arc::new(Self(map))
    }
}

impl Resolver for Names {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>> {
        let answer = self
            .0
            .get(host)
            .cloned()
            .ok_or_else(|| std::io::Error::other("no such name"));
        Box::pin(async move { answer })
    }
}

/// A `TestPolicy` with routes.
struct Routed {
    policy: Arc<TestPolicy>,
    routes: Arc<Routes>,
}

impl Policy for Routed {
    fn current(&self) -> PolicyRead<'_> {
        self.policy.current()
    }

    fn routes(&self) -> RoutesRead<'_> {
        let routes = self.routes.clone();
        Box::pin(async move { Ok(routes) })
    }
}

/// [`Routed`] for a request approved for a direct connection only.
struct DirectOnly(Routed);

impl Policy for DirectOnly {
    fn current(&self) -> PolicyRead<'_> {
        self.0.current()
    }

    fn routes(&self) -> RoutesRead<'_> {
        self.0.routes()
    }

    fn accepts_route(&self, picked: Option<&UpstreamRoute>) -> bool {
        picked.is_none()
    }
}

/// Routes everything matching `host` (or every host) through one upstream.
fn via(
    kind: UpstreamKind,
    host: &str,
    port: u16,
    secret: UpstreamSecret,
    cleartext: bool,
    only: Option<&str>,
) -> Routes {
    let proxy = UpstreamProxy {
        id: 1,
        proxy: UpstreamProxyInput {
            name: "corp".to_owned(),
            kind,
            host: host.to_owned(),
            port,
            allow_cleartext_credentials: cleartext,
        },
        has_credentials: !matches!(secret, UpstreamSecret::None),
    };
    let rule = UpstreamRuleInput {
        host_match: if only.is_some() {
            UpstreamHostMatch::Exact
        } else {
            UpstreamHostMatch::Any
        },
        host: only.unwrap_or_default().to_owned(),
        port: None,
        upstream: Some(1),
        enabled: true,
    };
    let settings = UpstreamSettings {
        proxies: vec![proxy],
        rules: vec![rule],
    };
    let mut secret = Some(secret);
    Routes::from_settings(settings, |_| secret.take().unwrap()).unwrap()
}

fn routed(rules: Vec<aegis_model::ScopeRuleInput>, routes: Routes) -> Routed {
    Routed {
        policy: TestPolicy::new(rules),
        routes: Arc::new(routes),
    }
}

async fn open(egress: &Egress, policy: &Routed, url: &str) -> Result<aegis_net::Opened, NetError> {
    egress
        .open(
            policy,
            &Destination::parse(url).unwrap(),
            Alpn::Http1,
            &CancellationToken::new(),
        )
        .await
}

fn upstream_failure(error: NetError) -> UpstreamFailure {
    match error {
        NetError::Upstream { failure, .. } => failure,
        other => panic!("expected an upstream failure, got {other:?}"),
    }
}

#[tokio::test]
async fn plain_http_goes_through_connect_to_the_checked_address() {
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("via"))).await;
    let (proxy, seen) = http_proxy(None, None).await;
    let egress = Egress::new(
        Names::new(&[("app.test", "127.0.0.1")]),
        rustls::RootCertStore::empty(),
        Vec::new(),
    )
    .unwrap();
    let policy = routed(
        vec![lab("app.test")],
        via(
            UpstreamKind::Http,
            "127.0.0.1",
            proxy.port(),
            UpstreamSecret::None,
            false,
            None,
        ),
    );
    let url = format!("http://app.test:{}/x", origin.port());
    let mut opened = open(&egress, &policy, &url).await.unwrap();
    assert_eq!(opened.upstream.as_deref(), Some("corp"));
    assert_eq!(opened.connected, origin.address);
    let request = b"GET /x HTTP/1.1\r\nHost: app.test\r\n\r\n";
    opened.stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    opened.stream.read_to_end(&mut response).await.unwrap();
    assert!(response.ends_with(b"via"));
    // The upstream was asked for the address, never the name; the origin got
    // the bytes exactly as written.
    let connect = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        origin.address, origin.address
    );
    assert_eq!(seen.requests.lock().unwrap().clone(), vec![connect]);
    assert_eq!(
        origin.requests(),
        vec![String::from_utf8_lossy(request).into_owned()]
    );
}

#[tokio::test]
async fn https_through_socks5_is_still_verified_against_the_target_name() {
    let authority = Authority::new("Target CA");
    let certificate = authority.certificate(&["secure.test"]);
    let origin = Server::https("127.0.0.1", &certificate, Behaviour::Reply(ok("tls"))).await;
    let (proxy, seen) = socks5_proxy(Some(("alice", "pw"))).await;
    let egress = Egress::new(
        Names::new(&[("secure.test", "127.0.0.1")]),
        authority.roots(),
        Vec::new(),
    )
    .unwrap();
    let secret = UpstreamSecret::Present(ProxyCredentials::new("alice".into(), "pw".into()));
    let policy = routed(
        vec![lab("secure.test")],
        via(
            UpstreamKind::Socks5,
            "127.0.0.1",
            proxy.port(),
            secret,
            false,
            None,
        ),
    );
    let url = format!("https://secure.test:{}/", origin.port());
    let mut opened = open(&egress, &policy, &url).await.unwrap();
    opened
        .stream
        .write_all(b"GET / HTTP/1.1\r\nHost: secure.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    opened.stream.read_to_end(&mut response).await.unwrap();
    assert!(response.ends_with(b"tls"));
    assert_eq!(
        origin.seen.sni.lock().unwrap().clone(),
        vec![Some("secure.test".to_owned())]
    );
    assert_eq!(
        seen.requests.lock().unwrap().clone(),
        vec![origin.address.to_string()]
    );

    // A certificate for another name is refused through the upstream too.
    let wrong = authority.certificate(&["other.test"]);
    let impostor = Server::https("127.0.0.1", &wrong, Behaviour::Reply(ok("x"))).await;
    let error = open(
        &egress,
        &policy,
        &format!("https://secure.test:{}/", impostor.port()),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, NetError::Tls(aegis_net::TlsFailure::NameMismatch)),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_https_upstream_is_verified_and_carries_the_password_inside_tls() {
    let authority = Authority::new("Proxy CA");
    let proxy_cert = authority.certificate(&["proxy.lab"]);
    // "alice:pw" in base64.
    let (proxy, seen) = http_proxy(Some(tls_acceptor(&proxy_cert)), Some("YWxpY2U6cHc=")).await;
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("ok"))).await;
    let names = Names::new(&[("app.test", "127.0.0.1"), ("proxy.lab", "127.0.0.1")]);
    let egress = Egress::new(names.clone(), authority.roots(), Vec::new()).unwrap();
    let secret = || UpstreamSecret::Present(ProxyCredentials::new("alice".into(), "pw".into()));
    let policy = routed(
        vec![lab("app.test")],
        via(
            UpstreamKind::Https,
            "proxy.lab",
            proxy.port(),
            secret(),
            false,
            None,
        ),
    );
    let url = format!("http://app.test:{}/", origin.port());
    let opened = open(&egress, &policy, &url).await.unwrap();
    assert_eq!(opened.upstream.as_deref(), Some("corp"));
    assert_eq!(seen.requests.lock().unwrap().len(), 1);

    // A proxy whose certificate is not trusted is refused before CONNECT.
    let untrusting = Egress::new(names, rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let error = open(&untrusting, &policy, &url).await.unwrap_err();
    assert_eq!(
        upstream_failure(error),
        UpstreamFailure::Tls(aegis_net::TlsFailure::UntrustedIssuer)
    );
    assert_eq!(seen.requests.lock().unwrap().len(), 1);

    // A wrong password is a typed failure.
    let wrong = routed(
        vec![lab("app.test")],
        via(
            UpstreamKind::Https,
            "proxy.lab",
            proxy.port(),
            UpstreamSecret::Present(ProxyCredentials::new("alice".into(), "nope".into())),
            false,
            None,
        ),
    );
    let error = open(&egress, &wrong, &url).await.unwrap_err();
    assert_eq!(upstream_failure(error), UpstreamFailure::CredentialsRefused);
}

/// ADR-0044: a rule chooses how an allowed connection travels, and can never
/// make a refused one allowed.
#[tokio::test]
async fn a_rule_never_widens_scope() {
    let (proxy, seen) = http_proxy(None, None).await;
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("no"))).await;
    let names = Names::new(&[("in.test", "127.0.0.1"), ("out.test", "127.0.0.1")]);
    let egress = Egress::new(names, rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let every_host = || {
        via(
            UpstreamKind::Http,
            "127.0.0.1",
            proxy.port(),
            UpstreamSecret::None,
            false,
            None,
        )
    };

    // Not in scope at all.
    let policy = routed(vec![lab("in.test")], every_host());
    let error = open(
        &egress,
        &policy,
        &format!("http://out.test:{}/", origin.port()),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, NetError::Denied(_)), "{error:?}");

    // In scope by name, but its address is private and the rule does not
    // allow private addresses: the upstream could reach it, scope says no.
    let no_private = routed(
        vec![rule(RuleAction::Include, HostKind::Exact, "in.test", false)],
        every_host(),
    );
    let error = open(
        &egress,
        &no_private,
        &format!("http://in.test:{}/", origin.port()),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, NetError::Denied(_)), "{error:?}");

    // An excluded path stays excluded.
    let mut exclude = rule(RuleAction::Exclude, HostKind::Exact, "in.test", false);
    exclude.path_prefix = Some("/admin".to_owned());
    let excluded = routed(vec![lab("in.test"), exclude], every_host());
    let error = open(
        &egress,
        &excluded,
        &format!("http://in.test:{}/admin", origin.port()),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, NetError::Denied(_)), "{error:?}");

    assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
    assert_eq!(origin.connections(), 0);
}

#[tokio::test]
async fn an_upstream_that_is_one_of_aegiss_own_listeners_is_refused() {
    let (proxy, seen) = http_proxy(None, None).await;
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("no"))).await;
    let names = Names::new(&[("app.test", "127.0.0.1"), ("loop.test", "127.0.0.1")]);
    let egress = Egress::new(names, rustls::RootCertStore::empty(), vec![proxy]).unwrap();
    let url = format!("http://app.test:{}/", origin.port());
    for host in ["127.0.0.1", "loop.test", "::ffff:127.0.0.1"] {
        let policy = routed(
            vec![lab("app.test")],
            via(
                UpstreamKind::Http,
                host,
                proxy.port(),
                UpstreamSecret::None,
                false,
                None,
            ),
        );
        let error = open(&egress, &policy, &url).await.unwrap_err();
        assert_eq!(
            upstream_failure(error),
            UpstreamFailure::OwnListener,
            "{host}"
        );
    }
    // A wildcard bind covers every address on that port.
    egress.set_own_listeners(vec![SocketAddr::from(([0, 0, 0, 0], proxy.port()))]);
    let policy = routed(
        vec![lab("app.test")],
        via(
            UpstreamKind::Http,
            "127.0.0.1",
            proxy.port(),
            UpstreamSecret::None,
            false,
            None,
        ),
    );
    assert!(open(&egress, &policy, &url).await.is_err());
    assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
}

/// ADR-0044 decision 5.
#[tokio::test]
async fn a_password_is_not_sent_unencrypted_off_this_machine_unless_ticked() {
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("ok"))).await;
    // The upstream's name points at another machine. The refusal comes before
    // any connection is attempted, so nothing leaves this one.
    let names = Names::new(&[("app.test", "127.0.0.1"), ("proxy.lan", "10.255.255.1")]);
    let egress = Egress::new(names, rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let url = format!("http://app.test:{}/", origin.port());
    for kind in [UpstreamKind::Http, UpstreamKind::Socks5] {
        let secret = UpstreamSecret::Present(ProxyCredentials::new("a".into(), "b".into()));
        let policy = routed(
            vec![lab("app.test")],
            via(kind, "proxy.lan", 3128, secret, false, None),
        );
        let error = open(&egress, &policy, &url).await.unwrap_err();
        assert_eq!(
            upstream_failure(error),
            UpstreamFailure::CleartextCredentials,
            "{kind:?}"
        );
    }

    // On loopback the same upstream is used.
    let (proxy, seen) = socks5_proxy(Some(("a", "b"))).await;
    let local = routed(
        vec![lab("app.test")],
        via(
            UpstreamKind::Socks5,
            "127.0.0.1",
            proxy.port(),
            UpstreamSecret::Present(ProxyCredentials::new("a".into(), "b".into())),
            false,
            None,
        ),
    );
    open(&egress, &local, &url).await.unwrap();
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);

    // A password the keyring could not give sends nothing.
    let lost = routed(
        vec![lab("app.test")],
        via(
            UpstreamKind::Socks5,
            "127.0.0.1",
            proxy.port(),
            UpstreamSecret::Unavailable("the keyring is locked".into()),
            false,
            None,
        ),
    );
    let error = open(&egress, &lost, &url).await.unwrap_err();
    assert!(matches!(
        upstream_failure(error),
        UpstreamFailure::CredentialsUnavailable(_)
    ));
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_scope_change_ends_a_connection_through_an_upstream() {
    let origin = Server::http("127.0.0.1", 0, Behaviour::Silence).await;
    let (proxy, _) = http_proxy(None, None).await;
    let names = Names::new(&[("app.test", "127.0.0.1")]);
    let egress = Egress::new(names, rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let policy = routed(
        vec![lab("app.test")],
        via(
            UpstreamKind::Http,
            "127.0.0.1",
            proxy.port(),
            UpstreamSecret::None,
            false,
            None,
        ),
    );
    let mut opened = open(
        &egress,
        &policy,
        &format!("http://app.test:{}/", origin.port()),
    )
    .await
    .unwrap();
    drop(policy.policy.rules.authority.revoke());
    let error = opened
        .stream
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn a_name_aegis_cannot_resolve_is_never_handed_to_the_upstream() {
    let (proxy, seen) = http_proxy(None, None).await;
    let egress = Egress::new(Names::new(&[]), rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let policy = routed(
        vec![lab("intranet.corp")],
        via(
            UpstreamKind::Http,
            "127.0.0.1",
            proxy.port(),
            UpstreamSecret::None,
            false,
            None,
        ),
    );
    let error = open(&egress, &policy, "http://intranet.corp/")
        .await
        .unwrap_err();
    assert_eq!(upstream_failure(error), UpstreamFailure::TargetNotResolved);
    // Without a rule for it, the plain resolution error.
    let direct = routed(vec![lab("intranet.corp")], Routes::direct());
    let error = open(&egress, &direct, "http://intranet.corp/")
        .await
        .unwrap_err();
    assert_eq!(error, NetError::Resolve);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_direct_rule_ahead_of_an_upstream_rule_connects_directly() {
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("d"))).await;
    let (proxy, seen) = http_proxy(None, None).await;
    let names = Names::new(&[("app.test", "127.0.0.1")]);
    let egress = Egress::new(names, rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let settings = UpstreamSettings {
        proxies: vec![UpstreamProxy {
            id: 1,
            proxy: UpstreamProxyInput {
                name: "corp".into(),
                kind: UpstreamKind::Http,
                host: "127.0.0.1".into(),
                port: proxy.port(),
                allow_cleartext_credentials: false,
            },
            has_credentials: false,
        }],
        rules: vec![
            UpstreamRuleInput {
                host_match: UpstreamHostMatch::Exact,
                host: "app.test".into(),
                port: None,
                upstream: None,
                enabled: true,
            },
            UpstreamRuleInput {
                host_match: UpstreamHostMatch::Any,
                host: String::new(),
                port: None,
                upstream: Some(1),
                enabled: true,
            },
        ],
    };
    let routes = Routes::from_settings(settings, |_| UpstreamSecret::None).unwrap();
    let policy = routed(vec![lab("app.test")], routes);
    let opened = open(
        &egress,
        &policy,
        &format!("http://app.test:{}/", origin.port()),
    )
    .await
    .unwrap();
    assert_eq!(opened.upstream, None);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
}

/// The policy is asked about the route that was picked, and a no means that
/// neither the upstream nor the target is connected to.
#[tokio::test]
async fn a_route_the_policy_refuses_connects_to_nothing() {
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("x"))).await;
    let (proxy, seen) = http_proxy(None, None).await;
    let names = Names::new(&[("app.test", "127.0.0.1")]);
    let egress = Egress::new(names, rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let url = format!("http://app.test:{}/", origin.port());
    let through = |only| {
        let none = UpstreamSecret::None;
        let routes = via(
            UpstreamKind::Http,
            "127.0.0.1",
            proxy.port(),
            none,
            false,
            only,
        );
        DirectOnly(routed(vec![lab("app.test")], routes))
    };
    let cancel = CancellationToken::new();
    let to = Destination::parse(&url).unwrap();
    let refused = through(None);
    let opened = egress.open(&refused, &to, Alpn::Http1, &cancel).await;
    assert_eq!(opened.unwrap_err(), NetError::RouteChanged);
    let sent = egress.send(&refused, get(&url), &cancel).await;
    assert_eq!(sent.unwrap_err(), NetError::RouteChanged);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
    assert_eq!(origin.connections(), 0);
    // A rule for another host leaves this one direct, which is accepted.
    let accepted = through(Some("other.test"));
    let opened = egress.open(&accepted, &to, Alpn::Http1, &cancel).await;
    assert_eq!(opened.unwrap().upstream, None);
}

#[tokio::test]
async fn a_request_sent_by_a_tool_records_the_upstream_it_used() {
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("tool"))).await;
    let (proxy, seen) = http_proxy(None, None).await;
    let names = Names::new(&[("app.test", "127.0.0.1")]);
    let egress = Egress::new(names, rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let policy = routed(
        vec![lab("app.test")],
        via(
            UpstreamKind::Http,
            "127.0.0.1",
            proxy.port(),
            UpstreamSecret::None,
            false,
            None,
        ),
    );
    let response = egress
        .send(
            &policy,
            get(&format!("http://app.test:{}/", origin.port())),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(response.body, b"tool");
    assert_eq!(response.hops[0].upstream.as_deref(), Some("corp"));
    assert_eq!(response.hops[0].connected, origin.address);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_out_of_scope_tunnel_follows_the_rules_too() {
    let origin = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("pass"))).await;
    let (proxy, seen) = http_proxy(None, None).await;
    let names = Names::new(&[("elsewhere.test", "127.0.0.1")]);
    let egress = Egress::new(names, rustls::RootCertStore::empty(), Vec::new()).unwrap();
    let routes = via(
        UpstreamKind::Http,
        "127.0.0.1",
        proxy.port(),
        UpstreamSecret::None,
        false,
        Some("elsewhere.test"),
    );
    let destination =
        Destination::parse(&format!("http://elsewhere.test:{}/", origin.port())).unwrap();
    let addresses = egress
        .resolve_tunnel(destination.host(), destination.port(), &routes)
        .await
        .unwrap();
    let bind: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let target = AuthorizedTarget::passthrough(
        destination,
        &addresses,
        TunnelClient {
            peer: "127.0.0.1:50000".parse().unwrap(),
            bind,
        },
        &egress.listeners(),
    )
    .unwrap();
    let (mut stream, connected) = egress.connect_tunnel(&target, &routes).await.unwrap();
    assert_eq!(connected, origin.address);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: elsewhere.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert!(response.ends_with(b"pass"));
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);

    // A name Aegis cannot resolve is not handed to the upstream either.
    let missing = aegis_scope::Host::Domain("missing.test".into());
    let unmatched = egress
        .resolve_tunnel(&missing, 80, &routes)
        .await
        .unwrap_err();
    assert_eq!(unmatched, NetError::Resolve);
    let every_host = via(
        UpstreamKind::Http,
        "127.0.0.1",
        proxy.port(),
        UpstreamSecret::None,
        false,
        None,
    );
    let error = egress
        .resolve_tunnel(&missing, 80, &every_host)
        .await
        .unwrap_err();
    assert_eq!(upstream_failure(error), UpstreamFailure::TargetNotResolved);
}
