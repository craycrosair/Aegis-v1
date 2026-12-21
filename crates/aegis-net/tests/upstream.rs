// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Upstream proxies (ADR-0044) against real proxies on loopback: the
//! upstream relays to the address scope checked, rules never widen scope,
//! Aegis's own listeners and unsafe password sends are refused, and the
//! connection stays under the target's lease.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

mod support;

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use aegis_model::{
    HostKind, RuleAction, UpstreamHostMatch, UpstreamKind, UpstreamProxyInput, UpstreamRuleInput,
};
use aegis_net::{
    Alpn, CancellationToken, Egress, NetError, Policy, PolicyRead, ProxyCredentials, Resolver,
    Routes, RoutesRead, UpstreamFailure, UpstreamRoute, UpstreamSecret,
};
use aegis_scope::{AuthorizedTarget, Destination, TunnelClient};
use support::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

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

/// Routes everything matching `host` (or every host) through one upstream.
fn via(
    kind: UpstreamKind,
    host: &str,
    port: u16,
    secret: UpstreamSecret,
    cleartext: bool,
    only: Option<&str>,
) -> Routes {
    let proxy = UpstreamRoute {
        id: 1,
        proxy: UpstreamProxyInput {
            name: "corp".to_owned(),
            kind,
            host: host.to_owned(),
            port,
            allow_cleartext_credentials: cleartext,
        },
        secret,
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
    };
    Routes::new(vec![proxy], vec![rule]).unwrap()
}

fn routed(rules: Vec<aegis_model::ScopeRuleInput>, routes: Routes) -> Routed {
    Routed {
        policy: TestPolicy::new(rules),
        routes: Arc::new(routes),
    }
}

/// What a fixture proxy saw.
#[derive(Default)]
struct ProxySeen {
    connections: AtomicUsize,
    /// CONNECT request heads, or SOCKS5 targets as text.
    requests: Mutex<Vec<String>>,
}

/// An HTTP CONNECT proxy on loopback that relays to whatever address it is
/// asked for. `basic`, when set, is the Basic credential it requires.
async fn http_proxy(
    tls: Option<tokio_rustls::TlsAcceptor>,
    basic: Option<&'static str>,
) -> (SocketAddr, Arc<ProxySeen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(ProxySeen::default());
    let shared = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            shared.connections.fetch_add(1, Ordering::SeqCst);
            let (seen, tls) = (shared.clone(), tls.clone());
            tokio::spawn(async move {
                match tls {
                    None => relay_connect(tcp, &seen, basic).await,
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(tcp).await {
                            relay_connect(stream, &seen, basic).await;
                        }
                    }
                }
            });
        }
    });
    (address, seen)
}

async fn relay_connect<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut client: S,
    seen: &ProxySeen,
    basic: Option<&str>,
) {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if client.read(&mut byte).await.unwrap_or(0) == 0 {
            return;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8(head).unwrap();
    seen.requests.lock().unwrap().push(text.clone());
    if let Some(expected) = basic {
        let header = format!("Proxy-Authorization: Basic {expected}\r\n");
        if !text.contains(&header) {
            let _ = client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await;
            return;
        }
    }
    let target: SocketAddr = text
        .strip_prefix("CONNECT ")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|t| t.parse().ok())
        .expect("CONNECT names an address");
    let Ok(mut upstream) = TcpStream::connect(target).await else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

/// A SOCKS5 proxy on loopback; `auth` requires that user name and password.
async fn socks5_proxy(auth: Option<(&'static str, &'static str)>) -> (SocketAddr, Arc<ProxySeen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(ProxySeen::default());
    let shared = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            shared.connections.fetch_add(1, Ordering::SeqCst);
            let seen = shared.clone();
            tokio::spawn(async move {
                let mut head = [0_u8; 2];
                client.read_exact(&mut head).await.unwrap();
                let mut methods = vec![0_u8; usize::from(head[1])];
                client.read_exact(&mut methods).await.unwrap();
                if let Some((user, password)) = auth {
                    if !methods.contains(&2) {
                        client.write_all(&[5, 0xFF]).await.unwrap();
                        return;
                    }
                    client.write_all(&[5, 2]).await.unwrap();
                    let mut ver_len = [0_u8; 2];
                    client.read_exact(&mut ver_len).await.unwrap();
                    let mut u = vec![0_u8; usize::from(ver_len[1])];
                    client.read_exact(&mut u).await.unwrap();
                    let mut plen = [0_u8; 1];
                    client.read_exact(&mut plen).await.unwrap();
                    let mut p = vec![0_u8; usize::from(plen[0])];
                    client.read_exact(&mut p).await.unwrap();
                    let good = u == user.as_bytes() && p == password.as_bytes();
                    client.write_all(&[1, u8::from(!good)]).await.unwrap();
                    if !good {
                        return;
                    }
                } else {
                    client.write_all(&[5, 0]).await.unwrap();
                }
                let mut request = [0_u8; 4];
                client.read_exact(&mut request).await.unwrap();
                assert_eq!(
                    request[3], 1,
                    "Aegis asks for an IPv4 address, never a name"
                );
                let mut addr = [0_u8; 6];
                client.read_exact(&mut addr).await.unwrap();
                let target = SocketAddr::from((
                    [addr[0], addr[1], addr[2], addr[3]],
                    u16::from_be_bytes([addr[4], addr[5]]),
                ));
                seen.requests.lock().unwrap().push(target.to_string());
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    client
                        .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    return;
                };
                client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (address, seen)
}

fn tls_acceptor(certificate: &Certificate) -> tokio_rustls::TlsAcceptor {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.der.clone().into()],
        rustls::pki_types::PrivateKeyDer::try_from(certificate.key.clone()).unwrap(),
    )
    .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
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
    let routes = Routes::new(
        vec![UpstreamRoute {
            id: 1,
            proxy: UpstreamProxyInput {
                name: "corp".into(),
                kind: UpstreamKind::Http,
                host: "127.0.0.1".into(),
                port: proxy.port(),
                allow_cleartext_credentials: false,
            },
            secret: UpstreamSecret::None,
        }],
        vec![
            UpstreamRuleInput {
                host_match: UpstreamHostMatch::Exact,
                host: "app.test".into(),
                port: None,
                upstream: None,
            },
            UpstreamRuleInput {
                host_match: UpstreamHostMatch::Any,
                host: String::new(),
                port: None,
                upstream: Some(1),
            },
        ],
    )
    .unwrap();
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
