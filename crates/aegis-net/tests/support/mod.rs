// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Local fixtures: servers on loopback, a scripted resolver, test certificates.
//! Listeners are needed here, so the socket bans are lifted for this file only.
#![allow(clippy::disallowed_methods, clippy::unwrap_used, clippy::expect_used)]
#![allow(dead_code, missing_debug_implementations, unreachable_pub)]

use std::{
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use aegis_lease::{Authority as Permissions, Change};
use aegis_model::{HostKind, ProjectId, ProjectSettings, RuleAction, ScopeRule, ScopeRuleInput};
use aegis_net::{
    CancellationToken, Egress, NetError, Policy, PolicyRead, PolicyUnavailable, Request, Resolver,
    Response, SafeMethod,
};
use aegis_scope::{Destination, Scope};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::{RootCertStore, ServerConfig, pki_types::PrivateKeyDer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

pub fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[derive(Debug)]
pub struct ScriptedResolver {
    answers: Mutex<Vec<Vec<IpAddr>>>,
    pub calls: Mutex<Vec<String>>,
}

impl ScriptedResolver {
    /// Each lookup takes the next answer; the last one repeats.
    pub fn new(answers: &[&[&str]]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(
                answers
                    .iter()
                    .map(|a| a.iter().map(|s| ip(s)).collect())
                    .collect(),
            ),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl Resolver for ScriptedResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>> {
        self.calls.lock().unwrap().push(host.to_owned());
        let mut answers = self.answers.lock().unwrap();
        let answer = if answers.len() > 1 {
            answers.remove(0)
        } else {
            answers.first().cloned().unwrap_or_default()
        };
        Box::pin(async move { Ok(answer) })
    }
}

pub fn rule(action: RuleAction, kind: HostKind, host: &str, allow_private: bool) -> ScopeRuleInput {
    ScopeRuleInput {
        action,
        scheme: None,
        host_kind: kind,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private,
        note: None,
    }
}

/// Include `host` and permit private addresses, as lab testing needs.
pub fn lab(host: &str) -> ScopeRuleInput {
    rule(RuleAction::Include, HostKind::Exact, host, true)
}

/// A rule list that behaves like the engine's: changing it revokes every lease
/// and moves the revision, reading it does neither.
pub struct Rules {
    list: Mutex<Vec<ScopeRuleInput>>,
    pub authority: Permissions,
    revision: AtomicI64,
}

pub struct RulesGuard<'a> {
    // Declared first, so the rules are free again before the change ends.
    list: MutexGuard<'a, Vec<ScopeRuleInput>>,
    change: Option<Change>,
    owner: &'a Rules,
}

impl Rules {
    pub fn new(rules: Vec<ScopeRuleInput>) -> Self {
        Self {
            list: Mutex::new(rules),
            authority: Permissions::new(),
            revision: AtomicI64::new(1),
        }
    }

    pub fn lock(&self) -> Result<RulesGuard<'_>, Infallible> {
        Ok(RulesGuard {
            list: self.list.lock().unwrap(),
            change: None,
            owner: self,
        })
    }
}

impl Deref for RulesGuard<'_> {
    type Target = Vec<ScopeRuleInput>;

    fn deref(&self) -> &Self::Target {
        &self.list
    }
}

impl DerefMut for RulesGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        if self.change.is_none() {
            self.change = Some(self.owner.authority.revoke());
            self.owner.revision.fetch_add(1, Ordering::SeqCst);
        }
        &mut self.list
    }
}

pub struct TestPolicy {
    pub project: ProjectId,
    pub rules: Rules,
    pub settings: Mutex<ProjectSettings>,
    pub broken: Mutex<bool>,
}

impl TestPolicy {
    pub fn new(rules: Vec<ScopeRuleInput>) -> Arc<Self> {
        Self::with_project(
            ProjectId::parse("00000000-0000-4000-8000-000000000001").unwrap(),
            rules,
        )
    }

    pub fn with_project(project: ProjectId, rules: Vec<ScopeRuleInput>) -> Arc<Self> {
        Arc::new(Self {
            project,
            rules: Rules::new(rules),
            settings: Mutex::new(ProjectSettings {
                rate_per_sec: 100.0,
                max_redirects: 3,
                timeout_secs: 5,
            }),
            broken: Mutex::new(false),
        })
    }
}

impl Policy for TestPolicy {
    fn current(&self) -> PolicyRead<'_> {
        Box::pin(async move {
            if *self.broken.lock().unwrap() {
                return Err(PolicyUnavailable);
            }
            // The lease comes first, as `Policy` requires.
            let grant = self.rules.authority.grant();
            let revision = self.rules.revision.load(Ordering::SeqCst);
            let rules: Vec<ScopeRule> = (1..)
                .zip(self.rules.lock().unwrap().iter())
                .map(|(id, rule)| ScopeRule {
                    id,
                    rule: rule.clone(),
                })
                .collect();
            let scope = Scope::new(self.project.clone(), revision, &rules)
                .map_err(|_| PolicyUnavailable)?;
            Ok((scope.leased(grant), *self.settings.lock().unwrap()))
        })
    }
}

pub fn get(url: &str) -> Request {
    Request {
        destination: Destination::parse(url).unwrap(),
        method: SafeMethod::Get,
        follow_redirects: false,
    }
}

pub fn follow(url: &str) -> Request {
    Request {
        follow_redirects: true,
        ..get(url)
    }
}

pub fn egress(resolver: Arc<ScriptedResolver>) -> Egress {
    Egress::new(resolver, RootCertStore::empty(), Vec::new()).unwrap()
}

pub async fn send(
    egress: &Egress,
    policy: &TestPolicy,
    request: Request,
) -> Result<Response, NetError> {
    egress
        .send(policy, request, &CancellationToken::new())
        .await
}

pub fn reply(status_line: &str, headers: &[&str], body: &str) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status_line}\r\n");
    for header in headers {
        out.push_str(header);
        out.push_str("\r\n");
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    out.into_bytes()
}

pub fn ok(body: &str) -> Vec<u8> {
    reply("200 OK", &[], body)
}

pub fn redirect(to: &str) -> Vec<u8> {
    reply("302 Found", &[&format!("Location: {to}")], "")
}

#[derive(Default)]
pub struct Seen {
    pub connections: AtomicUsize,
    pub open: AtomicUsize,
    pub peak_open: AtomicUsize,
    pub requests: Mutex<Vec<String>>,
    pub sni: Mutex<Vec<Option<String>>>,
    /// Every byte read from clients.
    pub bytes: AtomicUsize,
    /// Responses (whole or partial) written.
    pub answered: AtomicUsize,
    /// Lets `Held` servers answer.
    pub release: tokio::sync::Notify,
    /// TLS handshakes that resumed an earlier session.
    pub resumed: AtomicUsize,
}

#[derive(Clone)]
pub enum Behaviour {
    Reply(Vec<u8>),
    /// Reads the request and then says nothing.
    Silence,
    /// Writes part of a response and then says nothing more.
    Stall(Vec<u8>),
    /// Replies once the test says so.
    Held(Vec<u8>),
    /// Replies after a delay.
    Slow(Duration, Vec<u8>),
}

pub struct Server {
    pub address: SocketAddr,
    pub seen: Arc<Seen>,
}

impl Server {
    pub fn port(&self) -> u16 {
        self.address.port()
    }

    pub fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<String> {
        self.seen.requests.lock().unwrap().clone()
    }

    pub async fn http(address: &str, port: u16, behaviour: Behaviour) -> Self {
        Self::start(address, port, None, behaviour).await
    }

    pub async fn https(address: &str, certificate: &Certificate, behaviour: Behaviour) -> Self {
        Self::https_alpn(address, certificate, &[], behaviour).await
    }

    /// An HTTPS server that offers these ALPN protocols.
    pub async fn https_alpn(
        address: &str,
        certificate: &Certificate,
        alpn: &[&[u8]],
        behaviour: Behaviour,
    ) -> Self {
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der.clone().into()],
            PrivateKeyDer::try_from(certificate.key.clone()).unwrap(),
        )
        .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Self::start(
            address,
            0,
            Some(TlsAcceptor::from(Arc::new(config))),
            behaviour,
        )
        .await
    }

    async fn start(
        address: &str,
        port: u16,
        tls: Option<TlsAcceptor>,
        behaviour: Behaviour,
    ) -> Self {
        let listener = TcpListener::bind((ip(address), port)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Seen::default());
        let shared = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let (seen, tls, behaviour) = (shared.clone(), tls.clone(), behaviour.clone());
                tokio::spawn(async move {
                    let open = seen.open.fetch_add(1, Ordering::SeqCst) + 1;
                    seen.peak_open.fetch_max(open, Ordering::SeqCst);
                    match tls {
                        None => serve(tcp, &seen, behaviour).await,
                        Some(acceptor) => {
                            if let Ok(stream) = acceptor.accept(tcp).await {
                                let name = stream.get_ref().1.server_name().map(str::to_owned);
                                seen.sni.lock().unwrap().push(name);
                                if stream.get_ref().1.handshake_kind()
                                    == Some(rustls::HandshakeKind::Resumed)
                                {
                                    seen.resumed.fetch_add(1, Ordering::SeqCst);
                                }
                                serve(stream, &seen, behaviour).await;
                            }
                        }
                    }
                    seen.open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self { address, seen }
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    seen: &Seen,
    behaviour: Behaviour,
) {
    let mut head = Vec::new();
    let mut buffer = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                seen.bytes.fetch_add(n, Ordering::SeqCst);
                head.extend_from_slice(&buffer[..n]);
            }
        }
    }
    seen.requests
        .lock()
        .unwrap()
        .push(String::from_utf8_lossy(&head).into_owned());
    match behaviour {
        Behaviour::Reply(bytes) => {
            let _ = stream.write_all(&bytes).await;
        }
        Behaviour::Silence => {
            // Returns when the client hangs up.
            while matches!(stream.read(&mut buffer).await, Ok(n) if n > 0) {}
        }
        Behaviour::Stall(bytes) => {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.flush().await;
            seen.answered.fetch_add(1, Ordering::SeqCst);
            while matches!(stream.read(&mut buffer).await, Ok(n) if n > 0) {}
        }
        Behaviour::Held(bytes) => {
            seen.release.notified().await;
            let _ = stream.write_all(&bytes).await;
        }
        Behaviour::Slow(delay, bytes) => {
            tokio::time::sleep(delay).await;
            let _ = stream.write_all(&bytes).await;
        }
    }
    let _ = stream.shutdown().await;
}

pub struct Certificate {
    pub der: Vec<u8>,
    pub key: Vec<u8>,
}

pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    der: Vec<u8>,
}

impl Authority {
    /// Authorities with the same name are indistinguishable until the
    /// signature is checked.
    pub fn new(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let der = params.self_signed(&key).unwrap().der().to_vec();
        Self {
            issuer: Issuer::new(params, key),
            der,
        }
    }

    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.der.clone().into()).unwrap();
        roots
    }

    fn issue(&self, names: &[&str], expired: bool) -> Certificate {
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        if expired {
            params.not_before = date_time_ymd(2000, 1, 1);
            params.not_after = date_time_ymd(2001, 1, 1);
        }
        let der = params.signed_by(&key, &self.issuer).unwrap().der().to_vec();
        Certificate {
            der,
            key: key.serialize_der(),
        }
    }

    pub fn certificate(&self, names: &[&str]) -> Certificate {
        self.issue(names, false)
    }

    pub fn expired(&self, names: &[&str]) -> Certificate {
        self.issue(names, true)
    }
}

/// Whether this host can bind the IPv6 loopback. Some CI and container hosts
/// cannot; a test that needs it says so and passes vacuously there.
#[allow(dead_code, clippy::print_stderr)]
pub fn ipv6_loopback_available() -> bool {
    let available = std::net::TcpListener::bind("[::1]:0").is_ok();
    if !available {
        eprintln!("skipped: this host has no IPv6 loopback");
    }
    available
}
