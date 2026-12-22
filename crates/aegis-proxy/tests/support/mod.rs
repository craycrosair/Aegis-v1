// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Loopback fixtures for the proxy tests: a policy that leases like the
//! engine, an in-memory recorder, origin servers with their own CA, and a
//! browser stand-in. Listeners and client sockets are needed here, so the
//! socket bans are lifted for this file only. Everything binds 127.0.0.1.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
#![allow(dead_code, missing_debug_implementations, unreachable_pub)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aegis_ca::{CertificateAuthority, LeafName};
use aegis_http::{BodyCapture, HeadReader, Limits, copy_body, request_framing};
use aegis_lease::Authority as Permissions;
use aegis_model::{HostKind, ProjectId, ProjectSettings, RuleAction, ScopeRule, ScopeRuleInput};
use aegis_net::{Egress, Policy, PolicyRead, PolicyUnavailable, Resolver};
use aegis_proxy::{
    Intercept, Proxy, ProxyDeps, RecordError, RecordFuture, RecordedRequest, RecordedResponse,
    RecordedWsMessage, Recorder, WsSummary,
};
use aegis_scope::Scope;
use bytes::Bytes;
use rustls::pki_types::{PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Every name resolves to 127.0.0.1.
#[derive(Debug)]
pub struct Loopback;

impl Resolver for Loopback {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async { Ok(vec![IpAddr::from([127, 0, 0, 1])]) })
    }
}

pub fn lab(host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: true,
        note: None,
    }
}

/// Leases like the engine: a change revokes every lease first.
pub struct TestPolicy {
    rules: Mutex<Vec<ScopeRuleInput>>,
    authority: Permissions,
    revision: AtomicI64,
}

impl TestPolicy {
    pub fn new(hosts: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            rules: Mutex::new(hosts.iter().map(|h| lab(h)).collect()),
            authority: Permissions::new(),
            revision: AtomicI64::new(1),
        })
    }

    pub fn set(&self, hosts: &[&str]) {
        self.set_rules(hosts.iter().map(|h| lab(h)).collect());
    }

    pub fn set_rules(&self, new: Vec<ScopeRuleInput>) {
        let mut rules = self.rules.lock().unwrap();
        let _change = self.authority.revoke();
        self.revision.fetch_add(1, Ordering::SeqCst);
        *rules = new;
    }
}

impl Policy for TestPolicy {
    fn current(&self) -> PolicyRead<'_> {
        Box::pin(async move {
            let grant = self.authority.grant();
            let revision = self.revision.load(Ordering::SeqCst);
            let rules: Vec<ScopeRule> = (1..)
                .zip(self.rules.lock().unwrap().iter())
                .map(|(id, rule)| ScopeRule {
                    id,
                    rule: rule.clone(),
                })
                .collect();
            let project = ProjectId::parse("00000000-0000-4000-8000-000000000001").unwrap();
            let scope = Scope::new(project, revision, &rules).map_err(|_| PolicyUnavailable)?;
            let settings = ProjectSettings {
                rate_per_sec: 100.0,
                max_redirects: 3,
                timeout_secs: 10,
            };
            Ok((scope.leased(grant), settings))
        })
    }
}

#[derive(Default)]
pub struct Record {
    pub request: Option<RecordedRequest>,
    pub response: Option<RecordedResponse>,
}

/// History in memory.
#[derive(Default)]
pub struct Memory {
    pub exchanges: Mutex<Vec<Record>>,
    pub ws: Mutex<Vec<(i64, RecordedWsMessage)>>,
    pub ws_done: Mutex<Vec<(i64, WsSummary)>>,
}

impl Memory {
    pub fn count(&self) -> usize {
        self.exchanges.lock().unwrap().len()
    }

    /// Waits for `n` exchanges to be complete.
    pub async fn completed(&self, n: usize) -> Vec<(RecordedRequest, RecordedResponse)> {
        // A generous limit: the machine may be busy with other tests.
        for _ in 0..1_200 {
            {
                let all = self.exchanges.lock().unwrap();
                let done: Vec<_> = all
                    .iter()
                    .filter_map(|r| Some((r.request.clone()?, r.response.clone()?)))
                    .collect();
                if done.len() >= n {
                    return done;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("history did not reach {n} complete exchanges");
    }
}

impl Recorder for Memory {
    fn begin(&self, request: RecordedRequest) -> RecordFuture<'_, i64> {
        Box::pin(async move {
            let mut all = self.exchanges.lock().unwrap();
            all.push(Record {
                request: Some(request),
                response: None,
            });
            Ok(i64::try_from(all.len()).unwrap())
        })
    }

    fn complete(&self, id: i64, response: RecordedResponse) -> RecordFuture<'_, ()> {
        Box::pin(async move {
            let mut all = self.exchanges.lock().unwrap();
            let index = usize::try_from(id - 1).map_err(|_| RecordError("bad id".to_owned()))?;
            let record = all
                .get_mut(index)
                .ok_or_else(|| RecordError("no such id".to_owned()))?;
            record.response = Some(response);
            Ok(())
        })
    }

    fn ws_message(&self, exchange_id: i64, message: RecordedWsMessage) -> RecordFuture<'_, ()> {
        Box::pin(async move {
            self.ws.lock().unwrap().push((exchange_id, message));
            Ok(())
        })
    }

    fn ws_finished(&self, exchange_id: i64, summary: WsSummary) -> RecordFuture<'_, ()> {
        Box::pin(async move {
            self.ws_done.lock().unwrap().push((exchange_id, summary));
            Ok(())
        })
    }
}

/// A CA for the origin servers, trusted by the egress layer only.
pub struct Origins {
    pub ca: CertificateAuthority,
}

impl Origins {
    pub fn new() -> Self {
        let (ca, _) = CertificateAuthority::generate("Origin test CA").unwrap();
        Self { ca }
    }

    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.root_der().to_vec().into()).unwrap();
        roots
    }

    pub fn tls(&self, host: &str, alpn: &[&[u8]]) -> TlsAcceptor {
        let leaf = self.ca.leaf(&LeafName::Dns(host.to_owned())).unwrap();
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                leaf.chain.iter().map(|c| c.clone().into()).collect(),
                PrivateKeyDer::try_from(leaf.key_pkcs8.to_vec()).unwrap(),
            )
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        TlsAcceptor::from(Arc::new(config))
    }
}

/// What an origin server saw.
#[derive(Default)]
pub struct Seen {
    pub connections: AtomicUsize,
    /// Each request exactly as received (head and body bytes).
    pub requests: Mutex<Vec<Vec<u8>>>,
}

impl Seen {
    pub fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }
}

pub struct Origin {
    pub port: u16,
    pub seen: Arc<Seen>,
}

/// An HTTP/1.1 origin, over TLS when `tls` is given. It answers every
/// request with `respond(request bytes)` and keeps the connection open.
pub async fn h1_origin<F>(tls: Option<TlsAcceptor>, respond: F) -> Origin
where
    F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let respond = Arc::new(respond);
    let counted = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            counted.connections.fetch_add(1, Ordering::SeqCst);
            // As production servers do; with Nagle on, a TLS server's split
            // writes wait on the client's delayed ACK.
            let _ = stream.set_nodelay(true);
            let seen = counted.clone();
            let respond = respond.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(tls) => {
                        if let Ok(stream) = tls.accept(stream).await {
                            serve_h1(stream, &seen, &*respond).await;
                        }
                    }
                    None => serve_h1(stream, &seen, &*respond).await,
                }
            });
        }
    });
    Origin { port, seen }
}

async fn serve_h1<S, F>(stream: S, seen: &Seen, respond: &F)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: Fn(&[u8]) -> Vec<u8>,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = HeadReader::new(read);
    loop {
        let Ok(Some(head)) = reader.request_head(&Limits::default()).await else {
            return;
        };
        let mut bytes = head.raw.clone();
        let Ok(framing) = request_framing(&head) else {
            return;
        };
        let mut capture = BodyCapture::new(64 * 1024 * 1024).with_raw();
        if copy_body(
            &mut reader,
            framing,
            None::<&mut tokio::io::Sink>,
            &mut capture,
            u64::MAX,
        )
        .await
        .is_err()
        {
            return;
        }
        bytes.extend_from_slice(&capture.raw.unwrap_or_default());
        seen.requests.lock().unwrap().push(bytes.clone());
        let upgrade = head.headers.iter().any(|h| h.is("upgrade"));
        if write.write_all(&respond(&bytes)).await.is_err() {
            return;
        }
        if upgrade {
            // Echo whatever follows the switch.
            let (mut read, leftover) = reader.into_parts();
            let _ = write.write_all(&leftover).await;
            let mut buffer = [0u8; 4096];
            while let Ok(n) = read.read(&mut buffer).await {
                if n == 0 || write.write_all(&buffer[..n]).await.is_err() {
                    return;
                }
            }
            return;
        }
    }
}

/// An HTTP/2 origin over TLS. Answers each request with status 200, a
/// `x-method` header, the codings it was offered in `x-offered`, and the request body echoed after `echo:`.
pub async fn h2_origin(tls: TlsAcceptor) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let counted = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            counted.connections.fetch_add(1, Ordering::SeqCst);
            let tls = tls.clone();
            let seen = counted.clone();
            tokio::spawn(async move {
                let Ok(stream) = tls.accept(stream).await else {
                    return;
                };
                let Ok(mut connection) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let (parts, mut body) = request.into_parts();
                        let mut data = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            data.extend_from_slice(&chunk);
                        }
                        let mut seen_text =
                            format!("{} {}\r\n", parts.method, parts.uri).into_bytes();
                        seen_text.extend_from_slice(&data);
                        seen.requests.lock().unwrap().push(seen_text);
                        let offered = parts.headers.get("accept-encoding");
                        let response = http::Response::builder()
                            .status(200)
                            .header("x-method", parts.method.as_str())
                            .header("x-offered", offered.map_or(&b""[..], |v| v.as_bytes()))
                            .header("alt-svc", "h3=\":443\"")
                            .body(())
                            .unwrap();
                        let mut out = respond.send_response(response, false).unwrap();
                        let mut echoed = b"echo:".to_vec();
                        echoed.extend_from_slice(&data);
                        let _ = out.send_data(Bytes::from(echoed), true);
                    });
                }
            });
        }
    });
    Origin { port, seen }
}

/// The proxy with its egress layer, trusting `origins`' CA.
pub struct Running {
    pub proxy: Proxy,
    pub egress: Arc<Egress>,
    pub policy: Arc<TestPolicy>,
    pub history: Arc<Memory>,
    pub intercept: Arc<Intercept>,
    pub ca: Arc<CertificateAuthority>,
}

pub async fn start(origins: &Origins, scope: &[&str], with_ca: bool) -> Running {
    let egress = Arc::new(Egress::new(Arc::new(Loopback), origins.roots(), Vec::new()).unwrap());
    let policy = TestPolicy::new(scope);
    let history = Arc::new(Memory::default());
    let intercept = Arc::new(Intercept::default());
    let (ca, _) = CertificateAuthority::generate("Aegis test interception CA").unwrap();
    let ca = Arc::new(ca);
    let proxy = Proxy::start(
        ProxyDeps {
            egress: egress.clone(),
            policy: policy.clone(),
            recorder: history.clone(),
            intercept: intercept.clone(),
        },
        with_ca.then(|| ca.clone()),
        0,
    )
    .await
    .unwrap();
    Running {
        proxy,
        egress,
        policy,
        history,
        intercept,
        ca,
    }
}

/// A plain TCP connection to `address`, as a browser makes to the proxy.
pub async fn dial(address: SocketAddr) -> TcpStream {
    TcpStream::connect(address).await.unwrap()
}

/// The same with Nagle's algorithm off, as Chromium, Firefox and curl open
/// their connections (for the latency measurement).
pub async fn dial_nodelay(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).await.unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

/// Sends CONNECT and returns the stream and the proxy's answer head.
pub async fn connect(proxy: SocketAddr, authority: &str) -> (TcpStream, String) {
    let mut stream = dial(proxy).await;
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    (stream, String::from_utf8_lossy(&head).into_owned())
}

/// [`connect`] on a connection with Nagle's algorithm off.
pub async fn connect_nodelay(proxy: SocketAddr, authority: &str) -> (TcpStream, String) {
    let mut stream = dial_nodelay(proxy).await;
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    (stream, String::from_utf8_lossy(&head).into_owned())
}

/// TLS through a CONNECT tunnel, trusting `root` and offering `alpn`.
pub async fn tls_via(
    stream: TcpStream,
    root: &[u8],
    sni: &str,
    alpn: &[&[u8]],
) -> std::io::Result<TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(root.to_vec().into()).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(sni.to_owned()).unwrap(), stream)
        .await
}

/// Reads one HTTP/1.1 response with a Content-Length body.
pub async fn read_response<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> (String, Vec<u8>) {
    let mut reader = HeadReader::new(stream);
    let head = reader.response_head(&Limits::default()).await.unwrap();
    let framing = aegis_http::response_framing(&head, "GET").unwrap();
    let mut capture = BodyCapture::new(64 * 1024 * 1024);
    copy_body(
        &mut reader,
        framing,
        None::<&mut tokio::io::Sink>,
        &mut capture,
        u64::MAX,
    )
    .await
    .unwrap();
    (
        String::from_utf8_lossy(&head.raw).into_owned(),
        capture.data,
    )
}

pub fn ok(body: &str, extra: &[&str]) -> Vec<u8> {
    let mut out = "HTTP/1.1 200 OK\r\n".to_owned();
    for header in extra {
        out.push_str(header);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    out.into_bytes()
}

/// A raw TCP listener: reads exactly `expect` bytes without parsing them,
/// keeps them, then writes `answer` and closes.
pub async fn raw_origin(expect: usize, answer: Vec<u8>) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let counted = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counted.connections.fetch_add(1, Ordering::SeqCst);
            let seen = counted.clone();
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut bytes = vec![0u8; expect];
                if stream.read_exact(&mut bytes).await.is_ok() {
                    seen.requests.lock().unwrap().push(bytes);
                    let _ = stream.write_all(&answer).await;
                }
            });
        }
    });
    Origin { port, seen }
}

/// A listener on 127.0.0.1 with a free port, for tests that write their own
/// loopback server.
pub async fn loopback_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Since when the message with this number has been held.
pub fn held_since(running: &Running, id: u64) -> i64 {
    running.intercept.get(id).unwrap().summary.held_at
}

/// The first message Intercept holds.
pub async fn first_held(running: &Running) -> u64 {
    for _ in 0..1_200 {
        if let Some(held) = running.intercept.list().into_iter().next() {
            return held.id;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("nothing was held");
}

/// A browser's HTTP/2 connection to `authority`, on host `a.test`, through
/// the proxy.
pub async fn h2_browser(running: &Running, authority: &str) -> h2::client::SendRequest<Bytes> {
    let (tunnel, _) = connect(running.proxy.address(), authority).await;
    let tls = tls_via(
        tunnel,
        running.ca.root_der(),
        "a.test",
        &[b"h2", b"http/1.1"],
    )
    .await
    .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender.ready().await.unwrap()
}

/// A GET over HTTP/2.
pub fn get(authority: &str, path: &str) -> http::Request<()> {
    http::Request::get(format!("https://{authority}{path}"))
        .body(())
        .unwrap()
}

/// All of an HTTP/2 body.
pub async fn body_of(mut body: h2::RecvStream) -> Result<Vec<u8>, h2::Error> {
    let mut all = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        let _ = body.flow_control().release_capacity(chunk.len());
        all.extend_from_slice(&chunk);
    }
    Ok(all)
}
