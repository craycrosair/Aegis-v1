// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The only outbound network path in Aegis (ADR-0003).
//!
//! One request runs: read the current scope → match the URL → wait for the rate
//! limit → resolve once → check every address → connect to a checked address →
//! verify TLS against the URL's host → send. Each redirect hop starts again
//! from the top and inherits nothing.
//!
//! The decision is leased, not copied (SEC-1): every connect, read and write
//! on the target's socket happens inside the lease, and a scope change ends it.
//!
//! WP-2 sends only `GET`, `HEAD` and `OPTIONS` with a fixed set of headers.

mod dial;
mod error;
mod guard;
mod limit;
mod service;
mod tls;

use std::{
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use aegis_model::ProjectSettings;
pub use aegis_scope::TunnelClient;
use aegis_scope::{AuthorizedTarget, Destination, Host, Lease, Scope};
use http_body_util::{BodyExt, Empty};
use hyper::{Method, body::Bytes, body::Incoming, header};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
/// The trust store type [`Egress::new`] takes, so callers need no TLS crate.
pub use rustls::RootCertStore;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};
pub use tokio_util::sync::CancellationToken;

pub use error::{NetError, TlsFailure};
pub use service::{
    EndpointError, RefuseAddress, ServiceCall, ServiceMethod, ServiceReply, check_addresses,
};

const MAX_CONNECTIONS: usize = 20;
/// Streams opened for the proxy and Repeater at once. A browser opens many
/// connections; this bounds them without throttling ordinary browsing.
const MAX_OPEN_STREAMS: usize = 512;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CHANGE_PAUSE: Duration = Duration::from_millis(10);
const MAX_HEADERS: usize = 100;
const MAX_HEAD_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_BODY: usize = 10 * 1024 * 1024;

type Lookup<'a> = Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>>;

/// What [`Policy::current`] returns.
pub type PolicyRead<'a> =
    Pin<Box<dyn Future<Output = Result<(Scope, ProjectSettings), PolicyUnavailable>> + Send + 'a>>;

/// Turns a name into candidate addresses. Whatever it returns is checked by
/// `aegis-scope` before use, so a resolver cannot widen what is allowed.
///
/// `resolve` and the first poll of its future run while scope changes are held
/// off, so they must not block and must not change any scope.
pub trait Resolver: Send + Sync + fmt::Debug {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Lookup<'a>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Lookup<'a> {
        Box::pin(dial::lookup(host, port))
    }
}

/// The active project's rules and limits, read afresh for every hop so that a
/// scope change takes effect at once. An error means nothing is allowed.
///
/// The scope returned must carry a lease ([`Scope::leased`]) taken before the
/// rules were read, from the `Authority` that every change to them revokes.
/// A scope without one sends nothing.
///
/// Reading may take milliseconds (storage), so it is asynchronous: an
/// implementation must not block the thread that polls it. The lease is taken
/// when the read *starts running*, before any rule is read, so a change that
/// lands while the read is in flight leaves the lease stale whichever finishes
/// first. Dropping the future abandons the answer and must leave nothing behind.
pub trait Policy: Send + Sync {
    fn current(&self) -> PolicyRead<'_>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyUnavailable;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeMethod {
    Get,
    Head,
    Options,
}

#[derive(Debug, Clone)]
pub struct Request {
    pub destination: Destination,
    pub method: SafeMethod,
    /// Off unless asked for.
    pub follow_redirects: bool,
}

/// One connection that was made.
#[derive(Debug, Clone)]
pub struct Hop {
    pub destination: Destination,
    /// The address the socket was actually connected to.
    pub connected: SocketAddr,
    pub status: u16,
    pub scope_revision: i64,
}

pub struct Response {
    pub hops: Vec<Hop>,
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
    pub body_truncated: bool,
}

/// Headers and body can hold session tokens, so they are not printed.
impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("hops", &self.hops)
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Egress {
    resolver: Arc<dyn Resolver>,
    tls: Arc<ClientConfig>,
    tls_h2: Arc<ClientConfig>,
    own_listeners: RwLock<Vec<SocketAddr>>,
    connections: Semaphore,
    open_streams: Arc<Semaphore>,
    rate: limit::RateLimiter,
    max_body: usize,
}

/// Aborts the connection task, and so closes the socket, when dropped.
struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A byte stream to a target.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Which application protocols to offer in the TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alpn {
    /// `http/1.1` only.
    Http1,
    /// `h2`, then `http/1.1`.
    H2OrHttp1,
}

/// The application protocol a stream speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http1,
    H2,
}

/// A connection to an in-scope target, opened by [`Egress::open`]. Every read
/// and write on it runs under the lease it was decided with, so a scope change
/// ends it (SEC-1). TLS has been verified against the destination's host.
/// The stream holds one of the open-stream slots until it is dropped.
pub struct Opened {
    pub stream: Box<dyn Stream>,
    pub connected: SocketAddr,
    pub protocol: Protocol,
    pub scope_revision: i64,
    pub lease: Lease,
}

/// A stream that frees its open-stream slot when dropped.
struct Slotted {
    inner: Box<dyn Stream>,
    _slot: OwnedSemaphorePermit,
}

impl AsyncRead for Slotted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Slotted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("connected", &self.connected)
            .field("protocol", &self.protocol)
            .field("scope_revision", &self.scope_revision)
            .finish_non_exhaustive()
    }
}

impl Egress {
    /// `roots` are the certificate authorities to trust. `own_listeners` are
    /// addresses Aegis itself listens on, which are never destinations.
    pub fn new(
        resolver: Arc<dyn Resolver>,
        roots: RootCertStore,
        own_listeners: Vec<SocketAddr>,
    ) -> Result<Self, NetError> {
        Ok(Self {
            resolver,
            tls: tls::config(roots.clone())?,
            tls_h2: tls::config_with_alpn(roots, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?,
            own_listeners: RwLock::new(own_listeners),
            connections: Semaphore::new(MAX_CONNECTIONS),
            open_streams: Arc::new(Semaphore::new(MAX_OPEN_STREAMS)),
            rate: limit::RateLimiter::default(),
            max_body: DEFAULT_MAX_BODY,
        })
    }

    /// The system resolver and trust store. There is no listener to protect yet.
    pub fn system() -> Result<Self, NetError> {
        Self::new(Arc::new(SystemResolver), tls::system_roots(), Vec::new())
    }

    /// Records the addresses Aegis listens on, which are never destinations.
    /// The proxy calls this whenever it binds, before it accepts anything.
    pub fn set_own_listeners(&self, listeners: Vec<SocketAddr>) {
        *self
            .own_listeners
            .write()
            .unwrap_or_else(PoisonError::into_inner) = listeners;
    }

    fn own_listeners(&self) -> Vec<SocketAddr> {
        self.own_listeners
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Opens a connection to an in-scope destination for the proxy or
    /// Repeater, which write exact bytes and read the response themselves.
    ///
    /// The same decision as [`Egress::send`]: read the scope, admit, resolve
    /// once under the lease, decide again on the answer, connect to a checked
    /// address, verify TLS against the destination's host. It sends nothing,
    /// follows nothing and applies no method policy: the caller is the
    /// operator's own browser or an explicit send. The project's rate limit is
    /// for tool traffic and does not apply; the number of open streams is
    /// bounded instead.
    pub async fn open(
        &self,
        policy: &dyn Policy,
        destination: &Destination,
        alpn: Alpn,
        cancel: &CancellationToken,
    ) -> Result<Opened, NetError> {
        let (_, settings, _) = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(NetError::Cancelled),
            read = current(policy) => read?,
        };
        let deadline = Duration::from_secs(settings.timeout_secs.into());
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(NetError::Cancelled),
            result = tokio::time::timeout(deadline, self.open_now(policy, destination, alpn)) => {
                result.unwrap_or(Err(NetError::Timeout))
            }
        }
    }

    async fn open_now(
        &self,
        policy: &dyn Policy,
        destination: &Destination,
        alpn: Alpn,
    ) -> Result<Opened, NetError> {
        let (scope, _, early) = current(policy).await?;
        scope.admit(destination)?;
        let slot = self
            .open_streams
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| NetError::Cancelled)?;
        let addresses = match destination.host() {
            Host::Ip(ip) => vec![*ip],
            Host::Domain(name) => self.resolve(name, destination.port(), &early).await?,
        };
        let (scope, _, lease) = current(policy).await?;
        let target = scope
            .admit(destination)?
            .authorize_addresses(&addresses, &self.own_listeners())?;
        let (stream, connected, protocol) = while_leased(&lease, async {
            let (tcp, connected) = dial::connect(&target, CONNECT_TIMEOUT).await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    NetError::Revoked
                } else {
                    NetError::Connect
                }
            })?;
            match destination.scheme() {
                aegis_model::Scheme::Http => {
                    Ok((Box::new(tcp) as Box<dyn Stream>, connected, Protocol::Http1))
                }
                aegis_model::Scheme::Https => {
                    let config = match alpn {
                        Alpn::Http1 => self.tls.clone(),
                        Alpn::H2OrHttp1 => self.tls_h2.clone(),
                    };
                    let tls = tls::handshake(config, destination.host(), tcp).await?;
                    let protocol = if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                        Protocol::H2
                    } else {
                        Protocol::Http1
                    };
                    Ok((Box::new(tls) as Box<dyn Stream>, connected, protocol))
                }
            }
        })
        .await?;
        tracing::debug!(
            project = ?target.project(),
            origin = %destination.origin(),
            %connected,
            "stream opened"
        );
        Ok(Opened {
            stream: Box::new(Slotted {
                inner: stream,
                _slot: slot,
            }),
            connected,
            protocol,
            scope_revision: target.scope_revision(),
            lease,
        })
    }

    /// Looks up a host for an out-of-scope tunnel. The answer is untrusted:
    /// the proxy decides on it with `AuthorizedTarget::passthrough`.
    pub async fn resolve_tunnel(&self, host: &Host, port: u16) -> Result<Vec<IpAddr>, NetError> {
        match host {
            Host::Ip(ip) => Ok(vec![*ip]),
            Host::Domain(name) => self
                .resolver
                .resolve(name, port)
                .await
                .map_err(|_| NetError::Resolve),
        }
    }

    /// Connects an out-of-scope tunnel decided by `AuthorizedTarget::passthrough`.
    /// Bytes on it are the browser's own and are copied, never read as HTTP.
    pub async fn connect_tunnel(
        &self,
        target: &AuthorizedTarget,
    ) -> Result<(TcpStream, SocketAddr), NetError> {
        dial::connect_tunnel(target, CONNECT_TIMEOUT)
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    NetError::Denied(aegis_scope::Denied::NotIncluded)
                } else {
                    NetError::Connect
                }
            })
    }

    /// The addresses Aegis listens on, for the passthrough decision.
    #[must_use]
    pub fn listeners(&self) -> Vec<SocketAddr> {
        self.own_listeners()
    }

    /// Caps how much of a response body is kept.
    #[must_use]
    pub fn with_max_body(mut self, bytes: usize) -> Self {
        self.max_body = bytes;
        self
    }

    /// Sends a request if, and only if, the current scope allows every step.
    /// The project's timeout covers the whole call including redirects.
    pub async fn send(
        &self,
        policy: &dyn Policy,
        request: Request,
        cancel: &CancellationToken,
    ) -> Result<Response, NetError> {
        // A request already cancelled, or cancelled while the policy is read,
        // is refused at once.
        let (_, settings, _) = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(NetError::Cancelled),
            read = current(policy) => read?,
        };
        let deadline = Duration::from_secs(settings.timeout_secs.into());
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(NetError::Cancelled),
            result = tokio::time::timeout(deadline, self.run(policy, request)) => {
                result.unwrap_or(Err(NetError::Timeout))
            }
        }
    }

    async fn run(&self, policy: &dyn Policy, request: Request) -> Result<Response, NetError> {
        let mut destination = request.destination;
        let mut method = request.method;
        let mut hops = Vec::new();
        loop {
            // Refuse at once, before waiting or looking the name up.
            let (scope, settings, early) = current(policy).await?;
            scope.admit(&destination)?;
            let host = destination.host().to_string();
            let project = scope.project().clone();
            let queue = async {
                self.rate.wait(&project, &host, settings.rate_per_sec).await;
                // Taken after the rate wait, so a slow host holds no slot.
                self.connections
                    .acquire()
                    .await
                    .map_err(|_| NetError::Cancelled)
            };
            // A change ends the wait: the request is decided again from the
            // top. One refused while waiting for the rate limit has taken no
            // turn; one refused while waiting for a slot has taken its turn.
            let _slot = tokio::select! {
                biased;
                () = early.revoked() => {
                    // A change still being written leaves every new lease
                    // stale, so give it time rather than spin.
                    tokio::time::sleep(CHANGE_PAUSE).await;
                    continue;
                }
                slot = queue => slot?,
            };
            let addresses = match destination.host() {
                Host::Ip(ip) => vec![*ip],
                Host::Domain(name) => self.resolve(name, destination.port(), &early).await?,
            };
            // Decide with the scope as it is now, after all the waiting.
            let (scope, settings, lease) = current(policy).await?;
            let target = scope
                .admit(&destination)?
                .authorize_addresses(&addresses, &self.own_listeners())?;

            let next = while_leased(&lease, async {
                let (response, connected, _driver) = self.exchange(&target, method).await?;
                let status = response.status().as_u16();
                hops.push(Hop {
                    destination: destination.clone(),
                    connected,
                    status,
                    scope_revision: target.scope_revision(),
                });
                tracing::info!(
                    project = ?target.project(),
                    origin = %destination.origin(),
                    %connected,
                    status,
                    "request completed"
                );

                if request.follow_redirects
                    && matches!(status, 301 | 302 | 303 | 307 | 308)
                    && let Some(location) = redirect_target(response.headers())?
                {
                    if hops.len() > usize::from(settings.max_redirects) {
                        return Err(NetError::TooManyRedirects);
                    }
                    let to = destination.join(location).map_err(NetError::BadRedirect)?;
                    return Ok(Next::Redirect(to, status));
                }
                Ok(Next::Done(self.collect(response).await?))
            })
            .await?;

            match next {
                Next::Redirect(to, status) => {
                    destination = to;
                    if status == 303 && method == SafeMethod::Options {
                        method = SafeMethod::Get;
                    }
                }
                Next::Done(mut response) => {
                    response.hops = hops;
                    return Ok(response);
                }
            }
        }
    }

    /// Looks the name up, starting only under the lease the request was decided
    /// with. If the scope has changed since, nothing is looked up and the
    /// request fails with `Revoked`: it is not decided again here, because a
    /// lease taken while a change is still being written is stale from the
    /// start, so asking again could only fail the same way or wait for the
    /// change to end. The caller sends again. (A change during the *wait* for
    /// the rate limit or a slot does decide the request again; see `run`.)
    ///
    /// The answer is untrusted and decided on afterwards, so a change made while
    /// the lookup runs takes effect then.
    async fn resolve(
        &self,
        name: &str,
        port: u16,
        decided_under: &Lease,
    ) -> Result<Vec<IpAddr>, NetError> {
        // In a block, so that even the call happens inside the lease.
        let lookup = async { self.resolver.resolve(name, port).await };
        match guard::started_under(decided_under, lookup).await {
            Ok(answer) => answer.map_err(|_| NetError::Resolve),
            Err(_) => Err(NetError::Revoked),
        }
    }

    /// Connects to the checked address and sends one request on it. Connections
    /// are never reused, so none outlives the decision that allowed it.
    async fn exchange(
        &self,
        target: &AuthorizedTarget,
        method: SafeMethod,
    ) -> Result<(hyper::Response<Incoming>, SocketAddr, Driver), NetError> {
        let destination = target.destination();
        let (tcp, connected) = dial::connect(target, CONNECT_TIMEOUT)
            .await
            .map_err(|_| NetError::Connect)?;
        let stream: Box<dyn Stream> = match destination.scheme() {
            aegis_model::Scheme::Http => Box::new(tcp),
            aegis_model::Scheme::Https => {
                Box::new(tls::handshake(self.tls.clone(), destination.host(), tcp).await?)
            }
        };
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_headers(MAX_HEADERS)
            .max_buf_size(MAX_HEAD_BYTES)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| NetError::Http)?;
        let driver = Driver(tokio::spawn(async move {
            // Errors surface through the request and body futures.
            let _ = connection.await;
        }));
        let request = hyper::Request::builder()
            .method(match method {
                SafeMethod::Get => Method::GET,
                SafeMethod::Head => Method::HEAD,
                SafeMethod::Options => Method::OPTIONS,
            })
            .uri(destination.request_target())
            .header(header::HOST, destination.authority())
            .header(header::USER_AGENT, "Aegis")
            .header(header::ACCEPT, "*/*")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|_| NetError::InvalidRequest)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| NetError::Http)?;
        Ok((response, connected, driver))
    }

    async fn collect(&self, response: hyper::Response<Incoming>) -> Result<Response, NetError> {
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect();
        let mut incoming = response.into_body();
        let mut body = Vec::new();
        let mut body_truncated = false;
        while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|_| NetError::Http)?;
            if let Some(data) = frame.data_ref() {
                let room = self.max_body - body.len();
                if data.len() > room {
                    body.extend_from_slice(&data[..room]);
                    body_truncated = true;
                    break;
                }
                body.extend_from_slice(data);
            }
        }
        Ok(Response {
            hops: Vec::new(),
            status,
            headers,
            body,
            body_truncated,
        })
    }
}

/// Runs one hop for as long as its lease holds. A withdrawn lease drops the
/// hop, which closes its connection, and whatever it had read is discarded.
async fn while_leased<T>(
    lease: &Lease,
    hop: impl Future<Output = Result<T, NetError>>,
) -> Result<T, NetError> {
    let outcome = tokio::select! {
        biased;
        () = lease.revoked() => Err(NetError::Revoked),
        outcome = hop => outcome,
    };
    // Whatever the hop reported, a revocation is the reason that counts.
    if lease.is_current() {
        outcome
    } else {
        Err(NetError::Revoked)
    }
}

/// What to do after a hop.
enum Next {
    Redirect(Destination, u16),
    Done(Response),
}

/// The project's scope, limits and the lease they were read under, or nothing
/// at all.
async fn current(policy: &dyn Policy) -> Result<(Scope, ProjectSettings, Lease), NetError> {
    let (scope, settings) = policy
        .current()
        .await
        .map_err(|_| NetError::PolicyUnavailable)?;
    if !settings.is_valid() {
        return Err(NetError::PolicyUnavailable);
    }
    let lease = scope.lease().ok_or(NetError::PolicyUnavailable)?.clone();
    Ok((scope, settings, lease))
}

/// The single `Location` of a redirect. Two different values are refused, since
/// clients disagree about which one wins.
fn redirect_target(headers: &header::HeaderMap) -> Result<Option<&str>, NetError> {
    let mut values = headers.get_all(header::LOCATION).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.any(|other| other != first) {
        return Err(NetError::AmbiguousRedirect);
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| NetError::AmbiguousRedirect)
}

#[cfg(test)]
mod tests {
    use aegis_lease::Authority;

    use super::*;

    /// Counts the lookups it is asked to start.
    #[derive(Debug, Default)]
    struct Counting(std::sync::atomic::AtomicUsize);

    impl Resolver for Counting {
        fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> Lookup<'a> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(vec![IpAddr::from([127, 0, 0, 1])]) })
        }
    }

    /// SEC-1 review F2. A lookup that finds its lease withdrawn is refused at
    /// once, and nothing is looked up. That holds when the change has finished
    /// and when it is still being written, which makes any lease taken stale from
    /// the start: the call must neither retry nor wait for the change to end (the
    /// timeout only turns a hang into a failure; this thread holds the change).
    #[tokio::test]
    async fn a_lookup_under_a_withdrawn_lease_is_refused_at_once() {
        let resolver = Arc::new(Counting::default());
        let egress = Egress::new(resolver.clone(), rustls::RootCertStore::empty(), Vec::new())
            .expect("egress");
        let authority = Authority::new();
        let ask = |lease: Lease| {
            let egress = &egress;
            async move {
                tokio::time::timeout(
                    Duration::from_secs(30),
                    egress.resolve("name.test", 80, &lease),
                )
                .await
                .expect("the lookup waited instead of refusing")
            }
        };

        let before_the_change = authority.lease();
        let change = authority.revoke();
        assert_eq!(ask(before_the_change).await, Err(NetError::Revoked));
        let born_stale = authority.lease();
        assert_eq!(ask(born_stale).await, Err(NetError::Revoked));
        drop(change);
        let finished = authority.lease();
        let after_it_ended = {
            let stale = finished.clone();
            drop(authority.revoke());
            stale
        };
        assert_eq!(ask(after_it_ended).await, Err(NetError::Revoked));
        assert_eq!(resolver.0.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Control: under a current lease the lookup does start.
        let answer = ask(authority.lease()).await;
        assert_eq!(answer, Ok(vec![IpAddr::from([127, 0, 0, 1])]));
        assert_eq!(resolver.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The change lands inside the hop's last step, after anything that could
    /// have noticed it: what the hop produced is still thrown away.
    #[tokio::test]
    async fn a_hop_finished_under_a_withdrawn_lease_is_discarded() {
        let authority = Authority::new();
        let lease = authority.lease();
        let result = while_leased(&lease, async {
            drop(authority.revoke());
            Ok("response")
        })
        .await;
        assert_eq!(result, Err(NetError::Revoked));
    }
}
