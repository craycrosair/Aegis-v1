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
mod upstream;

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
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};
pub use tokio_util::sync::CancellationToken;

pub use error::{NetError, TlsFailure};
pub use service::{
    EndpointError, RefuseAddress, ServiceCall, ServiceMethod, ServiceReply, check_addresses,
};
pub use upstream::{ProxyCredentials, Routes, UpstreamFailure, UpstreamRoute, UpstreamSecret};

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

/// What [`Policy::routes`] returns.
pub type RoutesRead<'a> =
    Pin<Box<dyn Future<Output = Result<Arc<Routes>, PolicyUnavailable>> + Send + 'a>>;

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

    /// The project's upstream proxies and rules (ADR-0044), read after scope
    /// has decided. They only choose how an allowed connection travels. An
    /// error sends nothing: a project that must use an upstream never falls
    /// back to a direct connection. Without an override, everything is direct.
    fn routes(&self) -> RoutesRead<'_> {
        Box::pin(async { Ok(Arc::new(Routes::direct())) })
    }

    /// Whether a connection may take the route the rules just picked for it
    /// (`None` is direct). Asked under the lease, right before connecting, so
    /// a change of the settings cannot slip in after the answer. A request
    /// approved for one route says no to any other.
    fn accepts_route(&self, _picked: Option<&UpstreamRoute>) -> bool {
        true
    }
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
    /// The upstream proxy that carried it, by name (ADR-0044).
    pub upstream: Option<String>,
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

/// Who a stream to a target is for, which decides whether the project's
/// per-host rate applies to opening it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pacing {
    /// The operator's own browser through the proxy: not throttled; the
    /// number of open streams is bounded instead.
    Browser,
    /// A request Aegis sends: Repeater, Intruder, the scanner, Sequencer,
    /// session macros, WebSocket replay. Each open waits for the project's
    /// per-host rate, shared with [`Egress::send`].
    Tool,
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
    /// The target address connected to: the socket's peer, or the checked
    /// address an upstream proxy was asked to connect to.
    pub connected: SocketAddr,
    /// The upstream proxy that carries the stream, by name (ADR-0044).
    pub upstream: Option<String>,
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
            .field("upstream", &self.upstream)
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

    /// Opens a connection to an in-scope destination for the operator's
    /// browser through the proxy: [`Egress::open_paced`] with
    /// [`Pacing::Browser`], so the project's rate does not apply.
    pub async fn open(
        &self,
        policy: &dyn Policy,
        destination: &Destination,
        alpn: Alpn,
        cancel: &CancellationToken,
    ) -> Result<Opened, NetError> {
        self.open_paced(policy, destination, alpn, Pacing::Browser, cancel)
            .await
    }

    /// Opens a connection to an in-scope destination for the proxy or a
    /// tool, which write exact bytes and read the response themselves.
    ///
    /// The same decision as [`Egress::send`]: read the scope, admit, resolve
    /// once under the lease, decide again on the answer, connect to a checked
    /// address, verify TLS against the destination's host. It sends nothing,
    /// follows nothing and applies no method policy. For [`Pacing::Tool`] the
    /// open first waits its turn ([`Egress::wait_turn`]); the project's
    /// timeout starts after that. The number of open streams is bounded
    /// either way.
    pub async fn open_paced(
        &self,
        policy: &dyn Policy,
        destination: &Destination,
        alpn: Alpn,
        pacing: Pacing,
        cancel: &CancellationToken,
    ) -> Result<Opened, NetError> {
        if pacing == Pacing::Tool {
            self.wait_turn(policy, destination, cancel).await?;
        }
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

    /// Waits for the project's per-host rate, the same limiter `send` uses. A
    /// destination the scope refuses is refused at once. Waiting is Aegis's
    /// own doing, so it counts towards no timeout (E-27); `cancel` ends it.
    pub async fn wait_turn(
        &self,
        policy: &dyn Policy,
        destination: &Destination,
        cancel: &CancellationToken,
    ) -> Result<(), NetError> {
        let turn = async {
            loop {
                let (scope, settings, early) = current(policy).await?;
                scope.admit(destination)?;
                let project = scope.project().clone();
                let host = destination.host().to_string();
                // A change ends the wait and the open is decided again, as in
                // `run`; nothing is reserved while waiting.
                tokio::select! {
                    biased;
                    () = early.revoked() => {
                        tokio::time::sleep(CHANGE_PAUSE).await;
                    }
                    () = self.rate.wait(&project, &host, settings.rate_per_sec) => return Ok(()),
                }
            }
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(NetError::Cancelled),
            turn = turn => turn,
        }
    }

    async fn open_now(
        &self,
        policy: &dyn Policy,
        destination: &Destination,
        alpn: Alpn,
    ) -> Result<Opened, NetError> {
        // Refuse at once, before looking the name up.
        let (scope, _, early) = current(policy).await?;
        scope.admit(destination)?;
        drop(scope);
        // Taken after the rate wait, so a slow host holds no slot.
        let slot = self
            .open_streams
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| NetError::Cancelled)?;
        let addresses = match destination.host() {
            Host::Ip(ip) => vec![*ip],
            Host::Domain(name) => {
                let answer = self.resolve(name, destination.port(), &early).await;
                unresolved_via(policy, destination, answer).await?
            }
        };
        let (scope, _, lease) = current(policy).await?;
        let target = scope
            .admit(destination)?
            .authorize_addresses(&addresses, &self.own_listeners())?;
        // Read after scope decided: a rule chooses only how an allowed
        // connection travels.
        let via = route(policy, destination).await?;
        let (stream, connected, protocol) = while_leased(&lease, async {
            let (tcp, connected) = self.reach(&target, via.as_deref(), Some(&lease)).await?;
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
            upstream: via.map(|route| route.name().to_owned()),
            protocol,
            scope_revision: target.scope_revision(),
            lease,
        })
    }

    /// Looks up a host for an out-of-scope tunnel. The answer is untrusted:
    /// the proxy decides on it with `AuthorizedTarget::passthrough`. A name
    /// that does not resolve where `routes` would use an upstream says that
    /// the upstream is never asked to resolve it.
    pub async fn resolve_tunnel(
        &self,
        host: &Host,
        port: u16,
        routes: &Routes,
    ) -> Result<Vec<IpAddr>, NetError> {
        match host {
            Host::Ip(ip) => Ok(vec![*ip]),
            Host::Domain(name) => self
                .resolver
                .resolve(name, port)
                .await
                .map_err(|_| match routes.pick(host, port) {
                    Some(route) => NetError::Upstream {
                        name: route.name().to_owned(),
                        failure: UpstreamFailure::TargetNotResolved,
                    },
                    None => NetError::Resolve,
                }),
        }
    }

    /// Connects an out-of-scope tunnel decided by `AuthorizedTarget::passthrough`,
    /// directly or through the upstream `routes` picks for it. Bytes on it are
    /// the browser's own and are copied, never read as HTTP.
    pub async fn connect_tunnel(
        &self,
        target: &AuthorizedTarget,
        routes: &Routes,
    ) -> Result<(Box<dyn Stream>, SocketAddr), NetError> {
        if !target.is_passthrough() {
            return Err(NetError::Denied(aegis_scope::Denied::NotIncluded));
        }
        let destination = target.destination();
        if let Some(route) = routes.pick(destination.host(), destination.port()) {
            return self
                .through_upstream(&route, target.addresses(), None)
                .await;
        }
        dial::connect_tunnel(target, CONNECT_TIMEOUT)
            .await
            .map(|(stream, at)| (Box::new(stream) as Box<dyn Stream>, at))
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    NetError::Denied(aegis_scope::Denied::NotIncluded)
                } else {
                    NetError::Connect
                }
            })
    }

    /// Reaches a scoped target's checked address, directly or through an
    /// upstream proxy, under the target's lease. Returns the stream before
    /// any TLS to the target, and the target address it reaches.
    async fn reach(
        &self,
        target: &AuthorizedTarget,
        via: Option<&UpstreamRoute>,
        lease: Option<&Lease>,
    ) -> Result<(Box<dyn Stream>, SocketAddr), NetError> {
        if let Some(route) = via {
            let Some(lease) = lease else {
                return Err(NetError::Revoked);
            };
            return self
                .through_upstream(route, target.addresses(), Some(lease))
                .await;
        }
        let (tcp, connected) = dial::connect(target, CONNECT_TIMEOUT).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                NetError::Revoked
            } else {
                NetError::Connect
            }
        })?;
        Ok((Box::new(tcp), connected))
    }

    /// Opens a tunnel through `route` to the first of `targets` it can reach
    /// (ADR-0044). The targets are addresses scope already checked; the
    /// upstream is asked for one of them as an IP literal and never for a
    /// name. The upstream's own name is resolved and checked here, under the
    /// target's lease when there is one.
    async fn through_upstream(
        &self,
        route: &UpstreamRoute,
        targets: &[SocketAddr],
        lease: Option<&Lease>,
    ) -> Result<(Box<dyn Stream>, SocketAddr), NetError> {
        let fail = |failure| NetError::Upstream {
            name: route.name().to_owned(),
            failure,
        };
        let proxy = &route.proxy;
        let ips = if let Ok(ip) = proxy.host.parse::<IpAddr>() {
            vec![ip]
        } else {
            let lookup = async { self.resolver.resolve(&proxy.host, proxy.port).await };
            let answer = match lease {
                Some(lease) => guard::started_under(lease, lookup)
                    .await
                    .map_err(|_| NetError::Revoked)?,
                None => lookup.await,
            };
            answer.map_err(|_| fail(UpstreamFailure::Resolve))?
        };
        let addresses = upstream::check(route, &ips, &self.own_listeners()).map_err(fail)?;
        let credentials = match &route.secret {
            UpstreamSecret::Present(credentials) => Some(credentials),
            UpstreamSecret::None | UpstreamSecret::Unavailable(_) => None,
        };
        for &to in targets {
            let attempt = async {
                let (tcp, _) = dial::connect_upstream(&addresses, lease, CONNECT_TIMEOUT)
                    .await
                    .map_err(|e| {
                        if e.kind() == std::io::ErrorKind::PermissionDenied {
                            NetError::Revoked
                        } else {
                            fail(UpstreamFailure::Unreachable)
                        }
                    })?;
                let mut stream: Box<dyn Stream> = match proxy.kind {
                    aegis_model::UpstreamKind::Https => Box::new(
                        tls::handshake_proxy(self.tls.clone(), &proxy.host, tcp)
                            .await
                            .map_err(|f| fail(UpstreamFailure::Tls(f)))?,
                    ),
                    aegis_model::UpstreamKind::Http | aegis_model::UpstreamKind::Socks5 => tcp,
                };
                match upstream::open_tunnel(proxy.kind, &mut stream, to, credentials).await {
                    Ok(()) => Ok(stream),
                    Err(upstream::HandshakeError::Upstream(failure)) => Err(fail(failure)),
                    Err(upstream::HandshakeError::Io(e))
                        if e.kind() == std::io::ErrorKind::PermissionDenied =>
                    {
                        Err(NetError::Revoked)
                    }
                    Err(upstream::HandshakeError::Io(_)) => Err(fail(UpstreamFailure::Closed)),
                }
            };
            match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
                Ok(Ok(stream)) => {
                    tracing::debug!(upstream = route.name(), %to, "tunnel opened through upstream");
                    return Ok((stream, to));
                }
                // Another of the target's addresses may still be reachable.
                Ok(Err(NetError::Upstream {
                    failure:
                        UpstreamFailure::TargetUnreachable | UpstreamFailure::TargetRefusedConnection,
                    ..
                })) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(NetError::Timeout),
            }
        }
        Err(fail(UpstreamFailure::TargetUnreachable))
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
                Host::Domain(name) => {
                    let answer = self.resolve(name, destination.port(), &early).await;
                    unresolved_via(policy, &destination, answer).await?
                }
            };
            // Decide with the scope as it is now, after all the waiting.
            let (scope, settings, lease) = current(policy).await?;
            let target = scope
                .admit(&destination)?
                .authorize_addresses(&addresses, &self.own_listeners())?;
            let via = route(policy, &destination).await?;

            let next = while_leased(&lease, async {
                let (response, connected, _driver) = self
                    .exchange(&target, method, via.as_deref(), &lease)
                    .await?;
                let status = response.status().as_u16();
                hops.push(Hop {
                    destination: destination.clone(),
                    connected,
                    status,
                    scope_revision: target.scope_revision(),
                    upstream: via.as_ref().map(|route| route.name().to_owned()),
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
        via: Option<&UpstreamRoute>,
        lease: &Lease,
    ) -> Result<(hyper::Response<Incoming>, SocketAddr, Driver), NetError> {
        let destination = target.destination();
        let (tcp, connected) = self.reach(target, via, Some(lease)).await?;
        let stream: Box<dyn Stream> = match destination.scheme() {
            aegis_model::Scheme::Http => tcp,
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

/// The project's routes, or nothing at all.
async fn routes(policy: &dyn Policy) -> Result<Arc<Routes>, NetError> {
    policy
        .routes()
        .await
        .map_err(|_| NetError::PolicyUnavailable)
}

/// The route the rules pick for `destination`, if the policy accepts it.
async fn route(
    policy: &dyn Policy,
    destination: &Destination,
) -> Result<Option<Arc<UpstreamRoute>>, NetError> {
    let via = routes(policy)
        .await?
        .pick(destination.host(), destination.port());
    if policy.accepts_route(via.as_deref()) {
        Ok(via)
    } else {
        Err(NetError::RouteChanged)
    }
}

/// A target name Aegis could not resolve is a plain resolution failure,
/// unless a rule would send it through an upstream: then the error says that
/// the upstream is never asked to resolve it (ADR-0044, decision 1).
async fn unresolved_via(
    policy: &dyn Policy,
    destination: &Destination,
    answer: Result<Vec<IpAddr>, NetError>,
) -> Result<Vec<IpAddr>, NetError> {
    match answer {
        Err(NetError::Resolve) => {
            let picked = routes(policy)
                .await?
                .pick(destination.host(), destination.port());
            Err(match picked {
                Some(route) => NetError::Upstream {
                    name: route.name().to_owned(),
                    failure: UpstreamFailure::TargetNotResolved,
                },
                None => NetError::Resolve,
            })
        }
        other => other,
    }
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
