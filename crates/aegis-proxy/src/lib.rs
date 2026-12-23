// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The intercepting proxy (`docs/WP3_DESIGN.md`, ADR-0010 to ADR-0016).
//!
//! The operator's browser connects to a loopback listener. A CONNECT to a
//! host inside the project's scope has its TLS terminated with a leaf from
//! the Aegis CA, and every request on it is checked against the host it was
//! decided for, optionally held for editing, recorded before it is sent, and
//! forwarded over a connection from `aegis-net`. Anything outside the scope
//! is tunnelled as opaque bytes and not recorded. Plain HTTP follows the same
//! two paths per request.
//!
//! The proxy never dials or resolves itself (only `aegis-net` does), never
//! serves content on its own port, and never writes to the database: it hands
//! exchanges to a [`Recorder`].

mod active;
mod certs;
mod conn;
mod crawl;
mod edit;
mod h1;
mod h2;
mod intercept;
mod intruder;
mod io;
mod issue_types;
mod listener;
mod passive;
mod record;
mod reflect;
pub mod repeater;
mod rewrite;
mod sequencer;
pub mod session;
mod tunnel;
mod ws;
mod ws_replay;

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aegis_ca::CertificateAuthority;
use aegis_net::{CancellationToken, Egress, NetError, Policy};
use aegis_scope::Destination;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

pub use active::{
    Check as ActiveCheck, Hit as ActiveHit, MAX_INSERTION_POINTS, Point as ActivePoint,
    Probe as ActiveProbe, detect as active_detect, detect_against as active_detect_against,
    insertion_points, insertion_points_for, oob_values, probes as active_probes,
    probes_at as active_probes_at, redirect_probe_refused,
};
pub use crawl::{
    Link as CrawlLink, extract_links as crawl_links, redirect_link, request_for as crawl_request,
    resolve as crawl_resolve,
};
pub use edit::H2_FORBIDDEN;
pub use intercept::{
    DecideError, Decision, Direction, HOLD_TIMEOUT, HeldMessage, HeldSummary, Intercept, MAX_HELD,
};
pub use intruder::{
    AttackType, Generated, Grep, GrepSpec, MARKER, MAX_ATTACK_REQUESTS, MAX_EXTRACT_CHARS,
    MAX_GREP_TERM_BYTES, MAX_GREP_TERMS, MAX_LIST_ITEMS, MAX_PAYLOAD_BYTES, MAX_POSITIONS,
    MAX_RULES_PER_SET, Plan as IntruderPlan, PlanError as IntruderError, Rule as PayloadRule,
    SetSpec, Source as PayloadSource, Template as IntruderTemplate,
};
pub use issue_types::{ISSUE_TYPES, IssueType, cwe_url, issue_type};
pub use passive::{
    Finding as PassiveFinding, MAX_PASSIVE_BODY, Observed as PassiveObserved, scan as passive_scan,
    scan_probe as passive_scan_probe,
};
pub use record::{
    BODY_KEEP, Body, Origin, RecordError, RecordFuture, RecordedRequest, RecordedResponse,
    RecordedWsMessage, Recorder, WsSummary,
};
pub use rewrite::{
    MAX_PATTERN_BYTES, MAX_REPLACEMENT_BYTES, MAX_RULES, RewriteRule, RewriteTarget, Rewriter,
    RuleError,
};
pub use sequencer::{
    Analysis as TokenAnalysisRaw, Extractor as TokenExtractor, analyze as analyze_tokens,
};
pub use ws::WS_KEEP;
pub use ws_replay::{WS_MAX_SEND, WsReplay, WsReplayRequest, WsSendKind, open as ws_replay_open};

/// True when a failure only means the scope changed since the connection was
/// decided: the browser is then closed on quietly and its retry is decided
/// afresh. Address refusals are not this; they are answered with a reason.
pub(crate) fn scope_moved(error: &NetError) -> bool {
    match error {
        NetError::Denied(denied) => matches!(
            denied,
            aegis_scope::Denied::NoRules
                | aegis_scope::Denied::NotIncluded
                | aegis_scope::Denied::Excluded
        ),
        NetError::Revoked | NetError::PolicyUnavailable | NetError::Cancelled => true,
        _ => false,
    }
}

/// How long connections have to write their last history row when the proxy
/// stops.
const CLOSING: Duration = Duration::from_secs(2);

/// Browser connections served at once; more wait in the kernel's queue.
const MAX_CLIENTS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    #[error(
        "port {port} is already used by another program on this computer; \
         choose another port, or close that program"
    )]
    PortInUse { port: u16 },
    #[error("ports below 1024 need system rights; choose port 1024 or higher")]
    PortNeedsRights { port: u16 },
    #[error("the proxy could not listen on 127.0.0.1:{port}: {reason}")]
    Bind { port: u16, reason: String },
}

impl ProxyError {
    fn bind(port: u16, e: &std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::AddrInUse => Self::PortInUse { port },
            std::io::ErrorKind::PermissionDenied => Self::PortNeedsRights { port },
            kind => Self::Bind {
                port,
                reason: kind.to_string(),
            },
        }
    }
}

/// What the proxy needs from the engine.
#[derive(Clone)]
pub struct ProxyDeps {
    pub egress: Arc<Egress>,
    pub policy: Arc<dyn Policy>,
    pub recorder: Arc<dyn Recorder>,
    pub intercept: Arc<Intercept>,
}

impl fmt::Debug for ProxyDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyDeps").finish_non_exhaustive()
    }
}

/// Open out-of-scope tunnels, closed when the scope would now include their
/// host (ADR-0011).
#[derive(Debug, Default)]
pub(crate) struct Tunnels {
    next: Mutex<u64>,
    open: Mutex<HashMap<u64, (Vec<Destination>, CancellationToken)>>,
}

pub(crate) struct TunnelGuard<'a> {
    tunnels: &'a Tunnels,
    id: u64,
}

impl Drop for TunnelGuard<'_> {
    fn drop(&mut self) {
        self.tunnels
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl Tunnels {
    pub(crate) fn add(
        &self,
        destinations: Vec<Destination>,
        cancel: CancellationToken,
    ) -> TunnelGuard<'_> {
        let id = {
            let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
            *next += 1;
            *next
        };
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, (destinations, cancel));
        TunnelGuard { tunnels: self, id }
    }

    fn snapshot(&self) -> Vec<(Vec<Destination>, CancellationToken)> {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }
}

/// How the scope stands to one request on a connection it admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    In,
    /// The host is in scope and this path is not: carried, and neither
    /// recorded, held nor changed.
    PathExcluded,
    /// The host is no longer in scope.
    Gone,
}

pub(crate) struct Shared {
    pub(crate) egress: Arc<Egress>,
    pub(crate) policy: Arc<dyn Policy>,
    pub(crate) recorder: Arc<dyn Recorder>,
    pub(crate) intercept: Arc<Intercept>,
    pub(crate) certs: certs::Certificates,
    pub(crate) tunnels: Tunnels,
    pub(crate) bind: SocketAddr,
    problem: watch::Sender<Option<String>>,
    unseen: std::sync::OnceLock<Arc<Shared>>,
}

impl Shared {
    fn new(deps: ProxyDeps, bind: SocketAddr) -> Self {
        Self {
            egress: deps.egress,
            policy: deps.policy,
            recorder: deps.recorder,
            intercept: deps.intercept,
            certs: certs::Certificates::default(),
            tunnels: Tunnels::default(),
            bind,
            problem: watch::channel(None).0,
            unseen: std::sync::OnceLock::new(),
        }
    }

    /// The same proxy without a history, holds or rules: what a request goes
    /// through when the scope admits its host and excludes its path. It
    /// passes by, as it does over plain HTTP (E-12).
    pub(crate) fn unseen(&self) -> &Arc<Self> {
        self.unseen.get_or_init(|| {
            Arc::new(Self::new(
                ProxyDeps {
                    egress: self.egress.clone(),
                    policy: self.policy.clone(),
                    recorder: Arc::new(record::Nowhere),
                    intercept: Arc::default(),
                },
                self.bind,
            ))
        })
    }

    /// What the scope, read now, says of a request with this target on a
    /// connection to `origin`.
    pub(crate) async fn standing(&self, origin: &Destination, target: &[u8]) -> Standing {
        match self.policy.current().await {
            Ok((scope, _)) if scope.admit(origin).is_err() => Standing::Gone,
            Ok((scope, _)) if scope.admit(&origin.with_target(target)).is_err() => {
                Standing::PathExcluded
            }
            Ok(_) => Standing::In,
            Err(_) => Standing::Gone,
        }
    }

    /// Something the operator must see, such as history that cannot be
    /// written. Never carries captured data.
    pub(crate) fn report(&self, problem: String) {
        tracing::warn!(%problem, "proxy problem");
        self.problem.send_replace(Some(problem));
    }
}

/// A running proxy. Dropping it stops it and closes every connection.
pub struct Proxy {
    shared: Arc<Shared>,
    cancel: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("address", &self.shared.bind)
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// Listens on `127.0.0.1:port` (0 for any free port). The address is
    /// registered with `aegis-net` as one of Aegis's own before anything is
    /// accepted, so no request can be sent back into the proxy.
    pub async fn start(
        deps: ProxyDeps,
        ca: Option<Arc<CertificateAuthority>>,
        port: u16,
    ) -> Result<Self, ProxyError> {
        let listener = listener::bind_loopback(port)
            .await
            .map_err(|e| ProxyError::bind(port, &e))?;
        let bind = listener
            .local_addr()
            .map_err(|e| ProxyError::bind(port, &e))?;
        deps.egress.set_own_listeners(vec![bind]);
        let shared = Arc::new(Shared::new(deps, bind));
        shared.certs.set(ca);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(accept_loop(shared.clone(), listener, cancel.clone()));
        tracing::info!(%bind, "proxy listening");
        Ok(Self {
            shared,
            cancel,
            task: Mutex::new(Some(task)),
        })
    }

    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.shared.bind
    }

    /// Sets the CA used for interception; `None` while it is locked.
    pub fn set_ca(&self, ca: Option<Arc<CertificateAuthority>>) {
        self.shared.certs.set(ca);
    }

    /// The latest problem the operator must see, if any.
    #[must_use]
    pub fn problems(&self) -> watch::Receiver<Option<String>> {
        self.shared.problem.subscribe()
    }

    /// Call after every scope change. Intercepted connections are already
    /// ended by their lease; this closes the out-of-scope tunnels whose host
    /// the new scope includes, so the browser reconnects and is intercepted.
    pub async fn scope_changed(&self) {
        let scope = match self.shared.policy.current().await {
            Ok((scope, _)) => scope,
            Err(_) => {
                // Nothing can be decided: close every tunnel.
                for (_, cancel) in self.shared.tunnels.snapshot() {
                    cancel.cancel();
                }
                return;
            }
        };
        for (destinations, cancel) in self.shared.tunnels.snapshot() {
            if destinations.iter().any(|d| scope.admit(d).is_ok()) {
                cancel.cancel();
            }
        }
    }

    /// Stops accepting, forwards anything held unchanged, and closes every
    /// connection.
    pub async fn stop(&self) {
        self.cancel.cancel();
        self.shared.intercept.release_all();
        let task = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
        tracing::info!(bind = %self.shared.bind, "proxy stopped");
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.cancel.cancel();
        let task = self
            .task
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }
}

async fn accept_loop(
    shared: Arc<Shared>,
    listener: tokio::net::TcpListener,
    cancel: CancellationToken,
) {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let Ok(slot) = slots.clone().acquire_owned().await else { break };
                    let _ = stream.set_nodelay(true);
                    let shared = shared.clone();
                    let token = cancel.child_token();
                    tasks.spawn(async move {
                        let _slot = slot;
                        conn::serve(shared, stream, peer, token).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
        }
    }
    // Every connection was told to stop. A moment lets each write how its
    // exchange ended to history before what is left is cut off.
    let _ = tokio::time::timeout(CLOSING, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.shutdown().await;
}
