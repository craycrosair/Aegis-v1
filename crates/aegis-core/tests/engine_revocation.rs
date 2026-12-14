// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! End-to-end SEC-1 revocation tests through the real `Aegis` engine,
//! `ProjectPolicy`, `aegis_net::Egress`, and loopback TCP fixtures.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use aegis_core::{Aegis, ProjectPolicy};
use aegis_model::{HostKind, ProjectId, ProjectSettings, RuleAction, ScopeRuleInput};
use aegis_net::{CancellationToken, Egress, NetError, Policy, PolicyRead, Request, SafeMethod};
use aegis_scope::{Denied, Destination};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};

const HANG_GUARD: Duration = Duration::from_secs(30);

#[derive(Clone)]
enum Behaviour {
    Reply(Vec<u8>),
    Redirect(String),
    Held(Vec<u8>),
}

struct Flag {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl Flag {
    fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self { tx, rx }
    }

    fn set(&self) {
        let _ = self.tx.send(true);
    }

    async fn wait(&self) {
        let mut rx = self.rx.clone();
        let _ = rx.wait_for(|&set| set).await;
    }
}

struct ServerState {
    connections: AtomicUsize,
    bytes_read: AtomicUsize,
    arrived: Flag,
    client_closed: Flag,
    release: Flag,
    served: Arc<AtomicBool>,
}

impl ServerState {
    fn new() -> Self {
        Self {
            connections: AtomicUsize::new(0),
            bytes_read: AtomicUsize::new(0),
            arrived: Flag::new(),
            client_closed: Flag::new(),
            release: Flag::new(),
            served: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct Server {
    port: u16,
    state: Arc<ServerState>,
    accept_task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl Server {
    // Test fixture: binds a loopback-only HTTP server for end-to-end egress tests.
    #[allow(clippy::disallowed_methods)]
    async fn start(behaviour: Behaviour) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(ServerState::new());
        let shared = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let conn_state = Arc::clone(&shared);
                let conn_behaviour = behaviour.clone();
                tokio::spawn(async move {
                    serve(stream, conn_state, conn_behaviour).await;
                });
            }
        });
        Self {
            port,
            state,
            accept_task,
        }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    fn bytes_read(&self) -> usize {
        self.state.bytes_read.load(Ordering::SeqCst)
    }

    async fn arrived(&self) {
        tokio::time::timeout(HANG_GUARD, self.state.arrived.wait())
            .await
            .expect("timed out waiting for request head to arrive at server");
    }

    async fn client_closed(&self) {
        tokio::time::timeout(HANG_GUARD, self.state.client_closed.wait())
            .await
            .expect("timed out waiting for client to close connection");
    }

    fn release(&self) {
        self.state.release.set();
    }

    fn served(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.state.served)
    }
}

async fn read_head(stream: &mut TcpStream, bytes_read: &AtomicUsize) -> bool {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => {
                bytes_read.fetch_add(n, Ordering::SeqCst);
                head.extend_from_slice(&buf[..n]);
            }
        }
    }
    true
}

async fn read_until_close(stream: &mut TcpStream, bytes_read: &AtomicUsize) {
    let mut buf = [0u8; 256];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                bytes_read.fetch_add(n, Ordering::SeqCst);
            }
        }
    }
}

async fn serve(mut stream: TcpStream, state: Arc<ServerState>, behaviour: Behaviour) {
    if !read_head(&mut stream, &state.bytes_read).await {
        return;
    }
    match behaviour {
        Behaviour::Reply(bytes) => {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
        }
        Behaviour::Redirect(location) => {
            state.served.store(true, Ordering::SeqCst);
            let bytes = redirect_response(&location);
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
        }
        Behaviour::Held(bytes) => {
            state.arrived.set();
            tokio::select! {
                biased;
                () = state.release.wait() => {
                    let _ = stream.write_all(&bytes).await;
                    let _ = stream.shutdown().await;
                }
                () = read_until_close(&mut stream, &state.bytes_read) => {
                    state.client_closed.set();
                }
            }
        }
    }
}

fn ok_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn redirect_response(location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn include_rule(host: &str, port: Option<u16>, allow_private: bool) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port,
        path_prefix: None,
        allow_private,
        note: None,
    }
}

fn exclude_rule(host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Exclude,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: false,
        note: None,
    }
}

fn get_request(url: &str, follow_redirects: bool) -> Request {
    Request {
        destination: Destination::parse(url).unwrap(),
        method: SafeMethod::Get,
        follow_redirects,
    }
}

fn open_engine() -> (tempfile::TempDir, Aegis) {
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    (dir, aegis)
}

#[derive(Clone, Copy)]
enum ChangeKind {
    RemoveInclude,
    AddExclude,
    Archive,
}

/// Proves that every permission-changing engine operation (`remove_rule`,
/// `add_rule` with an exclude rule, and `set_archived`) immediately revokes an
/// in-flight request, closes its socket without sending further bytes, and
/// causes subsequent requests to fail under the new scope/project state.
///
/// The pause is controlled by a `Held` server that signals `arrived` only after
/// reading the full HTTP request head and waits to reply until `release` or EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_in_flight_request_is_stopped_by_every_kind_of_change() {
    for kind in [
        ChangeKind::RemoveInclude,
        ChangeKind::AddExclude,
        ChangeKind::Archive,
    ] {
        let (_dir, aegis) = open_engine();
        let id: ProjectId = aegis.create_project("in-flight").unwrap().id;
        let detail = aegis
            .add_rule(&id, &include_rule("127.0.0.1", None, true))
            .unwrap();
        let rule_id = detail.rules[0].id;
        let policy = Arc::new(aegis.policy(&id).unwrap());
        let egress = Arc::new(Egress::system().unwrap());
        let server = Server::start(Behaviour::Held(ok_response("ok"))).await;
        let url = format!("http://127.0.0.1:{}/", server.port());

        let handle = {
            let egress = Arc::clone(&egress);
            let policy = Arc::clone(&policy);
            let target_url = url.clone();
            tokio::spawn(async move {
                egress
                    .send(
                        &*policy,
                        get_request(&target_url, false),
                        &CancellationToken::new(),
                    )
                    .await
            })
        };

        server.arrived().await;
        let bytes_at_arrival = server.bytes_read();

        match kind {
            ChangeKind::RemoveInclude => {
                aegis.remove_rule(&id, rule_id).unwrap();
            }
            ChangeKind::AddExclude => {
                aegis.add_rule(&id, &exclude_rule("127.0.0.1")).unwrap();
            }
            ChangeKind::Archive => {
                aegis.set_archived(&id, true).unwrap();
            }
        }

        let outcome = tokio::time::timeout(HANG_GUARD, handle)
            .await
            .expect("in-flight request did not stop after scope change")
            .unwrap();
        assert_eq!(outcome.unwrap_err(), NetError::Revoked);

        server.client_closed().await;
        assert_eq!(server.bytes_read(), bytes_at_arrival);
        server.release();
        assert_eq!(server.connections(), 1);

        let after = egress
            .send(
                &*policy,
                get_request(&url, false),
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        match kind {
            ChangeKind::RemoveInclude => assert_eq!(after, NetError::Denied(Denied::NoRules)),
            ChangeKind::AddExclude => assert!(matches!(after, NetError::Denied(_)), "{after:?}"),
            ChangeKind::Archive => assert_eq!(after, NetError::PolicyUnavailable),
        }
    }
}

/// Proves per-project authority isolation in `Aegis`: removing a rule and
/// archiving project A revokes A's in-flight request while leaving project B's
/// concurrent in-flight request unaffected so it completes with HTTP 200.
///
/// The pause is controlled by `Held` servers for both projects signalling
/// `arrived` after receiving the request heads before engine changes run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_in_another_project_does_not_stop_the_request() {
    let (_dir, aegis) = open_engine();
    let project_a = aegis.create_project("A").unwrap().id;
    let project_b = aegis.create_project("B").unwrap().id;
    let rule_a_id = aegis
        .add_rule(&project_a, &include_rule("127.0.0.1", None, true))
        .unwrap()
        .rules[0]
        .id;
    aegis
        .add_rule(&project_b, &include_rule("127.0.0.1", None, true))
        .unwrap();

    let server_a = Server::start(Behaviour::Held(ok_response("from-a"))).await;
    let server_b = Server::start(Behaviour::Held(ok_response("from-b"))).await;
    let egress = Arc::new(Egress::system().unwrap());

    let policy_a = aegis.policy(&project_a).unwrap();
    let url_a = format!("http://127.0.0.1:{}/", server_a.port());
    let handle_a = {
        let egress = Arc::clone(&egress);
        tokio::spawn(async move {
            egress
                .send(
                    &policy_a,
                    get_request(&url_a, false),
                    &CancellationToken::new(),
                )
                .await
        })
    };
    server_a.arrived().await;

    let policy_b = aegis.policy(&project_b).unwrap();
    let url_b = format!("http://127.0.0.1:{}/", server_b.port());
    let handle_b = {
        let egress = Arc::clone(&egress);
        tokio::spawn(async move {
            egress
                .send(
                    &policy_b,
                    get_request(&url_b, false),
                    &CancellationToken::new(),
                )
                .await
        })
    };
    server_b.arrived().await;

    aegis.remove_rule(&project_a, rule_a_id).unwrap();
    aegis.set_archived(&project_a, true).unwrap();

    let outcome_a = tokio::time::timeout(HANG_GUARD, handle_a)
        .await
        .expect("project A request did not stop")
        .unwrap();
    assert_eq!(outcome_a.unwrap_err(), NetError::Revoked);
    server_a.client_closed().await;
    server_a.release();

    server_b.release();
    let response_b = tokio::time::timeout(HANG_GUARD, handle_b)
        .await
        .expect("project B request did not finish")
        .unwrap()
        .unwrap();
    assert_eq!(response_b.status, 200);
    assert_eq!(response_b.hops.len(), 1);
}

struct CountingPolicy {
    inner: ProjectPolicy,
    reads: Arc<AtomicUsize>,
}

impl Policy for CountingPolicy {
    fn current(&self) -> PolicyRead<'_> {
        Box::pin(async move {
            let result = self.inner.current().await;
            self.reads.fetch_add(1, Ordering::SeqCst);
            result
        })
    }
}

/// Proves that a request waiting behind the per-host rate limiter is decided
/// again, from scratch, when `Aegis::remove_rule` changes the scope, failing with
/// `NetError::Denied(Denied::NoRules)` without connecting, instead of sitting out
/// the 10 s wait.
///
/// The barrier is a `CountingPolicy` that reports request 2's second policy read,
/// its decision before the wait. It cannot say that the request has already
/// parked in the wait: if the change lands a moment earlier, the request's first
/// look at its lease finds it stale and takes the same road. Either way the
/// request must end with the new decision long before the rate limit allows it,
/// which is what the 8 s bound (against the 10 s wait) checks; it also fails if
/// the change did not reach the request at all. The wake-up of a request that is
/// really parked is pinned down separately, with a barrier on the number of
/// waiters, by `a_change_ends_a_queued_wait_at_once` in `aegis-net`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_request_is_decided_again_when_the_scope_changes() {
    let (_dir, aegis) = open_engine();
    let id = aegis.create_project("queued").unwrap().id;
    let rule_id = aegis
        .add_rule(&id, &include_rule("127.0.0.1", None, true))
        .unwrap()
        .rules[0]
        .id;
    aegis
        .set_settings(
            &id,
            ProjectSettings {
                rate_per_sec: 0.1,
                max_redirects: 5,
                timeout_secs: 60,
            },
        )
        .unwrap();

    let server = Server::start(Behaviour::Reply(ok_response("first"))).await;
    let url = format!("http://127.0.0.1:{}/", server.port());
    let egress = Arc::new(Egress::system().unwrap());

    let first_policy = aegis.policy(&id).unwrap();
    let first = egress
        .send(
            &first_policy,
            get_request(&url, false),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(first.status, 200);
    assert_eq!(server.connections(), 1);

    let reads = Arc::new(AtomicUsize::new(0));
    let counting = CountingPolicy {
        inner: aegis.policy(&id).unwrap(),
        reads: Arc::clone(&reads),
    };
    let handle = {
        let egress = Arc::clone(&egress);
        let target_url = url.clone();
        tokio::spawn(async move {
            egress
                .send(
                    &counting,
                    get_request(&target_url, false),
                    &CancellationToken::new(),
                )
                .await
        })
    };

    tokio::time::timeout(HANG_GUARD, async {
        while reads.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("queued request never reached its second policy read");

    aegis.remove_rule(&id, rule_id).unwrap();

    // The rate-limit interval is 10 s (0.1 req/s), so completing inside 8 s
    // proves the scope change woke and terminated the queued wait early.
    let second = tokio::time::timeout(Duration::from_secs(8), handle)
        .await
        .expect("queued request waited for the 10 s rate limit instead of ending on revocation")
        .unwrap();
    assert_eq!(second.unwrap_err(), NetError::Denied(Denied::NoRules));
    assert_eq!(server.connections(), 1);
}

struct HookPolicy<F> {
    inner: ProjectPolicy,
    served: Arc<AtomicBool>,
    fired: AtomicBool,
    hook: F,
}

impl<F: Fn() + Send + Sync> Policy for HookPolicy<F> {
    fn current(&self) -> PolicyRead<'_> {
        Box::pin(async move {
            if self.served.load(Ordering::SeqCst) && !self.fired.swap(true, Ordering::SeqCst) {
                (self.hook)();
            }
            self.inner.current().await
        })
    }
}

/// Proves that `Egress` re-authorises every redirect hop against the engine's
/// current rules: (a) an unchanged scope allows both hops, (b) a port-pinned
/// include rule refuses the redirect target port on hop 2, and (c) removing the
/// rule between hop 1 and hop 2 denies hop 2 before any connection to server 2.
///
/// In (c), the pause between hops is controlled deterministically by setting
/// `server1.served` before the 302 bytes are written and running
/// `Aegis::remove_rule` inside a `HookPolicy` wrapper on the very next
/// `Policy::current` call (hop 2's first read) before delegating.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_are_authorised_again_by_the_engine() {
    // (a) Unchanged scope permits both hops.
    {
        let (_dir, aegis) = open_engine();
        let id = aegis.create_project("redir-ok").unwrap().id;
        aegis
            .add_rule(&id, &include_rule("127.0.0.1", None, true))
            .unwrap();
        let server2 = Server::start(Behaviour::Reply(ok_response("two"))).await;
        let to = format!("http://127.0.0.1:{}/", server2.port());
        let server1 = Server::start(Behaviour::Redirect(to)).await;

        let egress = Egress::system().unwrap();
        let policy = aegis.policy(&id).unwrap();
        let url = format!("http://127.0.0.1:{}/", server1.port());
        let response = tokio::time::timeout(
            HANG_GUARD,
            egress.send(&policy, get_request(&url, true), &CancellationToken::new()),
        )
        .await
        .expect("redirect request timed out")
        .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.hops.len(), 2);
        assert_eq!(server1.connections(), 1);
        assert_eq!(server2.connections(), 1);
    }

    // (b) Port-restricted include rule allows hop 1 but denies hop 2.
    {
        let (_dir, aegis) = open_engine();
        let id = aegis.create_project("redir-port").unwrap().id;
        let server2 = Server::start(Behaviour::Reply(ok_response("two"))).await;
        let to = format!("http://127.0.0.1:{}/", server2.port());
        let server1 = Server::start(Behaviour::Redirect(to)).await;
        aegis
            .add_rule(&id, &include_rule("127.0.0.1", Some(server1.port()), true))
            .unwrap();

        let egress = Egress::system().unwrap();
        let policy = aegis.policy(&id).unwrap();
        let url = format!("http://127.0.0.1:{}/", server1.port());
        let error = tokio::time::timeout(
            HANG_GUARD,
            egress.send(&policy, get_request(&url, true), &CancellationToken::new()),
        )
        .await
        .expect("redirect request timed out")
        .unwrap_err();
        assert!(matches!(error, NetError::Denied(_)), "{error:?}");
        assert_eq!(server1.connections(), 1);
        assert_eq!(server2.connections(), 0);
    }

    // (c) Rule removed between hop 1 and hop 2 denies hop 2 before connecting.
    {
        let (_dir, aegis) = open_engine();
        let id = aegis.create_project("redir-revoked").unwrap().id;
        let rule_id = aegis
            .add_rule(&id, &include_rule("127.0.0.1", None, true))
            .unwrap()
            .rules[0]
            .id;
        let server2 = Server::start(Behaviour::Reply(ok_response("two"))).await;
        let to = format!("http://127.0.0.1:{}/", server2.port());
        let server1 = Server::start(Behaviour::Redirect(to)).await;

        let hook_policy = HookPolicy {
            inner: aegis.policy(&id).unwrap(),
            served: server1.served(),
            fired: AtomicBool::new(false),
            hook: {
                let aegis = aegis.clone();
                let id = id.clone();
                move || {
                    aegis.remove_rule(&id, rule_id).unwrap();
                }
            },
        };
        let egress = Egress::system().unwrap();
        let url = format!("http://127.0.0.1:{}/", server1.port());
        let error = tokio::time::timeout(
            HANG_GUARD,
            egress.send(
                &hook_policy,
                get_request(&url, true),
                &CancellationToken::new(),
            ),
        )
        .await
        .expect("redirect request timed out")
        .unwrap_err();
        assert_eq!(error, NetError::Denied(Denied::NoRules));
        assert_eq!(server1.connections(), 1);
        assert_eq!(server2.connections(), 0);
    }
}
