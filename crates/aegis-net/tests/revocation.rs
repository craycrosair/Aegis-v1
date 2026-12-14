// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! SEC-1: a scope change stops whatever was authorised before it.
//!
//! No test here waits for a clock to decide anything: each change is made from
//! a hook at an exact step, or after the server has reported what it saw.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use aegis_model::{HostKind, RuleAction, ScopeRuleInput};
use aegis_net::{
    CancellationToken, Egress, NetError, Policy, PolicyRead, PolicyUnavailable, Request, Resolver,
    Response,
};
use aegis_scope::{Denied, Scope};
use support::*;
use tokio::task::JoinHandle;

/// Waits for something another task does. The limit only turns a hang into a
/// failure; it never decides a result.
async fn until(what: &str, condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never happened: {what}"));
}

async fn finished(task: JoinHandle<Result<Response, NetError>>) -> Result<Response, NetError> {
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the request did not stop")
        .unwrap()
}

fn spawn(
    egress: &Arc<Egress>,
    policy: &Arc<TestPolicy>,
    request: Request,
) -> JoinHandle<Result<Response, NetError>> {
    let (egress, policy) = (egress.clone(), policy.clone());
    tokio::spawn(async move { send(&egress, &policy, request).await })
}

fn follow(url: &str) -> Request {
    Request {
        follow_redirects: true,
        ..get(url)
    }
}

/// A policy that makes a change just after answering for the `nth` time.
/// Reads for a single hop: 0 the time limit, 1 the early refusal, 2 the final
/// decision, made after the addresses are known.
struct ChangeAfter {
    inner: Arc<TestPolicy>,
    nth: usize,
    reads: AtomicUsize,
    change: fn(&TestPolicy),
}

const FINAL_DECISION: usize = 2;

impl Policy for ChangeAfter {
    fn current(&self) -> PolicyRead<'_> {
        Box::pin(async move {
            let answer = self.inner.current().await;
            if self.reads.fetch_add(1, Ordering::SeqCst) == self.nth {
                (self.change)(&self.inner);
            }
            answer
        })
    }
}

fn remove_all(policy: &TestPolicy) {
    policy.rules.lock().unwrap().clear();
}

fn exclude(path: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        path_prefix: Some(path.to_owned()),
        ..rule(RuleAction::Exclude, HostKind::Exact, "change.test", false)
    }
}

/// Runs one request whose scope changes between the check of its addresses and
/// the connection. Nothing may reach the server.
async fn change_before_connect(url_host: &str, change: fn(&TestPolicy)) {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("c"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = ChangeAfter {
        inner: TestPolicy::new(vec![lab(url_host)]),
        nth: FINAL_DECISION,
        reads: AtomicUsize::new(0),
        change,
    };
    let url = format!("http://{url_host}:{}/private", server.port());
    let result = egress
        .send(&policy, get(&url), &CancellationToken::new())
        .await;
    assert_eq!(result.unwrap_err(), NetError::Revoked);
    // The connection was never attempted, so nothing can be waiting to arrive.
    assert_eq!(server.connections(), 0);
    assert_eq!(server.seen.bytes.load(Ordering::SeqCst), 0);
    assert_eq!(policy.inner.rules.authority.waiting(), 0);
}

#[tokio::test]
async fn a_rule_removed_after_authorisation_connects_nowhere() {
    change_before_connect("change.test", remove_all).await;
    change_before_connect("127.0.0.1", remove_all).await;
}

#[tokio::test]
async fn a_rule_narrowed_after_authorisation_connects_nowhere() {
    change_before_connect("change.test", |policy| {
        policy.rules.lock().unwrap().push(exclude("/private"));
    })
    .await;
}

/// Any change ends earlier authorisations, even one that would still allow the
/// destination: the caller asks again and gets a fresh decision.
#[tokio::test]
async fn any_scope_change_ends_earlier_authorisations() {
    change_before_connect("change.test", |policy| {
        policy.rules.lock().unwrap().push(exclude("/elsewhere"));
    })
    .await;
}

#[tokio::test]
async fn a_scope_without_a_lease_sends_nothing() {
    struct Unleased(Arc<TestPolicy>);
    impl Policy for Unleased {
        fn current(&self) -> PolicyRead<'_> {
            Box::pin(async move {
                let (leased, settings) = self.0.current().await?;
                let rules: Vec<aegis_model::ScopeRule> = (1..)
                    .zip(self.0.rules.lock().unwrap().iter())
                    .map(|(id, rule)| aegis_model::ScopeRule {
                        id,
                        rule: rule.clone(),
                    })
                    .collect();
                let scope = Scope::new(leased.project().clone(), 1, &rules)
                    .map_err(|_| PolicyUnavailable)?;
                Ok((scope, settings))
            })
        }
    }
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("u"))).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let url = format!("http://unleased.test:{}/", server.port());
    let policy = Unleased(TestPolicy::new(vec![lab("unleased.test")]));
    let result = egress
        .send(&policy, get(&url), &CancellationToken::new())
        .await;
    assert_eq!(result.unwrap_err(), NetError::PolicyUnavailable);
    assert_eq!((resolver.call_count(), server.connections()), (0, 0));
}

// --- while queued ------------------------------------------------------------

#[tokio::test]
async fn a_request_queued_for_the_rate_limit_does_not_even_look_the_name_up() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("q"))).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let policy = TestPolicy::new(vec![lab("queued.test")]);
    policy.settings.lock().unwrap().rate_per_sec = 2.0;
    let url = format!("http://queued.test:{}/", server.port());
    send(&egress, &policy, get(&url)).await.unwrap();

    // `join!` polls in order: the request is queued before the change is made.
    let (result, ()) = tokio::join!(send(&egress, &policy, get(&url)), async {
        remove_all(&policy);
    });
    assert_eq!(result.unwrap_err(), NetError::Denied(Denied::NoRules));
    assert_eq!(resolver.call_count(), 1);
    assert_eq!(server.connections(), 1);
}

/// More requests than there are connection slots. The change stops the ones
/// running, refuses the one queued, and leaves nothing held.
#[tokio::test]
async fn running_and_queued_requests_are_stopped_and_cleaned_up() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Silence).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let egress = Arc::new(egress(resolver.clone()));
    let policy = TestPolicy::new(vec![lab("full.test")]);
    policy.settings.lock().unwrap().timeout_secs = 300;
    let url = format!("http://full.test:{}/", server.port());
    let running: Vec<_> = (0..20)
        .map(|_| spawn(&egress, &policy, get(&url)))
        .collect();
    until("20 requests received", || server.requests().len() == 20).await;

    let (queued, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(10), send(&egress, &policy, get(&url))),
        async { remove_all(&policy) }
    );
    assert_eq!(
        queued.unwrap().unwrap_err(),
        NetError::Denied(Denied::NoRules)
    );
    for task in running {
        assert_eq!(finished(task).await.unwrap_err(), NetError::Revoked);
    }
    assert_eq!(resolver.call_count(), 20);
    assert_eq!(server.connections(), 20);
    until("every connection closed", || {
        server.seen.open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert_eq!(policy.rules.authority.waiting(), 0);

    // No slot was kept: a newly permitted request goes through.
    policy.rules.lock().unwrap().push(lab("full.test"));
    let again = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("again"))).await;
    let url = format!("http://full.test:{}/", again.port());
    assert_eq!(
        send(&egress, &policy, get(&url)).await.unwrap().body,
        b"again"
    );
}

/// The wait itself ends: here it would last ten seconds. And since the refused
/// request never took its turn, another project is not held back by it.
#[tokio::test]
async fn a_change_ends_a_queued_wait_at_once() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("q"))).await;
    let egress = Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let policy = TestPolicy::new(vec![lab("waiting.test")]);
    policy.settings.lock().unwrap().rate_per_sec = 0.1;
    let url = format!("http://waiting.test:{}/", server.port());
    send(&egress, &policy, get(&url)).await.unwrap();

    let (result, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(5), send(&egress, &policy, get(&url))),
        async { remove_all(&policy) }
    );
    assert_eq!(
        result.expect("still waiting").unwrap_err(),
        NetError::Denied(Denied::NoRules)
    );
    assert_eq!(server.connections(), 1);
}

/// While a change is being written every new lease is stale. A request must not
/// answer that by asking again as fast as it can.
#[tokio::test]
async fn a_change_still_being_written_does_not_make_requests_spin() {
    struct Counted(Arc<TestPolicy>, AtomicUsize);
    impl Policy for Counted {
        fn current(&self) -> PolicyRead<'_> {
            Box::pin(async move {
                self.1.fetch_add(1, Ordering::SeqCst);
                self.0.current().await
            })
        }
    }
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("w"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let policy = Counted(
        TestPolicy::new(vec![lab("writing.test")]),
        AtomicUsize::new(0),
    );
    let url = format!("http://writing.test:{}/", server.port());
    let writing = policy.0.rules.authority.revoke();

    let started = std::time::Instant::now();
    let cancel = CancellationToken::new();
    let attempt = egress.send(&policy, get(&url), &cancel);
    let result = tokio::time::timeout(Duration::from_millis(200), attempt).await;
    assert!(result.is_err(), "it should still be waiting for the change");
    // At most one question each 10 ms, however slow the machine is.
    let allowed = started.elapsed().as_millis() / 10 + 3;
    let asked = policy.1.load(Ordering::SeqCst) as u128;
    assert!(asked <= allowed, "asked {asked} times");
    assert_eq!(server.connections(), 0);

    drop(writing);
    let response = egress.send(&policy, get(&url), &cancel).await.unwrap();
    assert_eq!(response.body, b"w");
}

#[tokio::test]
async fn a_change_between_two_hops_stops_before_the_second_lookup() {
    /// Makes the change just before answering the second hop's first question.
    struct ChangeBeforeSecondHop(Arc<TestPolicy>, AtomicUsize);
    impl Policy for ChangeBeforeSecondHop {
        fn current(&self) -> PolicyRead<'_> {
            Box::pin(async move {
                // 0 the time limit; 1 and 2 the first hop.
                if self.1.fetch_add(1, Ordering::SeqCst) == 3 {
                    self.0.rules.lock().unwrap().pop();
                }
                self.0.current().await
            })
        }
    }
    let second = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("2"))).await;
    let location = format!("http://later.test:{}/", second.port());
    let first = Server::http("127.0.0.1", 0, Behaviour::Reply(redirect(&location))).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let egress = egress(resolver.clone());
    let policy = ChangeBeforeSecondHop(
        TestPolicy::new(vec![lab("sooner.test"), lab("later.test")]),
        AtomicUsize::new(0),
    );
    let url = format!("http://sooner.test:{}/", first.port());
    let result = egress
        .send(&policy, follow(&url), &CancellationToken::new())
        .await;
    assert_eq!(result.unwrap_err(), NetError::Denied(Denied::NotIncluded));
    assert_eq!(resolver.call_count(), 1);
    assert_eq!((first.connections(), second.connections()), (1, 0));
}

// --- during name resolution --------------------------------------------------

/// Runs `hook` while a name is being resolved.
struct HookedResolver {
    inner: Arc<ScriptedResolver>,
    hook: Box<dyn Fn(&str) + Send + Sync>,
}

impl std::fmt::Debug for HookedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HookedResolver")
    }
}

impl Resolver for HookedResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            // Past the first poll: the lookup is under way, not starting.
            tokio::task::yield_now().await;
            (self.hook)(host);
            self.inner.resolve(host, port).await
        })
    }
}

fn hooked(inner: &Arc<ScriptedResolver>, hook: impl Fn(&str) + Send + Sync + 'static) -> Egress {
    Egress::new(
        Arc::new(HookedResolver {
            inner: inner.clone(),
            hook: Box::new(hook),
        }),
        rustls::RootCertStore::empty(),
        Vec::new(),
    )
    .unwrap()
}

#[tokio::test]
async fn a_change_during_resolution_is_applied_to_the_answer() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("d"))).await;
    let url = format!("http://dns.test:{}/", server.port());
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);

    // Rule removed: refused.
    let policy = TestPolicy::new(vec![lab("dns.test")]);
    let changed = policy.clone();
    let egress = hooked(&resolver, move |_| remove_all(&changed));
    let error = send(&egress, &policy, get(&url)).await.unwrap_err();
    assert_eq!(error, NetError::Denied(Denied::NoRules));

    // Permission for private addresses withdrawn: the same answer is now
    // refused for what it is.
    let policy = TestPolicy::new(vec![lab("dns.test")]);
    let changed = policy.clone();
    let egress = hooked(&resolver, move |_| {
        changed.rules.lock().unwrap()[0].allow_private = false;
    });
    let error = send(&egress, &policy, get(&url)).await.unwrap_err();
    assert!(
        matches!(error, NetError::Denied(Denied::PrivateAddress(_))),
        "{error:?}"
    );
    assert_eq!(server.connections(), 0);

    // Still permitted: decided again, under the new revision.
    let policy = TestPolicy::new(vec![lab("dns.test")]);
    let changed = policy.clone();
    let egress = hooked(&resolver, move |_| {
        changed.rules.lock().unwrap().push(lab("other.test"));
    });
    let response = send(&egress, &policy, get(&url)).await.unwrap();
    assert_eq!(response.hops[0].scope_revision, 2);
    assert_eq!(server.connections(), 1);
}

// --- while the request is being processed ------------------------------------

/// Starts a request, waits for `reached`, revokes, and expects it to stop long
/// before the 300 s timeout.
async fn revoke_when(
    scheme: &str,
    behaviour: Behaviour,
    reached: impl Fn(&Server) -> bool,
) -> Server {
    let server = Server::http("127.0.0.1", 0, behaviour).await;
    let egress = Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let policy = TestPolicy::new(vec![lab("busy.test")]);
    policy.settings.lock().unwrap().timeout_secs = 300;
    let url = format!("{scheme}://busy.test:{}/", server.port());
    let task = spawn(&egress, &policy, get(&url));
    until("the stage under test", || reached(&server)).await;

    remove_all(&policy);

    assert_eq!(finished(task).await.unwrap_err(), NetError::Revoked);
    until("the connection closed", || {
        server.seen.open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert_eq!(policy.rules.authority.waiting(), 0);
    server
}

/// The original window: a target that never finishes the TLS handshake could
/// hold an authorisation open for the whole timeout, up to 300 s.
#[tokio::test]
async fn a_stalled_tls_handshake_ends_when_the_scope_changes() {
    // A plain server never answers a ClientHello, which has no blank line.
    let server = revoke_when("https", Behaviour::Silence, |server| {
        server.seen.bytes.load(Ordering::SeqCst) > 0
    })
    .await;
    assert!(server.requests().is_empty(), "no request was ever sent");
}

#[tokio::test]
async fn waiting_for_the_response_ends_when_the_scope_changes() {
    let server = revoke_when("http", Behaviour::Silence, |server| {
        server.requests().len() == 1
    })
    .await;
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn a_half_read_body_is_discarded_when_the_scope_changes() {
    let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nsecret".to_vec();
    revoke_when("http", Behaviour::Stall(partial), |server| {
        server.seen.answered.load(Ordering::SeqCst) == 1
    })
    .await;
}

// --- redirects ---------------------------------------------------------------

#[tokio::test]
async fn a_redirect_to_a_destination_no_longer_permitted_is_not_followed() {
    let second = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("2"))).await;
    let location = format!("http://second.test:{}/", second.port());
    let first = Server::http("127.0.0.1", 0, Behaviour::Reply(redirect(&location))).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let policy = TestPolicy::new(vec![lab("first.test"), lab("second.test")]);
    let changed = policy.clone();
    // The change lands between the two hops, as the second one starts.
    let egress = hooked(&resolver, move |host| {
        if host == "second.test" {
            changed.rules.lock().unwrap().pop();
        }
    });
    let url = format!("http://first.test:{}/", first.port());
    let error = send(&egress, &policy, follow(&url)).await.unwrap_err();
    assert_eq!(error, NetError::Denied(Denied::NotIncluded));
    assert_eq!((first.connections(), second.connections()), (1, 0));
}

#[tokio::test]
async fn every_redirect_hop_is_authorised_again() {
    let third = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("3"))).await;
    let to_third = redirect(&format!("http://c.test:{}/", third.port()));
    let second = Server::http("127.0.0.1", 0, Behaviour::Reply(to_third)).await;
    let to_second = redirect(&format!("http://b.test:{}/", second.port()));
    let first = Server::http("127.0.0.1", 0, Behaviour::Reply(to_second)).await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let policy = TestPolicy::new(vec![lab("a.test"), lab("b.test"), lab("c.test")]);
    let changed = policy.clone();
    let egress = hooked(&resolver, move |_| {
        changed.rules.lock().unwrap().push(lab("unrelated.test"));
    });
    let url = format!("http://a.test:{}/", first.port());
    let response = send(&egress, &policy, follow(&url)).await.unwrap();
    let revisions: Vec<i64> = response.hops.iter().map(|h| h.scope_revision).collect();
    assert_eq!(revisions, [2, 3, 4]);
    assert_eq!(resolver.call_count(), 3);
}

// --- concurrency and isolation -----------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_racing_requests_never_hang_or_leak() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("r"))).await;
    let egress = Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let policy = TestPolicy::new(vec![lab("race.test")]);
    let url = format!("http://race.test:{}/", server.port());
    for _ in 0..10 {
        let tasks: Vec<_> = (0..8).map(|_| spawn(&egress, &policy, get(&url))).collect();
        for round in 0..20 {
            let mut rules = policy.rules.lock().unwrap();
            if round % 2 == 0 {
                rules.push(lab("noise.test"));
            } else {
                rules.pop();
            }
            drop(rules);
            tokio::task::yield_now().await;
        }
        for task in tasks {
            match finished(task).await {
                Ok(response) => assert_eq!(response.body, b"r"),
                Err(error) => assert_eq!(error, NetError::Revoked),
            }
        }
    }
    assert_eq!(policy.rules.authority.waiting(), 0);

    remove_all(&policy);
    let before = server.connections();
    for _ in 0..8 {
        let error = send(&egress, &policy, get(&url)).await.unwrap_err();
        assert_eq!(error, NetError::Denied(Denied::NoRules));
    }
    assert_eq!(server.connections(), before);
}

#[tokio::test]
async fn one_projects_change_leaves_another_projects_request_alone() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Held(ok("kept"))).await;
    let egress = Arc::new(egress(ScriptedResolver::new(&[&["127.0.0.1"]])));
    let (a, b) = (
        TestPolicy::new(vec![lab("shared.test")]),
        TestPolicy::new(vec![lab("shared.test")]),
    );
    let url = format!("http://shared.test:{}/", server.port());
    let first = spawn(&egress, &a, get(&url));
    until("A's request", || server.requests().len() == 1).await;
    let second = spawn(&egress, &b, get(&url));
    until("B's request", || server.requests().len() == 2).await;

    remove_all(&b);
    assert_eq!(finished(second).await.unwrap_err(), NetError::Revoked);
    assert!(!first.is_finished());

    // Both server tasks may answer; only A is still listening.
    server.seen.release.notify_waiters();
    assert_eq!(finished(first).await.unwrap().body, b"kept");
}

#[tokio::test]
async fn the_original_reproduction_holds_every_time() {
    let server = Server::http("127.0.0.1", 0, Behaviour::Reply(ok("r"))).await;
    let egress = egress(ScriptedResolver::new(&[&["127.0.0.1"]]));
    let url = format!("http://again.test:{}/", server.port());
    for round in 0..200 {
        let policy = ChangeAfter {
            inner: TestPolicy::new(vec![lab("again.test")]),
            nth: FINAL_DECISION,
            reads: AtomicUsize::new(0),
            change: remove_all,
        };
        // Skip the wait the rate limit would add between rounds.
        policy.inner.settings.lock().unwrap().rate_per_sec = 100.0;
        let result = egress
            .send(&policy, get(&url), &CancellationToken::new())
            .await;
        assert_eq!(result.unwrap_err(), NetError::Revoked, "round {round}");
    }
    assert_eq!(server.connections(), 0);
}
