#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::Duration,
};

use aegis_lease::{Authority, Change};
use aegis_model::{HostKind, ProjectId, RuleAction, ScopeRule, ScopeRuleInput};
use aegis_scope::{Destination, Lease, Revoked, Scope};
use proptest::prelude::*;

#[derive(Debug, Default)]
struct CountingWaker {
    wakes: AtomicUsize,
}

impl CountingWaker {
    fn count(&self) -> usize {
        self.wakes.load(Ordering::SeqCst)
    }
}

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

fn test_waker() -> (Arc<CountingWaker>, Waker) {
    let counter = Arc::new(CountingWaker::default());
    let waker = Waker::from(counter.clone());
    (counter, waker)
}

// ---------------------------------------------------------------------------
// 1. Lease validity before and after Authority::revoke
// ---------------------------------------------------------------------------

#[test]
fn lease_is_good_until_revoked_and_never_good_again_after() {
    let auth = Authority::new();
    let lease = auth.lease();
    let lease_clone = lease.clone();

    assert!(lease.is_current());
    assert!(lease_clone.is_current());
    assert_eq!(lease.run(|| 42_u32), Ok(42));
    assert_eq!(lease_clone.run(|| 43_u32), Ok(43));

    let change = auth.revoke();
    assert!(!lease.is_current());
    assert!(!lease_clone.is_current());
    let mut ran = false;
    assert_eq!(
        lease.run(|| {
            ran = true;
        }),
        Err(Revoked)
    );
    assert!(!ran);
    assert_eq!(lease_clone.run(|| 1_u32), Err(Revoked));

    drop(change);
    assert!(!lease.is_current());
    assert!(!lease_clone.is_current());
    assert_eq!(lease.run(|| 1_u32), Err(Revoked));

    // Subsequent leases and revocations never resurrect an earlier lease.
    let newer = auth.lease();
    assert!(newer.is_current());
    drop(auth.revoke());
    assert!(!lease.is_current());
    assert!(!newer.is_current());
    assert_eq!(lease.run(|| 1_u32), Err(Revoked));
    assert_eq!(newer.run(|| 1_u32), Err(Revoked));
}

// ---------------------------------------------------------------------------
// 2. Leases taken during active Change(s)
// ---------------------------------------------------------------------------

#[test]
fn lease_taken_during_change_is_never_good_even_with_overlapping_changes() {
    let auth = Authority::new();

    let c1 = auth.revoke();
    let during_c1 = auth.lease();
    assert!(!during_c1.is_current());
    assert_eq!(during_c1.run(|| 1_u32), Err(Revoked));

    let c2 = auth.revoke();
    let during_both = auth.lease();
    assert!(!during_both.is_current());
    assert_eq!(during_both.run(|| 1_u32), Err(Revoked));

    // Dropping only the first change leaves the second active.
    drop(c1);
    let during_c2_only = auth.lease();
    for stale in [&during_c1, &during_both, &during_c2_only] {
        assert!(!stale.is_current());
        assert_eq!(stale.run(|| 1_u32), Err(Revoked));
    }

    // Dropping the second change ends all changes, yet earlier leases stay stale.
    drop(c2);
    for stale in [&during_c1, &during_both, &during_c2_only] {
        assert!(!stale.is_current());
        assert_eq!(stale.run(|| 1_u32), Err(Revoked));
    }

    let after_both = auth.lease();
    assert!(after_both.is_current());
    assert_eq!(after_both.run(|| 7_u32), Ok(7));

    // Also verify reverse drop order: c2 dropped before c1.
    let c1 = auth.revoke();
    let c2 = auth.revoke();
    drop(c2);
    let while_c1_remains = auth.lease();
    assert!(!while_c1_remains.is_current());
    assert_eq!(while_c1_remains.run(|| 1_u32), Err(Revoked));

    drop(c1);
    assert!(!while_c1_remains.is_current());
    assert!(!after_both.is_current());
    assert!(auth.lease().is_current());
}

// ---------------------------------------------------------------------------
// 3. Linearisation across threads with Barrier
// ---------------------------------------------------------------------------

#[test]
fn linearisation_no_operation_runs_after_revoke_returns() {
    const THREADS: usize = 8;

    let auth = Authority::new();
    let lease = auth.lease();
    let ops = AtomicUsize::new(0);
    let start_barrier = Barrier::new(THREADS + 1);
    let active_barrier = Barrier::new(THREADS + 1);

    thread::scope(|s| {
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            handles.push(s.spawn(|| {
                start_barrier.wait();
                // Guarantee every worker has executed inside `run` before the
                // main thread calls `revoke`.
                assert_eq!(
                    lease.run(|| {
                        ops.fetch_add(1, Ordering::SeqCst);
                    }),
                    Ok(())
                );
                active_barrier.wait();
                while lease
                    .run(|| {
                        ops.fetch_add(1, Ordering::SeqCst);
                    })
                    .is_ok()
                {}
            }));
        }

        start_barrier.wait();
        active_barrier.wait();

        let change = auth.revoke();
        let count_at_revoke = ops.load(Ordering::SeqCst);

        for handle in handles {
            handle.join().unwrap();
        }

        let count_after_join = ops.load(Ordering::SeqCst);
        assert_eq!(count_at_revoke, count_after_join);
        assert!(count_at_revoke >= THREADS);

        drop(change);
        assert_eq!(ops.load(Ordering::SeqCst), count_at_revoke);
    });
}

// ---------------------------------------------------------------------------
// 4. revoke() waits for an in-flight Lease::run operation
// ---------------------------------------------------------------------------

#[test]
fn revoke_does_not_return_while_run_operation_is_open() {
    let auth = Authority::new();
    let lease = auth.lease();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (revoke_started_tx, revoke_started_rx) = mpsc::channel();
    let (revoked_tx, revoked_rx) = mpsc::channel::<Change>();

    let op_finished = AtomicBool::new(false);
    let revoke_finished = AtomicBool::new(false);
    let auth_ref = &auth;
    let lease_ref = &lease;
    let op_finished_ref = &op_finished;
    let revoke_finished_ref = &revoke_finished;

    thread::scope(|s| {
        let runner = s.spawn(move || {
            let result = lease_ref.run(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                op_finished_ref.store(true, Ordering::SeqCst);
                99_u32
            });
            assert_eq!(result, Ok(99));
        });

        entered_rx.recv().unwrap();

        let revoker = s.spawn(move || {
            revoke_started_tx.send(()).unwrap();
            let change = auth_ref.revoke();
            revoke_finished_ref.store(true, Ordering::SeqCst);
            revoked_tx.send(change).unwrap();
        });

        revoke_started_rx.recv().unwrap();
        assert!(matches!(
            revoked_rx.recv_timeout(Duration::from_millis(25)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        assert!(!op_finished.load(Ordering::SeqCst));
        assert!(!revoke_finished.load(Ordering::SeqCst));

        release_tx.send(()).unwrap();
        let change = revoked_rx.recv().unwrap();
        assert!(op_finished.load(Ordering::SeqCst));
        assert!(revoke_finished.load(Ordering::SeqCst));

        runner.join().unwrap();
        revoker.join().unwrap();
        drop(change);
    });
}

// ---------------------------------------------------------------------------
// 5. Withdrawn future semantics
// ---------------------------------------------------------------------------

#[test]
fn withdrawn_pending_woken_repoll_and_drop_semantics() {
    let auth = Authority::new();
    let lease = auth.lease();

    let (hits1, waker1) = test_waker();
    let mut cx1 = Context::from_waker(&waker1);
    let mut fut = Box::pin(lease.revoked());

    assert_eq!(auth.waiting(), 0);
    assert_eq!(fut.as_mut().poll(&mut cx1), Poll::Pending);
    assert_eq!(auth.waiting(), 1);
    assert_eq!(hits1.count(), 0);

    // Re-polling with the same waker does not register twice.
    assert_eq!(fut.as_mut().poll(&mut cx1), Poll::Pending);
    assert_eq!(auth.waiting(), 1);

    // Re-polling with a different waker replaces the existing registration.
    let (hits2, waker2) = test_waker();
    let mut cx2 = Context::from_waker(&waker2);
    assert_eq!(fut.as_mut().poll(&mut cx2), Poll::Pending);
    assert_eq!(auth.waiting(), 1);

    let change = auth.revoke();
    assert_eq!(hits1.count(), 0);
    assert_eq!(hits2.count(), 1);
    assert_eq!(auth.waiting(), 0);

    assert_eq!(fut.as_mut().poll(&mut cx2), Poll::Ready(()));
    drop(fut);
    drop(change);
    assert_eq!(auth.waiting(), 0);
}

#[test]
fn withdrawn_drop_while_pending_removes_waiter() {
    let auth = Authority::new();
    let lease = auth.lease();

    let (hits1, waker1) = test_waker();
    let (hits2, waker2) = test_waker();
    let mut cx1 = Context::from_waker(&waker1);
    let mut cx2 = Context::from_waker(&waker2);

    let unpolled = lease.revoked();
    drop(unpolled);
    assert_eq!(auth.waiting(), 0);

    let mut fut1 = Box::pin(lease.revoked());
    let mut fut2 = Box::pin(lease.revoked());
    assert_eq!(fut1.as_mut().poll(&mut cx1), Poll::Pending);
    assert_eq!(fut2.as_mut().poll(&mut cx2), Poll::Pending);
    assert_eq!(auth.waiting(), 2);

    drop(fut1);
    assert_eq!(auth.waiting(), 1);

    let _change = auth.revoke();
    assert_eq!(hits1.count(), 0);
    assert_eq!(hits2.count(), 1);
    assert_eq!(auth.waiting(), 0);

    assert_eq!(fut2.as_mut().poll(&mut cx2), Poll::Ready(()));
    drop(fut2);
    assert_eq!(auth.waiting(), 0);
}

#[test]
fn withdrawn_is_ready_at_once_for_already_stale_lease() {
    let auth = Authority::new();
    let revoked_lease = auth.lease();
    let change = auth.revoke();
    let during_change_lease = auth.lease();

    let (hits, waker) = test_waker();
    let mut cx = Context::from_waker(&waker);

    let mut fut_revoked = Box::pin(revoked_lease.revoked());
    assert_eq!(fut_revoked.as_mut().poll(&mut cx), Poll::Ready(()));
    drop(fut_revoked);

    let mut fut_during = Box::pin(during_change_lease.revoked());
    assert_eq!(fut_during.as_mut().poll(&mut cx), Poll::Ready(()));
    drop(fut_during);

    drop(change);

    let mut fut_after = Box::pin(revoked_lease.revoked());
    assert_eq!(fut_after.as_mut().poll(&mut cx), Poll::Ready(()));
    drop(fut_after);

    assert_eq!(hits.count(), 0);
    assert_eq!(auth.waiting(), 0);
}

// ---------------------------------------------------------------------------
// 6. Authority independence and clone identity
// ---------------------------------------------------------------------------

#[test]
fn authorities_are_independent_and_clones_share_state() {
    let auth_a = Authority::new();
    let auth_b = Authority::new();

    let lease_a = auth_a.lease();
    let lease_b = auth_b.lease();

    let (hits_b, waker_b) = test_waker();
    let mut cx_b = Context::from_waker(&waker_b);
    let mut fut_b = Box::pin(lease_b.revoked());
    assert_eq!(fut_b.as_mut().poll(&mut cx_b), Poll::Pending);
    assert_eq!(auth_b.waiting(), 1);
    assert_eq!(auth_a.waiting(), 0);

    let change_a = auth_a.revoke();
    assert!(!lease_a.is_current());
    assert!(lease_b.is_current());
    assert_eq!(lease_b.run(|| 5_u32), Ok(5));
    assert_eq!(auth_b.waiting(), 1);
    assert_eq!(hits_b.count(), 0);
    assert!(auth_b.lease().is_current());
    drop(change_a);

    // Clones of an Authority refer to the same underlying state and waiters.
    let auth_a_clone = auth_a.clone();
    let from_orig = auth_a.lease();
    let from_clone = auth_a_clone.lease();
    assert!(from_orig.is_current());
    assert!(from_clone.is_current());

    let (hits_a, waker_a) = test_waker();
    let mut cx_a = Context::from_waker(&waker_a);
    let mut fut_a = Box::pin(from_orig.revoked());
    assert_eq!(fut_a.as_mut().poll(&mut cx_a), Poll::Pending);
    assert_eq!(auth_a.waiting(), 1);
    assert_eq!(auth_a_clone.waiting(), 1);

    let change_via_clone = auth_a_clone.revoke();
    assert_eq!(hits_a.count(), 1);
    assert_eq!(auth_a.waiting(), 0);
    assert_eq!(auth_a_clone.waiting(), 0);
    assert!(!from_orig.is_current());
    assert!(!from_clone.is_current());
    assert!(!auth_a.lease().is_current());

    drop(change_via_clone);
    assert!(auth_a.lease().is_current());
    assert!(!from_orig.is_current());
    assert!(!from_clone.is_current());

    drop(fut_a);
    drop(fut_b);
}

// ---------------------------------------------------------------------------
// 7. Scope -> ScopedRequest -> AuthorizedTarget lease propagation
// ---------------------------------------------------------------------------

fn sample_scope(rules: &[ScopeRule]) -> Scope {
    let project_id = ProjectId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap();
    Scope::new(project_id, 1, rules).unwrap()
}

fn example_rule() -> ScopeRule {
    ScopeRule {
        id: 1,
        rule: ScopeRuleInput {
            action: RuleAction::Include,
            scheme: None,
            host_kind: HostKind::Exact,
            host: "example.com".to_owned(),
            port: None,
            path_prefix: None,
            allow_private: false,
            note: None,
        },
    }
}

#[test]
fn authorized_target_carries_scope_lease_and_respects_revocation() {
    let rules = [example_rule()];
    let dest = Destination::parse("https://example.com/resource").unwrap();
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    // Without `Scope::leased`, no lease is attached to Scope or AuthorizedTarget.
    let unleased_scope = sample_scope(&rules);
    assert!(unleased_scope.lease().is_none());
    let unleased_target = unleased_scope
        .admit(&dest)
        .unwrap()
        .authorize_addresses(&[public_ip], &[])
        .unwrap();
    assert!(unleased_target.lease().is_none());

    // With `Scope::leased`, the same lease travels to AuthorizedTarget and
    // turns stale on Authority::revoke.
    let auth = Authority::new();
    let leased_scope = sample_scope(&rules).leased(auth.grant());
    assert!(leased_scope.lease().is_some_and(Lease::is_current));

    let target = leased_scope
        .admit(&dest)
        .unwrap()
        .authorize_addresses(&[public_ip], &[])
        .unwrap();
    let target_lease = target.lease().unwrap();
    assert!(target_lease.is_current());
    assert_eq!(target_lease.run(|| 77_u32), Ok(77));

    let change = auth.revoke();
    assert!(!target_lease.is_current());
    assert_eq!(target_lease.run(|| 77_u32), Err(Revoked));

    drop(change);
    assert!(!target_lease.is_current());
    assert_eq!(target_lease.run(|| 77_u32), Err(Revoked));
}

// ---------------------------------------------------------------------------
// 8. Property-based model test over lease / change sequences
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Op {
    TakeLease,
    BeginChange,
    EndChange(usize),
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        Just(Op::TakeLease),
        Just(Op::BeginChange),
        any::<usize>().prop_map(Op::EndChange),
    ]
}

proptest! {
    #[test]
    fn prop_lease_authority_matches_model(
        ops in prop::collection::vec(op_strategy(), 1..80)
    ) {
        let auth = Authority::new();
        let mut active_changes: Vec<Change> = Vec::new();
        let mut leases: Vec<(Lease, bool)> = Vec::new();

        for op in ops {
            match op {
                Op::TakeLease => {
                    let expected_valid = active_changes.is_empty();
                    leases.push((auth.lease(), expected_valid));
                }
                Op::BeginChange => {
                    active_changes.push(auth.revoke());
                    for (_, valid) in &mut leases {
                        *valid = false;
                    }
                }
                Op::EndChange(idx) => {
                    if !active_changes.is_empty() {
                        let pos = idx % active_changes.len();
                        drop(active_changes.swap_remove(pos));
                    }
                }
            }

            for (lease, expected_valid) in &leases {
                prop_assert_eq!(lease.is_current(), *expected_valid);
                let mut ran = false;
                let res = lease.run(|| {
                    ran = true;
                    1_u8
                });
                if *expected_valid {
                    prop_assert_eq!(res, Ok(1));
                    prop_assert!(ran);
                } else {
                    prop_assert_eq!(res, Err(Revoked));
                    prop_assert!(!ran);
                }
            }
        }

        active_changes.clear();
        for (lease, expected_valid) in &leases {
            prop_assert_eq!(lease.is_current(), *expected_valid);
        }
        let fresh = auth.lease();
        prop_assert!(fresh.is_current());
        prop_assert_eq!(fresh.run(|| 9_u8), Ok(9));
    }
}

// ---------------------------------------------------------------------------
// 9. Defects found in review
// ---------------------------------------------------------------------------

struct PanickingWaker;

impl Wake for PanickingWaker {
    fn wake(self: Arc<Self>) {
        panic!("a waker that panics");
    }
}

#[test]
fn a_panicking_waker_does_not_leave_the_authority_stuck() {
    let auth = Authority::new();
    let lease = auth.lease();
    let waker = Waker::from(Arc::new(PanickingWaker));
    let mut future = Box::pin(lease.revoked());
    assert_eq!(
        future.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    );

    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(auth.revoke())));
    assert!(unwound.is_err());
    // The change ended: the old lease is gone and new ones are good.
    assert!(!lease.is_current());
    assert!(auth.lease().is_current());
}

#[test]
fn a_finished_wait_is_no_longer_registered() {
    let auth = Authority::new();
    let lease = auth.lease();
    drop(auth.revoke());
    let (_hits, waker) = test_waker();
    let mut future = Box::pin(lease.revoked());
    assert_eq!(
        future.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Ready(())
    );
    assert_eq!(auth.waiting(), 0);
}

#[test]
fn a_change_made_while_reading_leaves_the_lease_stale() {
    let auth = Authority::new();
    let (value, grant) = auth.read_under_lease(|| {
        drop(auth.revoke());
        7_u8
    });
    assert_eq!(value, 7);
    assert!(!grant.into_lease().is_current());

    let ((), undisturbed) = auth.read_under_lease(|| ());
    assert!(undisturbed.into_lease().is_current());
}

/// Every order of up to eight operations, with several changes open at once and
/// ending in either order. A lease is good exactly when it was taken with no
/// change open and none has started since.
#[test]
fn every_interleaving_of_leases_and_changes_agrees_with_the_model() {
    const LENGTH: u32 = 8;
    for sequence in 0..4_u32.pow(LENGTH) {
        let auth = Authority::new();
        let mut open = Vec::new();
        let mut leases = Vec::new();
        let mut started = 0_u32;
        for step in 0..LENGTH {
            match (sequence >> (2 * step)) & 3 {
                0 => leases.push((auth.lease(), open.is_empty(), started)),
                1 => {
                    open.push(auth.revoke());
                    started += 1;
                }
                2 => drop(open.pop()),
                _ if !open.is_empty() => drop(open.remove(0)),
                _ => {}
            }
            for (lease, born_good, started_before) in &leases {
                let expected = *born_good && *started_before == started;
                assert_eq!(lease.is_current(), expected, "sequence {sequence:#x}");
            }
        }
    }
}
