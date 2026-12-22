// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use aegis_model::{AiRoute, ProjectId, ProjectSettings, Scheme};
use aegis_net::{Policy, PolicyRead, PolicyUnavailable, RoutesRead, UpstreamRoute};
use aegis_scope::Scope;
use tokio::sync::Semaphore;

use crate::Inner;

/// Policy reads that may run on the blocking pool at once. Each takes
/// milliseconds; the bound keeps a burst of requests from filling the pool and
/// starving other blocking work. Waiting for a place is asynchronous.
pub(crate) const MAX_POLICY_READS: usize = 8;

/// One project's policy, read from storage every time it is asked. A deleted,
/// archived or unreadable project yields nothing, so nothing can be sent.
#[derive(Debug)]
pub struct ProjectPolicy {
    inner: Arc<Inner>,
    project: ProjectId,
}

impl ProjectPolicy {
    pub(crate) fn new(inner: Arc<Inner>, project: ProjectId) -> Self {
        Self { inner, project }
    }
}

impl Policy for ProjectPolicy {
    /// Runs the read on the blocking pool, so no async worker waits for storage.
    ///
    /// Revocation stays atomic because the lease is taken *inside* the blocking
    /// task, before any rule is read ([`read_now`]): a change that lands while
    /// the task waits for a place, or while it reads, leaves that lease stale,
    /// whichever finishes first. Where the read ran decides nothing.
    ///
    /// Dropping the future abandons the answer. A task already running finishes
    /// and its result is discarded; its place is returned only then, so the
    /// bound holds for cancelled callers too. Nothing else is reserved.
    ///
    /// A panic, a closed pool or a closed gate yields `PolicyUnavailable`: no
    /// answer sends nothing.
    fn current(&self) -> PolicyRead<'_> {
        let inner = self.inner.clone();
        let project = self.project.clone();
        let gate = inner.policy_reads.clone();
        Box::pin(async move { blocking_bounded(&gate, move || read_now(&inner, &project)).await })
    }

    /// The project's upstream proxies and rules (ADR-0044), kept in memory
    /// after the first read and rebuilt after every change to them. Storage
    /// that cannot be read sends nothing.
    fn routes(&self) -> RoutesRead<'_> {
        Box::pin(crate::upstream::routes(&self.inner, &self.project))
    }
}

/// The route an approved request was shown with, and whether a connection for
/// it was refused because the rules now pick another.
#[derive(Debug)]
pub(crate) struct ApprovedRoute {
    route: AiRoute,
    refused: AtomicBool,
}

impl ApprovedRoute {
    pub(crate) fn new(route: AiRoute) -> Self {
        Self {
            route,
            refused: AtomicBool::new(false),
        }
    }

    /// The request was not sent, because it would have gone another way.
    pub(crate) fn refused(&self) -> bool {
        self.refused.load(Ordering::SeqCst)
    }
}

/// A project's policy for one approved request: the same scope, limits and
/// rules, and no other route than the one its card showed.
#[derive(Debug)]
pub(crate) struct ApprovedPolicy {
    pub(crate) policy: ProjectPolicy,
    pub(crate) scheme: Scheme,
    pub(crate) approved: Arc<ApprovedRoute>,
}

impl Policy for ApprovedPolicy {
    fn current(&self) -> PolicyRead<'_> {
        self.policy.current()
    }

    fn routes(&self) -> RoutesRead<'_> {
        self.policy.routes()
    }

    fn accepts_route(&self, picked: Option<&UpstreamRoute>) -> bool {
        let same = crate::upstream::shown_route(picked, self.scheme) == self.approved.route;
        if !same {
            self.approved.refused.store(true, Ordering::SeqCst);
        }
        same
    }
}

/// The read itself, on whichever thread calls it. Takes the grant first, then
/// reads (`Authority::read_under_lease`).
fn read_now(
    inner: &Inner,
    project: &ProjectId,
) -> Result<(Scope, ProjectSettings), PolicyUnavailable> {
    let authority = inner.authority(project);
    let (read, grant) = authority.read_under_lease(|| {
        let db = inner.db(project).map_err(|_| PolicyUnavailable)?;
        let scope = inner.scope(&db).map_err(|_| PolicyUnavailable)?;
        let settings = db.settings().map_err(|_| PolicyUnavailable)?;
        Ok((scope, settings))
    });
    let (scope, settings) = read?;
    Ok((scope.leased(grant), settings))
}

/// Runs `work` on the blocking pool once `gate` has a place for it. The place
/// travels into the task and is returned when the task ends, not when the
/// caller gives up.
async fn blocking_bounded<T, F>(gate: &Arc<Semaphore>, work: F) -> Result<T, PolicyUnavailable>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, PolicyUnavailable> + Send + 'static,
{
    let place = gate
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| PolicyUnavailable)?;
    tokio::task::spawn_blocking(move || {
        let _place = place;
        work()
    })
    .await
    .map_err(|_| PolicyUnavailable)?
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };

    use tokio::sync::Notify;

    use super::*;
    use crate::Aegis;

    /// An engine with one project, and its policy.
    fn engine() -> (tempfile::TempDir, Aegis, ProjectPolicy) {
        let dir = tempfile::tempdir().unwrap();
        let aegis = Aegis::open(dir.path());
        let id = aegis.create_project("A").unwrap().id;
        let policy = aegis.policy(&id).unwrap();
        (dir, aegis, policy)
    }

    /// `ProjectPolicy` must use the engine's one shared gate, not a gate of its own:
    /// with every place taken it waits, and when a place is returned it answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn project_policy_waits_on_the_engines_shared_gate() {
        let (_dir, _aegis, policy) = engine();
        let gate = policy.inner.policy_reads.clone();
        let held = gate
            .clone()
            .acquire_many_owned(u32::try_from(MAX_POLICY_READS).unwrap())
            .await
            .unwrap();

        let mut read = policy.current();
        let early = tokio::time::timeout(Duration::from_millis(100), &mut read).await;
        assert!(early.is_err(), "answered although every place was taken");

        drop(held);
        let answer = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("no answer once a place was free");
        assert!(answer.is_ok());
        assert_eq!(gate.available_permits(), MAX_POLICY_READS);
    }

    /// A closed gate means no answer from the real policy, so nothing is sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn project_policy_with_a_closed_gate_answers_nothing() {
        let (_dir, _aegis, policy) = engine();
        policy.inner.policy_reads.close();
        assert!(policy.current().await.is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn never_more_than_the_gate_allows_run_at_once() {
        let gate = Arc::new(Semaphore::new(3));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let tasks: Vec<_> = (0..12)
            .map(|i| {
                let gate = Arc::clone(&gate);
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                tokio::spawn(async move {
                    blocking_bounded(&gate, move || {
                        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        active.fetch_sub(1, Ordering::SeqCst);
                        Ok(i)
                    })
                    .await
                })
            })
            .collect();

        for (i, task) in tasks.into_iter().enumerate() {
            assert_eq!(task.await.unwrap(), Ok(i));
        }
        let max = peak.load(Ordering::SeqCst);
        assert!(max <= 3, "peak concurrency was {max}");
        assert!(max >= 2, "peak concurrency was {max}");
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(gate.available_permits(), 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_cancelled_caller_keeps_its_place_until_the_task_ends() {
        let gate = Arc::new(Semaphore::new(1));
        let started = Arc::new(Notify::new());
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let handle = {
            let gate = Arc::clone(&gate);
            let started = Arc::clone(&started);
            tokio::spawn(async move {
                blocking_bounded(&gate, move || {
                    started.notify_one();
                    let _ = release_rx.recv();
                    Ok(())
                })
                .await
            })
        };

        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("blocking task never started");

        handle.abort();
        let _ = handle.await;
        assert_eq!(gate.available_permits(), 0);

        let _ = release_tx.send(());

        tokio::time::timeout(Duration::from_secs(2), async {
            while gate.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("permit was not returned after the task ended");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::panic)]
    async fn a_panic_is_no_answer() {
        let gate = Arc::new(Semaphore::new(1));
        let result: Result<(), PolicyUnavailable> =
            blocking_bounded(&gate, || panic!("boom")).await;
        assert_eq!(result, Err(PolicyUnavailable));
        assert_eq!(gate.available_permits(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_closed_gate_is_no_answer() {
        let gate = Arc::new(Semaphore::new(1));
        gate.close();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        let result = blocking_bounded(&gate, move || {
            flag.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await;
        assert_eq!(result, Err(PolicyUnavailable));
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn waiting_for_a_place_does_not_block_the_runtime() {
        let gate = Arc::new(Semaphore::new(1));
        let started = Arc::new(Notify::new());
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let first = {
            let gate = Arc::clone(&gate);
            let started = Arc::clone(&started);
            tokio::spawn(async move {
                blocking_bounded(&gate, move || {
                    started.notify_one();
                    let _ = release_rx.recv();
                    Ok(1)
                })
                .await
            })
        };

        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("first task never started");

        let second = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { blocking_bounded(&gate, || Ok(2)).await })
        };

        tokio::task::yield_now().await;
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::time::sleep(Duration::from_millis(10)),
        )
        .await
        .expect("runtime was blocked while second call waited for a place");
        assert!(!second.is_finished());

        let _ = release_tx.send(());
        assert_eq!(first.await.unwrap(), Ok(1));
        assert_eq!(second.await.unwrap(), Ok(2));
    }
}
