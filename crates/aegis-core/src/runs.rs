// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The running jobs of each tool, one per project: what Stop acts on, and
//! what the window asks when it wants to know whether a job is running.
//!
//! A new run replaces the old one of the same tool and tells it to stop. The
//! old one may take a while to end, and must then leave the new one's stop
//! handle and progress alone: each run removes only its own entry (E-15).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use aegis_model::ProjectId;
use aegis_net::CancellationToken;

/// Numbers runs across every tool.
static NEXT_RUN: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct Entry<T> {
    run: u64,
    cancel: CancellationToken,
    state: T,
}

type Entries<T> = Mutex<HashMap<ProjectId, Entry<T>>>;

/// One tool's running jobs. `T` is what the tool keeps for the window to read
/// while it runs, such as progress; `()` when it keeps nothing.
#[derive(Debug)]
pub(crate) struct Runs<T = ()> {
    entries: Arc<Entries<T>>,
}

impl<T> Default for Runs<T> {
    fn default() -> Self {
        Self {
            entries: Arc::default(),
        }
    }
}

impl<T> Runs<T> {
    /// Starts a run for `id`, stopping the one it replaces. Dropping the
    /// returned [`Run`] ends it, whichever way the job is left.
    pub(crate) fn begin(&self, id: &ProjectId, state: T) -> Run<T> {
        let run = NEXT_RUN.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        let entry = Entry {
            run,
            cancel: cancel.clone(),
            state,
        };
        let old = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), entry);
        if let Some(old) = old {
            old.cancel.cancel();
        }
        Run {
            entries: self.entries.clone(),
            id: id.clone(),
            run,
            cancel,
        }
    }

    /// Tells the project's current run to stop, if there is one.
    pub(crate) fn cancel(&self, id: &ProjectId) {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
        {
            entry.cancel.cancel();
        }
    }

    /// Tells every run to stop and returns how many there were.
    pub(crate) fn cancel_all(&self) -> usize {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in entries.values() {
            entry.cancel.cancel();
        }
        let stopped = entries.len();
        entries.clear();
        stopped
    }

    /// Whether the project has a run that has not ended. One that was told to
    /// stop counts until it has.
    pub(crate) fn active(&self, id: &ProjectId) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(id)
    }

    /// Reads what the project's current run keeps, or `None` with no run.
    pub(crate) fn read<R>(&self, id: &ProjectId, read: impl FnOnce(&T) -> R) -> Option<R> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .map(|entry| read(&entry.state))
    }
}

/// One running job.
#[derive(Debug)]
pub(crate) struct Run<T = ()> {
    entries: Arc<Entries<T>>,
    id: ProjectId,
    run: u64,
    cancel: CancellationToken,
}

impl<T> Run<T> {
    /// The handle Stop cancels.
    pub(crate) const fn cancel(&self) -> &CancellationToken {
        &self.cancel
    }

    /// Changes what this run keeps for the window. Nothing happens once a
    /// newer run has replaced it.
    pub(crate) fn update(&self, change: impl FnOnce(&mut T)) {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&self.id)
            && entry.run == self.run
        {
            change(&mut entry.state);
        }
    }
}

impl<T> Drop for Run<T> {
    fn drop(&mut self) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries
            .get(&self.id)
            .is_some_and(|entry| entry.run == self.run)
        {
            entries.remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> ProjectId {
        ProjectId::parse("00000000-0000-4000-8000-000000000001").unwrap()
    }

    /// E-15: the run that was replaced ends after the new one began. Stop
    /// must still reach the new one, and its progress must still be there.
    #[test]
    fn a_replaced_run_leaves_the_newer_one_alone() {
        let runs: Runs<u32> = Runs::default();
        let old = runs.begin(&id(), 1);
        let new = runs.begin(&id(), 2);
        assert!(old.cancel().is_cancelled());
        assert!(!new.cancel().is_cancelled());
        old.update(|n| *n = 99);
        drop(old);
        assert!(runs.active(&id()));
        assert_eq!(runs.read(&id(), |n| *n), Some(2));
        new.update(|n| *n += 1);
        assert_eq!(runs.read(&id(), |n| *n), Some(3));
        runs.cancel(&id());
        assert!(new.cancel().is_cancelled());
        assert!(runs.active(&id()), "it counts until it has ended");
        drop(new);
        assert!(!runs.active(&id()));
        assert_eq!(runs.read(&id(), |n| *n), None);
    }

    #[test]
    fn stopping_everything_reaches_every_project() {
        let runs: Runs = Runs::default();
        let one = runs.begin(&id(), ());
        let other = ProjectId::parse("00000000-0000-4000-8000-000000000002").unwrap();
        let two = runs.begin(&other, ());
        assert_eq!(runs.cancel_all(), 2);
        assert!(one.cancel().is_cancelled() && two.cancel().is_cancelled());
        assert!(!runs.active(&id()) && !runs.active(&other));
    }
}
