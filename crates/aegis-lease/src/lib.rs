// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Revocable permission (SEC-1). Everything an authorisation allows is done
//! inside [`Lease::run`], and every change of permissions goes through
//! [`Authority::revoke`], so the two can never interleave.
//!
//! # Who may create permission
//!
//! Only the engine (`aegis-core`). Rust has no friend crates, so the boundary is
//! reachability: this is the only crate that can create an [`Authority`] or a
//! [`Grant`], and a crate can name it only if its own manifest lists it.
//! `scripts/check-boundaries.py` allows that to `aegis-core` and `aegis-scope`
//! (and, for tests only, `aegis-net`), reading Cargo's metadata, not source text.
//! `aegis-scope` re-exports the opaque [`Lease`] and nothing that can make one,
//! and its `Scope::leased` takes a [`Grant`], so a lease cloned out of one scope
//! cannot be attached to rules it was not taken for. `scripts/test-forgery.sh`
//! shows that a crate outside the allowed set fails to compile when it tries.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError, RwLock},
    task::{Context, Poll, Waker},
};

#[derive(Debug, Default)]
struct State {
    /// Moves whenever a change starts.
    epoch: u64,
    /// Changes being written right now.
    changing: u32,
}

#[derive(Debug, Default)]
struct Waiters {
    next: u64,
    wakers: HashMap<u64, Waker>,
}

#[derive(Debug, Default)]
struct Shared {
    state: RwLock<State>,
    waiters: Mutex<Waiters>,
}

impl Shared {
    fn waiters(&self) -> std::sync::MutexGuard<'_, Waiters> {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The source of one project's permissions. Clones share it.
#[derive(Debug, Clone, Default)]
pub struct Authority(Arc<Shared>);

impl Authority {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Permission as it stands now. Take it **before** reading the rules it is
    /// for, so that a change made while reading leaves it stale. A lease taken
    /// while a change is being written is stale from the start.
    #[must_use]
    pub fn lease(&self) -> Lease {
        let state = self.0.state.read().unwrap_or_else(PoisonError::into_inner);
        Lease {
            shared: self.0.clone(),
            epoch: (state.changing == 0).then_some(state.epoch),
        }
    }

    /// A [`Lease`] that can be attached to rules, taken as `lease` is.
    pub fn grant(&self) -> Grant {
        Grant(self.lease())
    }

    /// Reads whatever the permission is for, under a grant taken first: the
    /// order that makes a change during the reading leave the lease stale.
    pub fn read_under_lease<T>(&self, read: impl FnOnce() -> T) -> (T, Grant) {
        let grant = self.grant();
        (read(), grant)
    }

    /// Withdraws every lease. Call before changing permissions and keep the
    /// result alive until the change is stored. Returns only when no operation
    /// under an earlier lease is still running.
    pub fn revoke(&self) -> Change {
        {
            let mut state = self.0.state.write().unwrap_or_else(PoisonError::into_inner);
            state.epoch += 1;
            state.changing += 1;
        }
        // Made before waking anyone, so that a panic there still ends it.
        let change = Change(self.0.clone());
        let woken = std::mem::take(&mut self.0.waiters().wakers);
        woken.into_values().for_each(Waker::wake);
        change
    }

    /// How many tasks are waiting to hear of a revocation.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.0.waiters().wakers.len()
    }
}

/// A change of permissions in progress. No new lease is good until it ends.
#[must_use = "dropping it at once ends the change before it is written"]
#[derive(Debug)]
pub struct Change(Arc<Shared>);

impl Drop for Change {
    fn drop(&mut self) {
        // Leases taken meanwhile are stale for good, so the epoch need not move.
        let mut state = self.0.state.write().unwrap_or_else(PoisonError::into_inner);
        state.changing -= 1;
    }
}

/// A lease together with the right to attach it to rules. Only an [`Authority`]
/// makes one, and it cannot be cloned or made from a [`Lease`], so rules cannot
/// borrow the permission another scope was granted.
#[must_use = "a grant only matters once attached to the rules it was read with"]
#[derive(Debug)]
pub struct Grant(Lease);

impl Grant {
    /// The permission it stands for.
    pub fn into_lease(self) -> Lease {
        self.0
    }
}

/// The lease has been withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the scope changed, so this authorisation is no longer valid")]
pub struct Revoked;

/// Permission that holds until the next change.
#[derive(Debug, Clone)]
pub struct Lease {
    shared: Arc<Shared>,
    epoch: Option<u64>,
}

impl Lease {
    /// Runs `operation` if the lease is still good, holding off any revocation
    /// until it returns. It must be quick, must not block and must not call
    /// back into this authority: use it for one non-blocking step.
    pub fn run<T>(&self, operation: impl FnOnce() -> T) -> Result<T, Revoked> {
        let state = self
            .shared
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if self.epoch != Some(state.epoch) {
            return Err(Revoked);
        }
        Ok(operation())
    }

    /// For deciding whether to carry on. To *act* on the permission use
    /// [`Lease::run`]: this answer can be out of date as soon as it is given.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.run(|| ()).is_ok()
    }

    /// Completes when the lease is withdrawn.
    #[must_use]
    pub fn revoked(&self) -> Withdrawn {
        Withdrawn {
            lease: self.clone(),
            slot: None,
        }
    }
}

/// Future returned by [`Lease::revoked`].
#[derive(Debug)]
pub struct Withdrawn {
    lease: Lease,
    slot: Option<u64>,
}

impl Future for Withdrawn {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        // Register first, then look: a revocation between the two wakes us.
        let slot = {
            let mut waiters = self.lease.shared.waiters();
            let slot = self.slot.unwrap_or_else(|| {
                waiters.next += 1;
                waiters.next
            });
            waiters.wakers.insert(slot, context.waker().clone());
            slot
        };
        self.slot = Some(slot);
        if self.lease.is_current() {
            Poll::Pending
        } else {
            self.lease.shared.waiters().wakers.remove(&slot);
            Poll::Ready(())
        }
    }
}

impl Drop for Withdrawn {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            self.lease.shared.waiters().wakers.remove(&slot);
        }
    }
}
