// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use aegis_model::ProjectId;
use tokio::time::Instant;

/// Most hosts and project/host pairs remembered before idle ones are dropped.
const MAX_KEYS: usize = 1024;

/// The last request started to one host, from any project.
#[derive(Debug, Clone, Copy)]
struct HostSlot {
    started: Instant,
    per_second: f64,
}

#[derive(Debug, Default)]
struct State {
    /// When each project may next start a request to each host.
    project: HashMap<(ProjectId, String), Instant>,
    /// The last start to each host across every open project.
    host: HashMap<String, HostSlot>,
}

/// Spaces requests to each host evenly.
///
/// Two limits hold together:
/// - each project keeps its own rate to a host, so one project's slow rate
///   never delays another project's requests (SEC-1 F5); and
/// - a host never sees more than the highest rate any project configured for
///   it, however many projects send to it at once: two starts to one host are
///   at least `1 / max(rate of either)` apart.
#[derive(Debug, Default)]
pub(crate) struct RateLimiter {
    state: Mutex<State>,
}

fn gap(per_second: f64) -> Duration {
    Duration::from_secs_f64(per_second.recip())
}

impl RateLimiter {
    /// Waits until a request from `project` to `host` may start. Nothing is
    /// reserved while waiting, so a cancelled request delays nobody.
    /// `per_second` must be positive.
    pub(crate) async fn wait(&self, project: &ProjectId, host: &str, per_second: f64) {
        let key = (project.clone(), host.to_owned());
        loop {
            let free_at = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                let own = state.project.get(&key).copied();
                let shared = state
                    .host
                    .get(host)
                    .map(|s| s.started + gap(per_second.max(s.per_second)));
                match own.into_iter().chain(shared).filter(|at| *at > now).max() {
                    Some(at) => at,
                    None => {
                        if state.project.len() >= MAX_KEYS {
                            state.project.retain(|_, at| *at > now);
                        }
                        if state.host.len() >= MAX_KEYS {
                            state
                                .host
                                .retain(|_, s| s.started + gap(s.per_second) > now);
                        }
                        state.project.insert(key, now + gap(per_second));
                        state.host.insert(
                            host.to_owned(),
                            HostSlot {
                                started: now,
                                per_second,
                            },
                        );
                        return;
                    }
                }
            };
            tokio::time::sleep_until(free_at).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(n: u8) -> ProjectId {
        ProjectId::parse(&format!("123e4567-e89b-12d3-a456-4266141740{n:02}")).unwrap()
    }

    #[tokio::test]
    async fn many_projects_share_one_hosts_rate() {
        let limiter = RateLimiter::default();
        let start = Instant::now();
        // Four projects at 20 per second each, all to one host: the host sees
        // 20 per second, not 80, so eight starts take seven 50 ms gaps.
        for n in 0..8u8 {
            limiter.wait(&project(n % 4), "lab.test", 20.0).await;
        }
        assert!(
            start.elapsed() >= Duration::from_millis(340),
            "{:?}",
            start.elapsed()
        );
        // Another host is not held back by the first.
        let other = Instant::now();
        limiter.wait(&project(0), "other.test", 20.0).await;
        assert!(
            other.elapsed() < Duration::from_millis(30),
            "{:?}",
            other.elapsed()
        );
    }

    #[tokio::test]
    async fn a_slow_project_does_not_slow_a_fast_one() {
        let limiter = RateLimiter::default();
        limiter.wait(&project(1), "lab.test", 2.0).await;
        let start = Instant::now();
        for _ in 0..3 {
            limiter.wait(&project(2), "lab.test", 1000.0).await;
        }
        // Spaced at the fast project's rate (about 3 ms), not the slow one's.
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "{:?}",
            start.elapsed()
        );
        // The slow project still keeps its own 500 ms spacing.
        let slow = Instant::now();
        limiter.wait(&project(1), "lab.test", 2.0).await;
        assert!(
            slow.elapsed() >= Duration::from_millis(250),
            "{:?}",
            slow.elapsed()
        );
    }
}
