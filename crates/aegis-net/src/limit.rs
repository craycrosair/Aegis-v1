// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use aegis_model::ProjectId;
use tokio::time::Instant;

/// Spaces requests to each host evenly per project (SEC-1 F5).
#[derive(Debug, Default)]
pub(crate) struct RateLimiter {
    next: Mutex<HashMap<(ProjectId, String), Instant>>,
}

impl RateLimiter {
    /// Waits until a request from `project` to `host` may start. Nothing is
    /// reserved while waiting, so a cancelled request delays nobody.
    /// `per_second` must be positive.
    pub(crate) async fn wait(&self, project: &ProjectId, host: &str, per_second: f64) {
        let key = (project.clone(), host.to_owned());
        loop {
            let free_at = {
                let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                match next.get(&key) {
                    Some(&at) if at > now => at,
                    _ => {
                        if next.len() >= 1024 {
                            next.retain(|_, at| *at > now);
                        }
                        next.insert(key, now + Duration::from_secs_f64(per_second.recip()));
                        return;
                    }
                }
            };
            tokio::time::sleep_until(free_at).await;
        }
    }
}
