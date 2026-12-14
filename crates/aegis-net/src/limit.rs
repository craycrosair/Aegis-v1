// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

/// Spaces requests to each host evenly.
#[derive(Debug, Default)]
pub(crate) struct RateLimiter {
    next: Mutex<HashMap<String, Instant>>,
}

impl RateLimiter {
    /// Waits until a request to `host` may start. Nothing is reserved while
    /// waiting, so a cancelled request delays nobody. `per_second` must be
    /// positive.
    pub(crate) async fn wait(&self, host: &str, per_second: f64) {
        loop {
            let free_at = {
                let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                match next.get(host) {
                    Some(&at) if at > now => at,
                    _ => {
                        if next.len() >= 1024 {
                            next.retain(|_, at| *at > now);
                        }
                        next.insert(
                            host.to_owned(),
                            now + Duration::from_secs_f64(per_second.recip()),
                        );
                        return;
                    }
                }
            };
            tokio::time::sleep_until(free_at).await;
        }
    }
}
