// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The record of callbacks the server has seen. It holds a bounded, in-memory
//! log so a long-running server never grows without limit; the oldest entries
//! fall off once the cap is reached. Nothing is written to disk.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use serde::Serialize;

/// Which listener saw the callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Dns,
    Http,
    Https,
}

/// One recorded callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interaction {
    pub id: u64,
    pub protocol: Protocol,
    /// Milliseconds since the Unix epoch when the callback arrived.
    pub at_unix_ms: u64,
    /// The address the callback came from.
    pub source: String,
    /// The correlation label taken from the host, when the host sat under the
    /// server's own domain. A client matches this against the token it planted.
    pub token: Option<String>,
    /// The queried name (DNS) or the raw request head (HTTP/HTTPS).
    pub detail: String,
}

/// A bounded log of callbacks, safe to share across the listener tasks.
#[derive(Debug)]
pub struct Interactions {
    inner: Mutex<Inner>,
    cap: usize,
}

#[derive(Debug)]
struct Inner {
    next_id: u64,
    log: VecDeque<Interaction>,
}

impl Interactions {
    /// A new, empty log that keeps at most `cap` entries.
    pub fn new(cap: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                next_id: 1,
                log: VecDeque::new(),
            }),
            cap: cap.max(1),
        }
    }

    /// Records a callback and returns its id.
    pub fn record(
        &self,
        protocol: Protocol,
        source: String,
        token: Option<String>,
        detail: String,
    ) -> u64 {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let id = inner.next_id;
        inner.next_id += 1;
        inner.log.push_back(Interaction {
            id,
            protocol,
            at_unix_ms: now_ms(),
            source,
            token,
            detail,
        });
        while inner.log.len() > self.cap {
            inner.log.pop_front();
        }
        id
    }

    /// Every recorded callback with an id greater than `after`, oldest first.
    pub fn since(&self, after: u64) -> Vec<Interaction> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.log.iter().filter(|i| i.id > after).cloned().collect()
    }

    /// The number of callbacks currently held.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .log
            .len()
    }

    /// Whether the log is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The correlation token of a host: the part to the left of the server's own
/// domain. `abc.oob.example` under `oob.example` yields `abc`; a host that is
/// not under the domain yields `None`.
pub fn token_of(host: &str, domain: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if host == domain {
        return None;
    }
    let suffix = format!(".{domain}");
    host.strip_suffix(&suffix)
        .filter(|left| !left.is_empty())
        .map(|left| left.to_string())
}

/// Milliseconds since the Unix epoch, saturating at zero before it.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_reads_back_in_order() {
        let log = Interactions::new(100);
        let a = log.record(
            Protocol::Dns,
            "1.1.1.1".into(),
            Some("abc".into()),
            "abc.oob".into(),
        );
        let b = log.record(Protocol::Http, "2.2.2.2".into(), None, "GET /".into());
        assert_eq!(a, 1);
        assert_eq!(b, 2);
        let all = log.since(0);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, 1);
        // Polling after the first id returns only the newer one.
        let newer = log.since(1);
        assert_eq!(newer.len(), 1);
        assert_eq!(newer[0].id, 2);
    }

    #[test]
    fn the_oldest_entries_fall_off_at_the_cap() {
        let log = Interactions::new(3);
        for _ in 0..5 {
            log.record(Protocol::Dns, "x".into(), None, "n".into());
        }
        assert_eq!(log.len(), 3);
        // Ids keep climbing; the first two are gone.
        let held = log.since(0);
        assert_eq!(held[0].id, 3);
        assert_eq!(held[2].id, 5);
    }

    #[test]
    fn token_is_the_label_left_of_the_domain() {
        assert_eq!(
            token_of("abc.oob.example", "oob.example"),
            Some("abc".into())
        );
        assert_eq!(
            token_of("A1b2.sub.oob.example", "oob.example"),
            Some("a1b2.sub".into())
        );
        assert_eq!(token_of("oob.example", "oob.example"), None);
        assert_eq!(token_of("elsewhere.test", "oob.example"), None);
        assert_eq!(
            token_of("abc.oob.example.", "oob.example"),
            Some("abc".into())
        );
    }
}
