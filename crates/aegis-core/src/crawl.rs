// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The crawl: a bounded, in-scope breadth-first walk of a site. It fetches a
//! seed set of pages, follows the same-origin links each one holds, and keeps
//! going until it runs out of links or hits the page cap. Every fetch goes
//! through the scope gate and is recorded, so the site map fills as it walks,
//! and the passive checks run on each response, so a crawl also surfaces
//! issues. It never sends anything but idempotent GETs.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};

use aegis_http::decode_content;
use aegis_model::{CrawlProgress, CrawlReport, ErrorCode, ProjectId, Scheme};
use aegis_net::CancellationToken;
use aegis_proxy::repeater::{RepeaterError, RepeaterProtocol, RepeaterRequest};
use aegis_proxy::{
    CrawlLink, Origin, PassiveObserved, crawl_links, crawl_request, crawl_resolve, passive_scan,
};
use aegis_store::NewFinding;

use crate::capture::{StoreRecorder, header};
use crate::live::blocking;
use crate::session::SessionTool;
use crate::{Aegis, Result, error, from_store};

/// Most pages one crawl fetches, so a large site stays bounded.
const MAX_CRAWL_PAGES: usize = 300;

/// Most link hops from a seed the crawl follows.
const MAX_CRAWL_DEPTH: u32 = 10;

/// Most links one page contributes, so a link farm cannot flood the queue.
const MAX_LINKS_PER_PAGE: usize = 200;

/// Largest response body the crawl decodes before reading it.
const DECODE_LIMIT: usize = 8 * 1024 * 1024;

/// Numbers crawl runs, so a run clears only its own state.
static CRAWL_RUNS: AtomicU64 = AtomicU64::new(1);

/// A running crawl's cancel handle and progress, cleared on every way out of
/// the crawl, an error included. A crawl that a newer one replaced leaves the
/// newer one's alone.
struct CrawlRun {
    inner: Arc<crate::Inner>,
    id: ProjectId,
    run: u64,
}

impl Drop for CrawlRun {
    fn drop(&mut self) {
        let mut progress = self
            .inner
            .crawl_progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if progress
            .get(&self.id)
            .is_some_and(|(run, _)| *run == self.run)
        {
            progress.remove(&self.id);
            self.inner
                .crawl_cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.id);
        }
    }
}

/// The address a crawl link names, for the progress line.
fn link_url(link: &CrawlLink) -> String {
    let host = if link.host.contains(':') && !link.host.starts_with('[') {
        format!("[{}]", link.host)
    } else {
        link.host.clone()
    };
    format!(
        "{}://{host}:{}{}",
        link.scheme.as_str(),
        link.port,
        link.path
    )
}

/// Splits a raw HTTP message into its head (through the blank line) and body.
fn split_message(msg: &[u8]) -> (&[u8], &[u8]) {
    let at = msg
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| msg.windows(2).position(|w| w == b"\n\n").map(|i| i + 2));
    match at {
        Some(at) => msg.split_at(at),
        None => (msg, &[]),
    }
}

/// Whether a response head declares an HTML content type worth parsing for
/// links.
fn is_html(head: &[u8]) -> bool {
    header(head, "content-type")
        .map(|v| {
            let v = String::from_utf8_lossy(&v).to_ascii_lowercase();
            v.contains("text/html") || v.contains("application/xhtml")
        })
        .unwrap_or(false)
}

/// Turns a user-supplied seed string into a link, defaulting to HTTPS when the
/// seed carries no scheme.
fn seed_link(raw: &str) -> Option<CrawlLink> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let base = CrawlLink {
        scheme: Scheme::Https,
        host: String::new(),
        port: 443,
        path: "/".to_string(),
    };
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        crawl_resolve(&base, raw)
    } else {
        crawl_resolve(&base, &format!("https://{raw}"))
    }
    .filter(|link| !link.host.is_empty())
}

impl Aegis {
    /// Crawls from the given seed URLs, or from the in-scope endpoints already
    /// in history when none is given, fetching same-origin links up to the
    /// page and depth caps. Records every page and reports what the passive
    /// checks found.
    pub async fn crawl_run(
        &self,
        id: &ProjectId,
        seeds: Vec<String>,
        max_pages: u32,
        max_depth: u32,
    ) -> Result<CrawlReport> {
        let result = self.crawl_run_inner(id, seeds, max_pages, max_depth).await;
        self.audited("crawl_run", Some(id), result)
    }

    async fn crawl_run_inner(
        &self,
        id: &ProjectId,
        seeds: Vec<String>,
        max_pages: u32,
        max_depth: u32,
    ) -> Result<CrawlReport> {
        let max_pages = (max_pages as usize).clamp(1, MAX_CRAWL_PAGES);
        let max_depth = max_depth.min(MAX_CRAWL_DEPTH);

        let mut queue: VecDeque<(CrawlLink, u32)> = VecDeque::new();
        let mut seen: HashSet<String> = HashSet::new();

        // Explicit seeds first.
        for raw in &seeds {
            if let Some(link) = seed_link(raw)
                && seen.insert(link.key())
            {
                queue.push_back((link, 0));
            }
        }

        // When the caller named no seeds, start from the in-scope GET endpoints
        // already in the site map, so the crawl extends what the user browsed.
        if queue.is_empty() {
            let roots = {
                let this = self.clone();
                let owned = id.clone();
                blocking(move || {
                    let db = this.db(&owned)?;
                    let (entries, _) = db.site_map().map_err(from_store)?;
                    let mut roots = Vec::new();
                    for e in entries {
                        if e.in_scope && e.method.eq_ignore_ascii_case("GET") {
                            roots.push(CrawlLink {
                                scheme: e.scheme,
                                host: e.host,
                                port: e.port,
                                path: if e.path.is_empty() {
                                    "/".to_string()
                                } else {
                                    e.path
                                },
                            });
                        }
                    }
                    Ok(roots)
                })
                .await?
            };
            for link in roots {
                if seen.insert(link.key()) {
                    queue.push_back((link, 0));
                }
            }
        }

        let inner = self.inner()?.clone();
        let _ = inner
            .egress
            .as_ref()
            .map_err(|reason| error(ErrorCode::Network, reason))?;
        let db = self.db(id)?;
        let recorder = StoreRecorder::new(db.clone(), inner.record_slots.clone());

        let cancel = CancellationToken::new();
        let run = CRAWL_RUNS.fetch_add(1, Ordering::Relaxed);
        {
            let mut progress = inner
                .crawl_progress
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut map = inner
                .crawl_cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(old) = map.insert(id.clone(), cancel.clone()) {
                old.cancel();
            }
            progress.insert(
                id.clone(),
                (
                    run,
                    CrawlProgress {
                        pages_fetched: 0,
                        max_pages: u32::try_from(max_pages).unwrap_or(u32::MAX),
                        failed: 0,
                        links_found: 0,
                        queued: u32::try_from(queue.len()).unwrap_or(u32::MAX),
                        current: String::new(),
                    },
                ),
            );
        }
        let _run = CrawlRun {
            inner: inner.clone(),
            id: id.clone(),
            run,
        };
        let update = |change: &dyn Fn(&mut CrawlProgress)| {
            if let Some((r, p)) = inner
                .crawl_progress
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(id)
                && *r == run
            {
                change(p);
            }
        };

        let mut pages_fetched: u32 = 0;
        let mut links_found: u32 = 0;
        let mut truncated = false;
        let mut findings: Vec<NewFinding> = Vec::new();
        let mut exchange_ids: Vec<i64> = Vec::new();

        while let Some((link, depth)) = queue.pop_front() {
            if cancel.is_cancelled() {
                break;
            }
            if pages_fetched as usize >= max_pages {
                truncated = !queue.is_empty();
                break;
            }

            let url = link_url(&link);
            let waiting = u32::try_from(queue.len()).unwrap_or(u32::MAX);
            update(&|p| {
                p.current.clone_from(&url);
                p.queued = waiting;
            });
            let request_bytes = crawl_request(&link);
            let req = RepeaterRequest {
                scheme: link.scheme,
                host: link.host.clone(),
                port: link.port,
                protocol: RepeaterProtocol::Http1,
                request: request_bytes.clone(),
                update_length: true,
                note: Some(format!("Crawl {}", link.path)),
            };
            let got = match self
                .send_with_session(
                    id,
                    Origin::Crawler,
                    SessionTool::Crawler,
                    &recorder,
                    req,
                    &cancel,
                )
                .await
            {
                Ok(sent) => sent,
                Err(RepeaterError::Cancelled) => break,
                // A single refused or failed fetch should not end the crawl.
                Err(_) => {
                    update(&|p| p.failed = p.failed.saturating_add(1));
                    continue;
                }
            };
            pages_fetched += 1;
            exchange_ids.push(got.exchange_id);
            update(&|p| p.pages_fetched = pages_fetched);

            let Ok(response) = got.response else {
                continue;
            };
            let (resp_head, raw_body) = split_message(&response.text);
            let coding = header(resp_head, "content-encoding");
            let decoded = decode_content(coding.as_deref(), raw_body, DECODE_LIMIT)
                .ok()
                .flatten();
            let body = decoded.as_deref().unwrap_or(raw_body);
            let (req_head, _) = split_message(&request_bytes);

            let observed = PassiveObserved {
                https: link.scheme == Scheme::Https,
                host: &link.host,
                path: &link.path,
                status: Some(response.status),
                request_head: req_head,
                response_head: resp_head,
                response_body: body,
            };
            for f in passive_scan(&observed) {
                findings.push(NewFinding {
                    kind: f.kind.to_string(),
                    severity: f.severity,
                    confidence: f.confidence,
                    title: f.title,
                    detail: f.detail,
                    remediation: f.remediation,
                    scheme: Some(link.scheme),
                    host: link.host.clone(),
                    port: Some(link.port),
                    path: link.path.clone(),
                    point: f.point,
                    exchange_id: Some(got.exchange_id),
                    evidence: f.evidence.as_deref().map(crate::oob::visible),
                    evidence_exchange_id: None,
                });
            }

            if depth < max_depth && is_html(resp_head) {
                for next in crawl_links(&link, body, MAX_LINKS_PER_PAGE) {
                    if seen.insert(next.key()) {
                        links_found += 1;
                        queue.push_back((next, depth + 1));
                    }
                }
                let waiting = u32::try_from(queue.len()).unwrap_or(u32::MAX);
                update(&|p| {
                    p.links_found = links_found;
                    p.queued = waiting;
                });
            }
        }

        let findings = blocking(move || {
            db.scan_upsert(&findings).map_err(from_store)?;
            db.scan_findings().map_err(from_store)
        })
        .await?;

        Ok(CrawlReport {
            pages_fetched,
            links_found,
            truncated,
            findings,
            exchange_ids,
        })
    }

    /// How far this project's running crawl has got, or `None` when none is
    /// running. The window asks while a crawl runs; the engine sends nothing
    /// on its own.
    #[must_use]
    pub fn crawl_progress(&self, id: &ProjectId) -> Option<CrawlProgress> {
        let inner = self.inner().ok()?;
        inner
            .crawl_progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .map(|(_, p)| p.clone())
    }

    /// Cancels this project's running crawl, if any. What was already fetched
    /// stays in history and the site map.
    pub fn crawl_cancel(&self, id: &ProjectId) {
        if let Ok(inner) = self.inner()
            && let Some(token) = inner
                .crawl_cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(id)
        {
            token.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progress() -> CrawlProgress {
        CrawlProgress {
            pages_fetched: 0,
            max_pages: 10,
            failed: 0,
            links_found: 0,
            queued: 1,
            current: String::new(),
        }
    }

    /// Every way out of a crawl, an error included, takes its progress and
    /// cancel handle away; a crawl a newer one replaced leaves the newer
    /// one's in place.
    #[test]
    fn a_crawl_that_ends_any_way_leaves_only_a_newer_crawls_state() {
        let dir = tempfile::tempdir().unwrap();
        let aegis = Aegis::open_with(
            dir.path(),
            Arc::new(aegis_ca::MemoryKeyring::default()),
            Err("no network in this test".to_owned()),
        );
        let id = aegis.create_project("p").unwrap().id;
        let inner = aegis.inner().unwrap().clone();
        {
            inner
                .crawl_cancels
                .lock()
                .unwrap()
                .insert(id.clone(), CancellationToken::new());
            inner
                .crawl_progress
                .lock()
                .unwrap()
                .insert(id.clone(), (7, progress()));
            let _run = CrawlRun {
                inner: inner.clone(),
                id: id.clone(),
                run: 7,
            };
            assert_eq!(aegis.crawl_progress(&id), Some(progress()));
            // Leaving this block stands for any return, an early error too.
        }
        assert_eq!(aegis.crawl_progress(&id), None);
        assert!(!inner.crawl_cancels.lock().unwrap().contains_key(&id));

        // Run 8 replaced run 7: run 7 ending leaves run 8's state alone.
        inner
            .crawl_cancels
            .lock()
            .unwrap()
            .insert(id.clone(), CancellationToken::new());
        inner
            .crawl_progress
            .lock()
            .unwrap()
            .insert(id.clone(), (8, progress()));
        drop(CrawlRun {
            inner: inner.clone(),
            id: id.clone(),
            run: 7,
        });
        assert!(aegis.crawl_progress(&id).is_some());
        assert!(inner.crawl_cancels.lock().unwrap().contains_key(&id));
    }
}
