// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The passive scanner: it reads exchanges already in history and records the
//! issues their responses reveal. It sends nothing, so it needs no scope gate;
//! the active scanner, which does send, lives elsewhere.

use aegis_http::decode_content;
use aegis_model::{ProjectId, ScanIssue, Scheme};
use aegis_proxy::{PassiveObserved, passive_scan};
use aegis_store::{HistoryFilter, NewFinding};

use crate::capture::header;
use crate::live::blocking;
use crate::{Aegis, Result, from_store};

/// Most exchanges one passive scan reads, so scanning a large history stays
/// bounded. Older exchanges beyond this are left for a narrower scan.
pub(crate) const MAX_SCAN_EXCHANGES: usize = 20_000;

/// Largest response body the scanner decodes before reading it.
const DECODE_LIMIT: usize = 8 * 1024 * 1024;

impl Aegis {
    /// Scans the given exchanges, or all of history when none is named, and
    /// records what it finds. Returns every finding the project now holds.
    pub async fn scan_passive(
        &self,
        id: &ProjectId,
        exchange_ids: Option<Vec<i64>>,
    ) -> Result<Vec<ScanIssue>> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            let db = this.db(&owned)?;

            let ids = match exchange_ids {
                Some(mut v) => {
                    v.sort_unstable();
                    v.dedup();
                    v
                }
                None => {
                    let mut ids = Vec::new();
                    let mut cursor = None;
                    loop {
                        let page = db
                            .history(&HistoryFilter::default(), cursor, 500)
                            .map_err(from_store)?;
                        for entry in &page.entries {
                            ids.push(entry.id);
                        }
                        match page.next {
                            Some(next) if ids.len() < MAX_SCAN_EXCHANGES => cursor = Some(next),
                            _ => break,
                        }
                    }
                    ids.truncate(MAX_SCAN_EXCHANGES);
                    ids
                }
            };

            let mut findings = Vec::new();
            for ex in ids {
                let detail = match db.exchange_detail(ex) {
                    Ok(d) => d,
                    Err(aegis_store::StoreError::NotFound) => continue,
                    Err(e) => return Err(from_store(e)),
                };
                let Some(response_head) = detail.response_head else {
                    continue;
                };
                let entry = detail.entry;
                let raw = detail.response_body.map(|b| b.data).unwrap_or_default();
                let coding = header(&response_head, "content-encoding");
                let decoded = decode_content(coding.as_deref(), &raw, DECODE_LIMIT)
                    .ok()
                    .flatten();
                let body = decoded.as_deref().unwrap_or(&raw);
                let observed = PassiveObserved {
                    https: entry.scheme == Scheme::Https,
                    host: &entry.host,
                    path: &entry.path,
                    status: entry.status,
                    request_head: &detail.request_head,
                    response_head: &response_head,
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
                        host: entry.host.clone(),
                        path: entry.path.clone(),
                        exchange_id: Some(ex),
                        evidence: f.evidence,
                    });
                }
            }
            db.scan_upsert(&findings).map_err(from_store)?;
            db.scan_findings().map_err(from_store)
        })
        .await;
        self.audited("scan_passive", Some(id), result)
    }

    /// Every finding the project holds, worst first.
    pub async fn scan_findings(&self, id: &ProjectId) -> Result<Vec<ScanIssue>> {
        let this = self.clone();
        let owned = id.clone();
        blocking(move || this.db(&owned)?.scan_findings().map_err(from_store)).await
    }

    /// Removes every finding.
    pub async fn scan_clear(&self, id: &ProjectId) -> Result<()> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || this.db(&owned)?.scan_clear().map_err(from_store)).await;
        self.audited("scan_clear", Some(id), result)
    }
}
