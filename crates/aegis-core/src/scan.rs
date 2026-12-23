// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The passive scanner: it reads exchanges already in history and records the
//! issues their responses reveal. It sends nothing, so it needs no scope gate;
//! the active scanner, which does send, lives elsewhere.

use aegis_http::decode_content;
use aegis_model::{
    ActiveScanProgress, ActiveScanReport, ErrorCode, ProjectId, ScanError, ScanInsertionPoints,
    ScanIssue, ScanIssueType, ScanOccurrence, ScanPointKind, ScanTier, Scheme,
};
use aegis_proxy::repeater::{RepeaterError, RepeaterProtocol, RepeaterRequest};
use aegis_proxy::{
    ActiveCheck, ActiveProbe, PassiveFinding, PassiveObserved, active_detect_against,
    active_probes_at, insertion_points_for, oob_values, passive_scan, passive_scan_probe,
};
use aegis_store::{HistoryFilter, NewFinding, RetestOutcome, ScanPlace};

use crate::capture::{StoreRecorder, header};
use crate::live::{blocking, recorded_protocol, request_text};
use crate::oob::visible;
use crate::retest::{self, Answer, Retests};
use crate::session::SessionTool;
use crate::{Aegis, Result, error, from_store};

/// Most exchanges one passive scan reads, so scanning a large history stays
/// bounded. Older exchanges beyond this are left for a narrower scan.
pub(crate) const MAX_SCAN_EXCHANGES: usize = 20_000;

/// Largest response body the scanner decodes before reading it.
const DECODE_LIMIT: usize = 8 * 1024 * 1024;

/// Most exchanges one active scan takes probes from, so it stays bounded.
const MAX_ACTIVE_EXCHANGES: usize = 500;

/// Most requests one active scan sends in a single run. The rest wait for a
/// narrower selection.
const MAX_ACTIVE_REQUESTS: usize = 2_000;

/// One recorded request the active scanner will probe.
struct Base {
    exchange_id: i64,
    scheme: Scheme,
    host: String,
    port: u16,
    path: String,
    /// The version it was recorded over, and so the one its probes use.
    protocol: RepeaterProtocol,
    request: Vec<u8>,
    /// The recorded response's status, so a probe's answer can be compared
    /// with it before it counts as a re-test.
    status: Option<u16>,
    /// The recorded response's head, to tell whether a probe got the same
    /// page.
    response_head: Vec<u8>,
    /// The recorded response's body, content-decoded and capped, so a check
    /// can tell what the probe caused from what the page always shows.
    baseline: Option<Vec<u8>>,
}

impl Base {
    /// The recorded exchange, laid out for the passive checks.
    fn observed(&self) -> PassiveObserved<'_> {
        PassiveObserved {
            https: self.scheme == Scheme::Https,
            host: &self.host,
            path: &self.path,
            status: self.status,
            request_head: split_message(&self.request).0,
            response_head: &self.response_head,
            response_body: self.baseline.as_deref().unwrap_or_default(),
        }
    }
}

/// The first word of a request: its method.
fn first_word(request: &[u8]) -> String {
    let end = request
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(request.len())
        .min(16);
    String::from_utf8_lossy(&request[..end]).into_owned()
}

/// A request target as reports and the issue detail show it: the values of
/// query parameters named like secrets (password, token, key and the like),
/// and any value shaped like a known kind of credential, replaced with
/// `[hidden]`. The recorded exchange keeps the real target (review P-1).
pub(crate) fn mask_target(target: &str) -> String {
    let mut vault = aegis_redact::Vault::new();
    let redacted = aegis_redact::redact_url(target, None, &mut vault);
    let mut out = String::with_capacity(redacted.len());
    let mut rest = redacted.as_str();
    while let Some(at) = rest.find(aegis_redact::REFERENCE_START) {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        match tail.find("}}").map(|end| &tail[..end + 2]) {
            Some(reference) if aegis_redact::is_reference(reference) => {
                out.push_str("[hidden]");
                rest = &tail[reference.len()..];
            }
            _ => {
                out.push_str(aegis_redact::REFERENCE_START);
                rest = &tail[aegis_redact::REFERENCE_START.len()..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// A request with its first line's target masked as [`mask_target`] does;
/// the rest is unchanged.
pub(crate) fn mask_request_line(request: &[u8]) -> Vec<u8> {
    let end = request
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(request.len());
    let Ok(line) = std::str::from_utf8(&request[..end]) else {
        return request.to_vec();
    };
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return request.to_vec();
    };
    let rest = parts.next();
    let mut out = format!("{method} {}", mask_target(target)).into_bytes();
    if let Some(rest) = rest {
        out.push(b' ');
        out.extend_from_slice(rest.as_bytes());
    }
    out.extend_from_slice(&request[end..]);
    out
}

/// What a running active scan keeps for the window: its pause switch, where
/// true holds it before its next probe, and how far it has got.
#[derive(Debug)]
pub(crate) struct ScanState {
    pause: tokio::sync::watch::Sender<bool>,
    progress: ActiveScanProgress,
}

/// What a probe's answer showed, as the store takes it: at the recorded
/// request, with the probe as the evidence.
fn new_finding(base: &Base, found: PassiveFinding, probe: i64) -> NewFinding {
    NewFinding {
        kind: found.kind.to_owned(),
        severity: found.severity,
        confidence: found.confidence,
        title: found.title,
        detail: found.detail,
        remediation: found.remediation,
        scheme: Some(base.scheme),
        host: base.host.clone(),
        port: Some(base.port),
        path: base.path.clone(),
        point: found.point,
        exchange_id: Some(base.exchange_id),
        evidence: found.evidence.as_deref().map(visible),
        evidence_exchange_id: Some(probe),
        observed_at: None,
    }
}

/// Stores a finding as it is raised, so closing Aegis in the middle of a scan
/// loses nothing already found (E-18).
async fn keep(
    db: &std::sync::Arc<aegis_store::ProjectDb>,
    finding: NewFinding,
    findings: &mut Vec<NewFinding>,
) -> Result<()> {
    let (store, raised) = (db.clone(), finding.clone());
    blocking(move || store.scan_upsert(&[raised]).map_err(from_store)).await?;
    findings.push(finding);
    Ok(())
}

/// Where a probe was placed: the page, whatever its query, and the value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Spot {
    page: (Scheme, String, u16, String),
    point: (ScanPointKind, String),
}

/// Error pages that show only a database's message. When the scan has an SQL
/// issue at the same place, whichever probe came first, they are the same
/// cause told twice and are never stored; otherwise they are reported.
#[derive(Debug, Default)]
struct HeldErrors {
    sql: std::collections::HashSet<Spot>,
    errors: Vec<(Spot, NewFinding)>,
}

impl HeldErrors {
    fn sql_issue(&mut self, base: &Base, probe: &ActiveProbe) {
        self.sql.insert(spot(base, probe));
    }

    /// Holds `error`, the first of its request at this place.
    fn hold(&mut self, base: &Base, probe: &ActiveProbe, error: NewFinding) {
        let spot = spot(base, probe);
        let same = |(s, e): &(Spot, NewFinding)| *s == spot && e.exchange_id == error.exchange_id;
        if !self.errors.iter().any(same) {
            self.errors.push((spot, error));
        }
    }

    /// The errors that stand by themselves, once no request in `left` can
    /// still bring up an SQL issue at their place: one for each request, and
    /// none where `found` already has another error page of that request.
    fn settled(&mut self, left: &[Base], found: &[NewFinding]) -> Vec<NewFinding> {
        let (wait, done): (Vec<_>, Vec<_>) = std::mem::take(&mut self.errors)
            .into_iter()
            .partition(|(spot, _)| left.iter().any(|base| page(base) == spot.page));
        self.errors = wait;
        let mut told: std::collections::HashSet<_> = found
            .iter()
            .filter(|f| f.kind == "error-disclosure")
            .map(|f| f.exchange_id)
            .collect();
        done.into_iter()
            .filter(|(spot, error)| !self.sql.contains(spot) && told.insert(error.exchange_id))
            .map(|(_, error)| error)
            .collect()
    }
}

/// The page a request asks for, as issues are keyed on it.
fn page(base: &Base) -> (Scheme, String, u16, String) {
    let host = base.host.trim_end_matches('.').to_ascii_lowercase();
    let path = aegis_store::normalise_path(&base.path);
    (base.scheme, host, base.port, path)
}

fn spot(base: &Base, probe: &ActiveProbe) -> Spot {
    Spot {
        page: page(base),
        point: (probe.target.kind, probe.target.name.clone()),
    }
}

/// The place and check a probe re-tests.
fn retest_place(base: &Base, probe: &ActiveProbe) -> ScanPlace {
    ScanPlace {
        kind: probe.check.kind().to_string(),
        scheme: Some(base.scheme),
        host: base.host.clone(),
        port: Some(base.port),
        path: base.path.clone(),
        point: Some(probe.target.clone()),
    }
}

/// Most of a recorded response body kept as a probe baseline. A signature
/// past it is not seen, so the check reports rather than stays silent.
const BASELINE_LIMIT: usize = aegis_proxy::MAX_PASSIVE_BODY;

/// Traffic the tools generate themselves, which the active scanner skips so it
/// never probes its own or Intruder's requests.
fn is_generated(source: aegis_store::ExchangeSource) -> bool {
    use aegis_store::ExchangeSource::{Crawler, Intruder, Scanner, Sequencer};
    matches!(source, Scanner | Intruder | Sequencer | Crawler)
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

impl Aegis {
    /// Scans the given exchanges, or all of history when none is named, and
    /// records what it finds. Returns every finding the project now holds.
    ///
    /// All of history leaves out what the active scanner sent: its requests
    /// repeat one the user made, with values of its own, and would count that
    /// one's issues again for every probe. What only a probe's answer shows,
    /// the active scan reports itself.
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
                    let filter = HistoryFilter {
                        not_source: Some(aegis_store::ExchangeSource::Scanner),
                        ..HistoryFilter::default()
                    };
                    let mut ids = Vec::new();
                    let mut cursor = None;
                    loop {
                        let page = db.history(&filter, cursor, 500).map_err(from_store)?;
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
                        scheme: Some(entry.scheme),
                        host: entry.host.clone(),
                        port: Some(entry.port),
                        path: entry.path.clone(),
                        point: f.point,
                        exchange_id: Some(ex),
                        evidence: f.evidence.as_deref().map(visible),
                        evidence_exchange_id: None,
                        observed_at: Some(entry.started_at),
                    });
                }
            }
            db.scan_upsert(&findings).map_err(from_store)?;
            db.scan_findings().map_err(from_store)
        })
        .await;
        self.audited("scan_passive", Some(id), result)
    }

    /// Cancels this project's running active scan, if any. What was already
    /// sent stays in history.
    pub fn scan_cancel(&self, id: &ProjectId) {
        if let Ok(inner) = self.inner() {
            inner.scan_runs.cancel(id);
        }
    }

    /// Pauses or resumes this project's running active scan. A paused scan
    /// sends nothing more until it is resumed or stopped; the probe already
    /// in flight finishes. Returns whether a scan was running.
    pub fn scan_pause(&self, id: &ProjectId, paused: bool) -> bool {
        self.inner().is_ok_and(|inner| {
            inner
                .scan_runs
                .read(id, |state| {
                    state.pause.send_replace(paused);
                })
                .is_some()
        })
    }

    /// How far this project's running active scan has got, or `None` when
    /// none is running.
    #[must_use]
    pub fn scan_progress(&self, id: &ProjectId) -> Option<ActiveScanProgress> {
        self.inner()
            .ok()?
            .scan_runs
            .read(id, |state| ActiveScanProgress {
                paused: *state.pause.borrow(),
                ..state.progress.clone()
            })
    }

    /// Actively probes the chosen recorded requests (or recent history when
    /// none is named): for each insertion point it sends crafted values
    /// through the scope gate as Scanner, reads the answer, and records a
    /// finding when a probe lands. A broad scan (no ids named) probes only
    /// idempotent GET requests, so nothing changes state on the target
    /// unasked. When the user names exchanges to scan, they are probed at
    /// their own method — matching Burp's "actively scan this request" — so a
    /// selected POST is tested too; the scope gate still bounds every send.
    /// Returns every finding the project now holds.
    pub async fn scan_active(
        &self,
        id: &ProjectId,
        exchange_ids: Option<Vec<i64>>,
        points: Option<ScanInsertionPoints>,
        tier: Option<ScanTier>,
    ) -> Result<ActiveScanReport> {
        let result = self
            .scan_active_inner(
                id,
                exchange_ids,
                points.unwrap_or_default(),
                tier.unwrap_or_default(),
            )
            .await;
        self.audited("scan_active", Some(id), result)
    }

    async fn scan_active_inner(
        &self,
        id: &ProjectId,
        exchange_ids: Option<Vec<i64>>,
        which: ScanInsertionPoints,
        tier: ScanTier,
    ) -> Result<ActiveScanReport> {
        // A user-named selection is probed at its own method; a broad scan is
        // held to idempotent GETs.
        let explicit = exchange_ids.is_some();
        // Gather the requests to probe, reading the store once.
        let bases = {
            let this = self.clone();
            let owned = id.clone();
            blocking(move || {
                let db = this.db(&owned)?;
                let ids = match exchange_ids {
                    Some(mut v) => {
                        v.sort_unstable();
                        v.dedup();
                        v.truncate(MAX_ACTIVE_EXCHANGES);
                        v
                    }
                    None => {
                        // Only probe requests a user drove (proxy, repeater,
                        // operation, import); never our own generated traffic,
                        // or the active scanner would feed on its own probes.
                        let filter = HistoryFilter {
                            method: Some("GET".to_string()),
                            ..HistoryFilter::default()
                        };
                        let mut ids = Vec::new();
                        let mut cursor = None;
                        loop {
                            let page = db.history(&filter, cursor, 500).map_err(from_store)?;
                            for entry in &page.entries {
                                if is_generated(entry.source) {
                                    continue;
                                }
                                ids.push(entry.id);
                            }
                            match page.next {
                                Some(next) if ids.len() < MAX_ACTIVE_EXCHANGES => {
                                    cursor = Some(next)
                                }
                                _ => break,
                            }
                        }
                        ids.truncate(MAX_ACTIVE_EXCHANGES);
                        ids
                    }
                };
                let mut bases = Vec::new();
                for ex in ids {
                    let detail = match db.exchange_detail(ex) {
                        Ok(d) => d,
                        Err(aegis_store::StoreError::NotFound) => continue,
                        Err(e) => return Err(from_store(e)),
                    };
                    let entry = detail.entry;
                    // In a broad scan, only idempotent reads are re-sent, so no
                    // probe changes state on the target unasked. A user-named
                    // exchange is probed whatever its method.
                    if !explicit && !entry.method.eq_ignore_ascii_case("GET") {
                        continue;
                    }
                    // The body is stored without its chunk framing, so the
                    // head must not promise any (E-21).
                    let (request, _) = request_text(
                        &detail.request_head,
                        detail
                            .request_body
                            .as_ref()
                            .map_or(&[], |body| body.data.as_slice()),
                    );
                    let baseline = detail.response_head.as_ref().map(|head| {
                        let raw = detail
                            .response_body
                            .as_ref()
                            .map(|b| b.data.as_slice())
                            .unwrap_or_default();
                        let coding = header(head, "content-encoding");
                        let mut body = decode_content(coding.as_deref(), raw, DECODE_LIMIT)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| raw.to_vec());
                        body.truncate(BASELINE_LIMIT);
                        body
                    });
                    bases.push(Base {
                        exchange_id: ex,
                        scheme: entry.scheme,
                        host: entry.host,
                        port: entry.port,
                        path: entry.path,
                        protocol: recorded_protocol(&entry.http_version),
                        status: entry.status,
                        response_head: detail.response_head.unwrap_or_default(),
                        request,
                        baseline,
                    });
                }
                Ok(bases)
            })
            .await?
        };

        let inner = self.inner()?.clone();
        let _ = inner
            .egress
            .as_ref()
            .map_err(|reason| error(ErrorCode::Network, reason))?;
        let db = self.db(id)?;
        let recorder = StoreRecorder::new(db.clone(), inner.record_slots.clone());

        // Every way out of the scan, an error included, takes its cancel
        // handle, pause switch and progress away (review P-5).
        let (pause, mut paused) = tokio::sync::watch::channel(false);
        let run = inner.scan_runs.begin(
            id,
            ScanState {
                pause,
                progress: ActiveScanProgress {
                    requests: u32::try_from(bases.len()).unwrap_or(u32::MAX),
                    request: 0,
                    target: String::new(),
                    sent: 0,
                    answered: 0,
                    refused: 0,
                    failed: 0,
                    hits: 0,
                    paused: false,
                },
            },
        );
        let cancel = run.cancel();
        // Copies the engine's own counts into the progress the window reads.
        let progress =
            |update: &dyn Fn(&mut ActiveScanProgress)| run.update(|s| update(&mut s.progress));
        let counts = |tally: &Tally, sent: usize, hits: usize| {
            progress(&|p: &mut ActiveScanProgress| {
                p.sent = u32::try_from(sent).unwrap_or(u32::MAX);
                p.answered = tally.answered;
                p.refused = tally.refused;
                p.failed = tally.failed;
                p.hits = u32::try_from(hits).unwrap_or(u32::MAX);
            });
        };

        let mut findings = Vec::new();
        let mut seq: u64 = 0;
        let mut sent = 0usize;
        let mut tally = Tally::default();
        // With the Collaborator client on, each parameter also gets payload
        // hosts; a callback to one later becomes a finding (ADR-0038).
        let oob_domain = self.oob_scan_domain(id);
        let mut planted: u32 = 0;
        // Database errors on error pages, held until it is known whether this
        // scan has the SQL issue at the same place, which says the same.
        let mut held = HeldErrors::default();
        // What this scan shows of the issues it may find gone.
        let mut retests = Retests::default();
        'outer: for (n, base) in bases.iter().enumerate() {
            let target = format!(
                "{} {}://{}:{}{}",
                first_word(&base.request),
                match base.scheme {
                    Scheme::Http => "http",
                    Scheme::Https => "https",
                },
                base.host,
                base.port,
                base.path
            );
            progress(&|p: &mut ActiveScanProgress| {
                p.request = u32::try_from(n + 1).unwrap_or(u32::MAX);
                p.target.clone_from(&target);
            });
            let points = insertion_points_for(&base.request, &which);
            let mut probes = active_probes_at(&base.request, &points, tier, &mut seq);
            // The scope is read again for each request before any of its
            // probes is built into a send: a request the scope no longer
            // admits is skipped whole (each probe is still checked when sent).
            if let Some(reason) = self.scope_refuses(&db, base) {
                tally.refused = tally
                    .refused
                    .saturating_add(u32::try_from(probes.len()).unwrap_or(u32::MAX));
                tally.error(format!("refused by scope: {reason}"));
                counts(&tally, sent, findings.len());
                continue;
            }
            for probe in &probes {
                // A callback can arrive after the scan: never "not found".
                if matches!(probe.check, ActiveCheck::OobSsrf | ActiveCheck::OobCommand) {
                    continue;
                }
                retests.plan(retest_place(base, probe), base.exchange_id);
            }
            if let Some(domain) = &oob_domain {
                for point in &points {
                    for (check, _) in oob_values("") {
                        if sent + probes.len() >= MAX_ACTIVE_REQUESTS {
                            break;
                        }
                        let (db, domain, exchange_id, kind, name) = (
                            db.clone(),
                            domain.clone(),
                            base.exchange_id,
                            check.kind(),
                            point.label(),
                        );
                        let host = blocking(move || {
                            crate::oob::plant(&db, &domain, exchange_id, kind, &name)
                        })
                        .await?;
                        let value = oob_values(&host)
                            .into_iter()
                            .find(|(c, _)| *c == check)
                            .map(|(_, v)| v)
                            .unwrap_or_default();
                        planted += 1;
                        probes.push(ActiveProbe::new(
                            check,
                            &base.request,
                            point,
                            &value,
                            String::new(),
                        ));
                    }
                }
            }
            // What the answers to this request's probes said about themselves,
            // each thing once.
            let mut told = std::collections::HashSet::new();
            for probe in probes {
                counts(&tally, sent, findings.len());
                // Held here while paused: nothing is sent until it resumes
                // or is stopped.
                while *paused.borrow_and_update() {
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        changed = paused.changed() => if changed.is_err() { break },
                    }
                }
                if cancel.is_cancelled() {
                    tally.cancelled = true;
                    break 'outer;
                }
                if sent >= MAX_ACTIVE_REQUESTS {
                    tally.truncated = true;
                    break 'outer;
                }
                sent += 1;
                let request = RepeaterRequest {
                    scheme: base.scheme,
                    host: base.host.clone(),
                    port: base.port,
                    protocol: base.protocol,
                    request: probe.request.clone(),
                    update_length: true,
                    note: Some(format!("Scanner {} at {}", probe.check.kind(), probe.point)),
                };
                let mut unanswered = |why: &str| {
                    let outcome = RetestOutcome::Not(why.to_owned());
                    retests.record(&retest_place(base, &probe), base.exchange_id, outcome);
                };
                // A session rule must not put the jar's value over the probe.
                let payload_cookies: Vec<String> = (probe.target.kind == ScanPointKind::Cookie)
                    .then(|| probe.target.name.clone())
                    .into_iter()
                    .collect();
                let got = match self
                    .send_with_session(
                        id,
                        SessionTool::Scanner,
                        &recorder,
                        request,
                        &payload_cookies,
                        cancel,
                    )
                    .await
                {
                    Ok(sent) => sent,
                    Err(RepeaterError::Cancelled) => {
                        tally.cancelled = true;
                        break 'outer;
                    }
                    Err(RepeaterError::OutOfScope(reason)) => {
                        unanswered("the scope refused it");
                        tally.refused += 1;
                        tally.error(format!("refused by scope: {reason}"));
                        continue;
                    }
                    Err(e) => {
                        unanswered("it got no answer");
                        tally.failed += 1;
                        tally.error(e.to_string());
                        continue;
                    }
                };
                let response = match got.response {
                    Ok(response) => response,
                    Err(e) => {
                        unanswered("it got no answer");
                        tally.failed += 1;
                        tally.error(e);
                        continue;
                    }
                };
                tally.answered += 1;
                let (head, raw_body) = split_message(&response.text);
                let coding = header(head, "content-encoding");
                let decoded = decode_content(coding.as_deref(), raw_body, DECODE_LIMIT);
                let whole =
                    decoded.is_ok() && !response.body_truncated && response.incomplete.is_none();
                let decoded = decoded.ok().flatten();
                let body = decoded.as_deref().unwrap_or(raw_body);
                if let Some(why) = &response.incomplete {
                    tally.note(format!("a response stopped early: {why}"));
                }
                let hit = active_detect_against(
                    &probe,
                    Some(response.status),
                    head,
                    body,
                    base.baseline.as_deref(),
                );
                // Only an answer like the recorded one, read whole, can show
                // that an issue is gone; a block, a rate limit, an outage or
                // another page does not.
                let refused = retest::refusal(base.status, response.status).or_else(|| {
                    (!whole).then(|| "the response could not be read whole".to_owned())
                });
                let outcome = match refused {
                    Some(why) => {
                        tally.note(format!("not counted as a re-test: {why}"));
                        RetestOutcome::Not(if why.starts_with("answered") {
                            format!("it was {why}")
                        } else {
                            why
                        })
                    }
                    None => retest::outcome(
                        &probe,
                        &Answer {
                            head: &base.response_head,
                            body: base.baseline.as_deref().unwrap_or_default(),
                        },
                        &Answer {
                            head,
                            body: &body[..body.len().min(BASELINE_LIMIT)],
                        },
                        hit.as_ref(),
                    ),
                };
                retests.record(&retest_place(base, &probe), base.exchange_id, outcome);
                let by_check = hit.map(|hit| PassiveFinding {
                    kind: probe.check.kind(),
                    severity: hit.severity,
                    confidence: hit.confidence,
                    title: hit.title,
                    detail: hit.detail,
                    remediation: hit.remediation,
                    evidence: hit.evidence,
                    point: Some(probe.target.clone()),
                });
                let recorded = base.observed();
                let answered = PassiveObserved {
                    status: Some(response.status),
                    request_head: split_message(&probe.request).0,
                    response_head: head,
                    response_body: body,
                    ..recorded
                };
                let mut by_answer = passive_scan_probe(&recorded, &answered, &probe.value);
                if by_check.is_some() && probe.check == ActiveCheck::SqlError {
                    held.sql_issue(base, &probe);
                }
                if let Some(at) = by_answer.iter().position(PassiveFinding::is_database_error) {
                    let error = by_answer.remove(at);
                    held.hold(base, &probe, new_finding(base, error, got.exchange_id));
                }
                by_answer
                    .retain(|f| told.insert((f.kind, f.point.as_ref().map(|p| p.name.clone()))));
                for found in by_check.into_iter().chain(by_answer) {
                    let finding = new_finding(base, found, got.exchange_id);
                    keep(&db, finding, &mut findings).await?;
                }
            }
            for error in held.settled(&bases[n + 1..], &findings) {
                keep(&db, error, &mut findings).await?;
            }
        }
        // A scan that was stopped, or reached its cap, leaves some.
        for error in held.settled(&[], &findings) {
            keep(&db, error, &mut findings).await?;
        }

        drop(run);

        let exchanges = u32::try_from(bases.len()).unwrap_or(u32::MAX);
        let retests = retests.finish();
        let findings = blocking(move || {
            db.scan_mark_retested(&findings, &retests)
                .map_err(from_store)?;
            db.scan_findings().map_err(from_store)
        })
        .await?;
        let mut report = tally.into_report(exchanges, findings);
        report.oob_planted = planted;
        Ok(report)
    }

    /// Why the scope, read now, refuses a request the scan is about to
    /// probe, if it does.
    fn scope_refuses(&self, db: &aegis_store::ProjectDb, base: &Base) -> Option<String> {
        let scheme = match base.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        let url = format!("{scheme}://{}:{}/", base.host, base.port);
        let destination = match aegis_scope::Destination::parse(&url) {
            Ok(origin) => origin.with_target(base.path.as_bytes()),
            Err(e) => return Some(format!("{url} is not a valid address ({e})")),
        };
        let scope = match self.inner().and_then(|inner| inner.scope(db)) {
            Ok(scope) => scope,
            Err(e) => return Some(e.message),
        };
        scope.admit(&destination).err().map(|e| e.to_string())
    }

    /// What each kind of finding is: background, usual fix and CWE.
    #[must_use]
    pub fn scan_issue_types(&self) -> Vec<ScanIssueType> {
        aegis_proxy::ISSUE_TYPES
            .iter()
            .map(|t| ScanIssueType {
                kind: t.kind.to_owned(),
                name: t.name.to_owned(),
                background: t.background.to_owned(),
                remediation: t.remediation.to_owned(),
                cwe: t.cwe,
                cwe_url: t.cwe.map(aegis_proxy::cwe_url),
            })
            .collect()
    }

    /// Every finding the project holds, worst first.
    pub async fn scan_findings(&self, id: &ProjectId) -> Result<Vec<ScanIssue>> {
        let this = self.clone();
        let owned = id.clone();
        blocking(move || this.db(&owned)?.scan_findings().map_err(from_store)).await
    }

    /// Every sighting of one issue, strongest first.
    pub async fn scan_occurrences(
        &self,
        id: &ProjectId,
        issue_id: i64,
    ) -> Result<Vec<ScanOccurrence>> {
        let this = self.clone();
        let owned = id.clone();
        let mut occurrences = blocking(move || {
            this.db(&owned)?
                .scan_occurrences(issue_id)
                .map_err(from_store)
        })
        .await?;
        for o in &mut occurrences {
            o.target = mask_target(&o.target);
        }
        Ok(occurrences)
    }

    /// Marks an issue as fixed: the tester checked that it is gone. A later
    /// scan that finds it again opens it, which it never does to a dismissed
    /// one. `scan_issue_dismiss` with dismissed false takes it back.
    pub async fn scan_issue_mark_fixed(&self, id: &ProjectId, issue_id: i64) -> Result<()> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            this.db(&owned)?
                .scan_issue_mark_fixed(issue_id)
                .map_err(from_store)
        })
        .await;
        self.audited("scan_issue_mark_fixed", Some(id), result)
    }

    /// Dismisses an issue (dismissed true), as no real one, or reopens it;
    /// reopening also clears "marked as fixed" and "not found in last scan".
    /// The issue and its occurrences stay.
    pub async fn scan_issue_dismiss(
        &self,
        id: &ProjectId,
        issue_id: i64,
        dismissed: bool,
    ) -> Result<()> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            this.db(&owned)?
                .scan_issue_set_dismissed(issue_id, dismissed)
                .map_err(from_store)
        })
        .await;
        self.audited("scan_issue_dismiss", Some(id), result)
    }

    /// Removes every finding.
    pub async fn scan_clear(&self, id: &ProjectId) -> Result<()> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || this.db(&owned)?.scan_clear().map_err(from_store)).await;
        self.audited("scan_clear", Some(id), result)
    }
}

/// Most distinct failure reasons an active scan reports.
const MAX_SCAN_ERRORS: usize = 20;

/// Counts what happened to each probe of an active scan.
#[derive(Default)]
struct Tally {
    answered: u32,
    refused: u32,
    failed: u32,
    truncated: bool,
    cancelled: bool,
    errors: Vec<ScanError>,
}

impl Tally {
    /// Lists a reason in the scan log without counting a failure: a probe
    /// that was answered, but not in a way that re-tests its place.
    fn note(&mut self, reason: String) {
        self.error(reason);
    }

    /// Counts one failure under its reason; past the cap, new reasons are
    /// still counted in `failed` or `refused` but not listed.
    fn error(&mut self, reason: String) {
        if let Some(e) = self.errors.iter_mut().find(|e| e.reason == reason) {
            e.count = e.count.saturating_add(1);
        } else if self.errors.len() < MAX_SCAN_ERRORS {
            self.errors.push(ScanError { reason, count: 1 });
        }
    }

    fn into_report(mut self, exchanges: u32, findings: Vec<ScanIssue>) -> ActiveScanReport {
        self.errors.sort_by_key(|e| std::cmp::Reverse(e.count));
        ActiveScanReport {
            exchanges,
            answered: self.answered,
            refused: self.refused,
            failed: self.failed,
            truncated: self.truncated,
            cancelled: self.cancelled,
            errors: self.errors,
            findings,
            oob_planted: 0,
        }
    }
}

#[cfg(test)]
mod tally_tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn repeated_reasons_are_counted_once_and_sorted_by_count() {
        let mut t = Tally::default();
        t.error("a".into());
        t.error("b".into());
        t.error("b".into());
        let r = t.into_report(1, Vec::new());
        assert_eq!(r.errors.len(), 2);
        assert_eq!(r.errors[0].reason, "b");
        assert_eq!(r.errors[0].count, 2);
    }

    #[test]
    fn reasons_past_the_cap_are_not_listed() {
        let mut t = Tally::default();
        for i in 0..(MAX_SCAN_ERRORS + 5) {
            t.error(format!("reason {i}"));
        }
        assert_eq!(t.errors.len(), MAX_SCAN_ERRORS);
    }

    /// Review P-5: every way out of an active scan, an error included, takes
    /// its progress, pause switch and cancel handle away.
    #[test]
    fn a_scan_that_ends_any_way_leaves_no_running_state() {
        let dir = tempfile::tempdir().unwrap();
        let aegis = Aegis::open_with(
            dir.path(),
            Arc::new(aegis_ca::MemoryKeyring::default()),
            Err("no network in this test".to_owned()),
        );
        let id = aegis.create_project("p").unwrap().id;
        let run = aegis.inner().unwrap().scan_runs.begin(
            &id,
            ScanState {
                pause: tokio::sync::watch::channel(false).0,
                progress: ActiveScanProgress {
                    requests: 1,
                    request: 1,
                    target: String::new(),
                    sent: 0,
                    answered: 0,
                    refused: 0,
                    failed: 0,
                    hits: 0,
                    paused: false,
                },
            },
        );
        assert!(aegis.scan_pause(&id, true));
        assert!(aegis.scan_progress(&id).unwrap().paused);
        assert!(aegis.active_runs(&id).scan);
        drop(run);
        assert!(aegis.scan_progress(&id).is_none());
        assert!(!aegis.scan_pause(&id, true));
        assert!(!aegis.active_runs(&id).scan);
    }

    /// Review P-1: secrets in a query string never reach a report.
    #[test]
    fn secret_query_values_are_hidden_from_shown_targets() {
        assert_eq!(
            mask_target("/login?user=a&password=Hunter2SecretXyz"),
            "/login?user=a&password=[hidden]"
        );
        assert_eq!(
            mask_target("/api?q=shoes&api_key=abc123&page=2"),
            "/api?q=shoes&api_key=[hidden]&page=2"
        );
        assert_eq!(mask_target("/plain?q=1"), "/plain?q=1");
        assert_eq!(
            mask_request_line(b"GET /login?password=Hunter2 HTTP/1.1\r\nHost: x\r\n\r\n"),
            b"GET /login?password=[hidden] HTTP/1.1\r\nHost: x\r\n\r\n".to_vec()
        );
    }
}
