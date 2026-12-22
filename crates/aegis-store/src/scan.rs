// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Scan findings, saved per project, as logical issues with occurrences.
//!
//! An **issue** is one root cause at one place: the check that raised it, the
//! origin (scheme, host and port), and, depending on the check, the path
//! without its query string and the parameter, cookie or header involved
//! (see [`identity`]). Every sighting of it is an **occurrence**, which keeps
//! its own exchange, request target, severity, confidence and evidence, so
//! grouping never throws away where an issue was seen.
//!
//! The issue shows its strongest occurrence: the highest severity, then the
//! highest confidence, with that occurrence's title, detail, evidence and
//! exchange (a tie goes to the latest). That is the rule `scan_upsert` always
//! had for a finding, now applied to each issue and to each occurrence.
//!
//! The 0.11.0 table `scan_finding` is still written as before so a project
//! can go back to schema 13 losslessly (migration 14 explains); this build
//! reads it only to import its rows once.

use aegis_model::{
    ScanConfidence, ScanIssue, ScanOccurrence, ScanPoint, ScanPointKind, ScanSeverity, Scheme,
};
use rusqlite::{OptionalExtension, TransactionBehavior};

use crate::{
    ProjectDb,
    db::now_millis,
    error::{StoreError, map_sqlite_err},
};

/// Most occurrences kept for one issue. Later sightings of a new exchange or
/// target are counted in the issue's `occurrences_dropped`, not kept; a
/// repeat of a kept sighting still updates it.
pub const MAX_OCCURRENCES_PER_ISSUE: u32 = 1_000;

/// A finding to record. The store adds the id and the time, and works out
/// which issue it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFinding {
    pub kind: String,
    pub severity: ScanSeverity,
    pub confidence: ScanConfidence,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    /// The origin's scheme and port, when known.
    pub scheme: Option<Scheme>,
    pub host: String,
    pub port: Option<u16>,
    /// The request target as sent, query string included.
    pub path: String,
    /// The parameter, cookie or header the finding is about, if any. It is
    /// part of the issue's identity: two parameters are two issues.
    pub point: Option<ScanPoint>,
    pub exchange_id: Option<i64>,
    pub evidence: Option<String>,
    /// The probe exchange whose response holds the evidence (active
    /// findings), when it is not `exchange_id`.
    pub evidence_exchange_id: Option<i64>,
    /// When the answer it was seen in was got, for one read from history:
    /// looking at old traffic again says nothing of what the target does now.
    /// None when it was just got.
    pub observed_at: Option<i64>,
}

/// How much of a location an issue covers.
/// A place an active scan re-tested with one check: the parts of an issue's
/// identity, without anything found there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanPlace {
    pub kind: String,
    pub scheme: Option<Scheme>,
    pub host: String,
    pub port: Option<u16>,
    /// The request target as sent, query string included.
    pub path: String,
    pub point: Option<ScanPoint>,
}

/// What the answers to one request's probes showed of a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetestOutcome {
    /// The probes reached what they test, and it is not there.
    Clean,
    /// The probes were answered and showed nothing either way, for this
    /// reason. That is nothing against a request that never showed the issue.
    Silent(String),
    /// The probes were answered and did not show the issue, and the check has
    /// no answer that proves it gone. That is for the tester to settle.
    Unproven,
    /// This is no re-test, for this reason.
    Not(String),
}

impl RetestOutcome {
    /// 0 for a clean one, higher for those that show less.
    #[must_use]
    pub fn rank(&self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Silent(_) => 1,
            Self::Unproven => 2,
            Self::Not(_) => 3,
        }
    }
}

/// A place an active scan re-tested, with each request it did so by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRetest {
    pub place: ScanPlace,
    /// The recorded exchange probed, and what its probes showed.
    pub requests: Vec<(i64, RetestOutcome)>,
}

/// What a scan showed of an issue it did not see again.
enum Verdict<'a> {
    Gone,
    Unproven,
    NotRetested(&'a str),
}

impl ScanRetest {
    /// Gone when at least one request came back clean, none was no re-test or
    /// proves nothing, and every request in `raised`, those that showed the
    /// issue before, was clean.
    fn verdict(&self, raised: &std::collections::HashSet<i64>) -> Verdict<'_> {
        let mut silent = None;
        let mut clean = false;
        let mut unproven = false;
        for (exchange, outcome) in &self.requests {
            match outcome {
                RetestOutcome::Not(why) => return Verdict::NotRetested(why),
                RetestOutcome::Unproven => unproven = true,
                RetestOutcome::Clean => clean = true,
                RetestOutcome::Silent(why) if raised.contains(exchange) => silent = Some(why),
                RetestOutcome::Silent(_) => {}
            }
        }
        let first = || match self.requests.first() {
            Some((_, RetestOutcome::Silent(why))) => why,
            _ => "nothing was sent to it",
        };
        match silent {
            _ if unproven => Verdict::Unproven,
            Some(why) => Verdict::NotRetested(why),
            None if clean => Verdict::Gone,
            None => Verdict::NotRetested(first()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breadth {
    /// The whole origin: a response-header or cookie-attribute weakness that
    /// the server's configuration sets for every page alike.
    Origin,
    /// One path, without its query string.
    Path,
}

/// Checks whose issue is the whole origin. Each is a header or cookie
/// attribute that a server, framework or proxy normally sets site-wide, so
/// the same weakness on ten pages is one thing to fix, seen ten times. Every
/// other check, including any added later and not listed here, is kept per
/// path, which never merges two pages' different root causes.
const ORIGIN_WIDE: &[&str] = &[
    "hsts-missing",
    "hsts-weak",
    "content-type-options-missing",
    "csp-missing",
    "referrer-policy-missing",
    "clickjacking",
    "version-disclosure",
    "cookie-no-secure",
    "cookie-no-httponly",
    "cookie-no-samesite",
    "cookie-samesite-none-insecure",
    "cors-wildcard-credentials",
    "cors-null-credentials",
    "cors-reflected-credentials",
];

/// How much of a location an issue of this kind covers.
#[must_use]
pub fn breadth(kind: &str) -> Breadth {
    if ORIGIN_WIDE.contains(&kind) {
        Breadth::Origin
    } else {
        Breadth::Path
    }
}

/// The path of a request target without its query string or fragment. An
/// absolute-form target (`http://host/a?b`) is reduced to its path; an empty
/// path is `/`. Case and percent-encoding are kept: servers may treat them as
/// different resources.
#[must_use]
pub fn normalise_path(target: &str) -> String {
    let mut rest = target;
    for prefix in ["http://", "https://", "HTTP://", "HTTPS://"] {
        if let Some(after) = rest.strip_prefix(prefix) {
            rest = after.find('/').map_or("", |at| &after[at..]);
            break;
        }
    }
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    let path = &rest[..end];
    if path.is_empty() {
        "/".to_owned()
    } else {
        path.to_owned()
    }
}

/// A host as compared for identity: lower case, without a trailing dot.
fn normalise_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn scheme_text(s: Option<Scheme>) -> &'static str {
    match s {
        Some(Scheme::Http) => "http",
        Some(Scheme::Https) => "https",
        None => "",
    }
}

fn scheme_of(text: &str) -> Option<Scheme> {
    match text {
        "http" => Some(Scheme::Http),
        "https" => Some(Scheme::Https),
        _ => None,
    }
}

fn point_kind_text(k: ScanPointKind) -> &'static str {
    match k {
        ScanPointKind::Param => "param",
        ScanPointKind::Header => "header",
        ScanPointKind::Cookie => "cookie",
        ScanPointKind::Json => "json",
        ScanPointKind::PathSegment => "path_segment",
        ScanPointKind::Xml => "xml",
    }
}

fn point_kind_of(text: &str) -> Option<ScanPointKind> {
    Some(match text {
        "param" => ScanPointKind::Param,
        "header" => ScanPointKind::Header,
        "cookie" => ScanPointKind::Cookie,
        "json" => ScanPointKind::Json,
        "path_segment" => ScanPointKind::PathSegment,
        "xml" => ScanPointKind::Xml,
        _ => return None,
    })
}

/// The name a point is compared by: header and cookie names are matched as
/// browsers and servers match them (headers without case), parameters
/// exactly.
fn point_name_key(p: &ScanPoint) -> String {
    match p.kind {
        ScanPointKind::Header => p.name.to_ascii_lowercase(),
        _ => p.name.clone(),
    }
}

/// The scheme's default port, so `lab.test` and `lab.test:443` over HTTPS
/// are one origin.
fn port_or_default(scheme: Option<Scheme>, port: Option<u16>) -> Option<u16> {
    port.or(match scheme {
        Some(Scheme::Http) => Some(80),
        Some(Scheme::Https) => Some(443),
        None => None,
    })
}

/// The path an issue of this kind is kept under: empty for an origin-wide
/// issue, otherwise the target's path without its query string.
fn issue_path(kind: &str, target: &str) -> String {
    match breadth(kind) {
        Breadth::Origin => String::new(),
        Breadth::Path => normalise_path(target),
    }
}

/// The key that makes two findings the same issue: the check, the origin,
/// the path (unless the check is origin-wide) and the point. Fields are
/// joined with U+001F, which no host, path or name the scanner records can
/// hold unescaped, so two different tuples never make the same key.
#[must_use]
pub fn identity(f: &NewFinding) -> String {
    identity_of(
        &f.kind,
        f.scheme,
        &f.host,
        f.port,
        &f.path,
        f.point.as_ref(),
    )
}

/// The identity an issue found at `place` would have.
#[must_use]
pub fn place_identity(place: &ScanPlace) -> String {
    identity_of(
        &place.kind,
        place.scheme,
        &place.host,
        place.port,
        &place.path,
        place.point.as_ref(),
    )
}

fn identity_of(
    kind: &str,
    scheme: Option<Scheme>,
    host: &str,
    port: Option<u16>,
    path: &str,
    point: Option<&ScanPoint>,
) -> String {
    let port = port_or_default(scheme, port).map_or(String::new(), |p| p.to_string());
    let (pk, pn) = point.map_or((String::new(), String::new()), |p| {
        (point_kind_text(p.kind).to_owned(), point_name_key(p))
    });
    [
        kind,
        scheme_text(scheme),
        &normalise_host(host),
        &port,
        &issue_path(kind, path),
        &pk,
        &pn,
    ]
    .join("\u{1f}")
}

/// The key that makes two findings of one issue the same occurrence: the
/// exchange and the exact request target.
fn occurrence_key(f: &NewFinding) -> String {
    let ex = f.exchange_id.map_or("-".to_owned(), |e| e.to_string());
    format!("{ex}\u{1f}{}", f.path)
}

fn severity_text(s: ScanSeverity) -> &'static str {
    match s {
        ScanSeverity::Info => "info",
        ScanSeverity::Low => "low",
        ScanSeverity::Medium => "medium",
        ScanSeverity::High => "high",
    }
}

fn severity_of(text: &str) -> Option<ScanSeverity> {
    Some(match text {
        "info" => ScanSeverity::Info,
        "low" => ScanSeverity::Low,
        "medium" => ScanSeverity::Medium,
        "high" => ScanSeverity::High,
        _ => return None,
    })
}

fn confidence_text(c: ScanConfidence) -> &'static str {
    match c {
        ScanConfidence::Tentative => "tentative",
        ScanConfidence::Firm => "firm",
        ScanConfidence::Certain => "certain",
    }
}

fn confidence_of(text: &str) -> Option<ScanConfidence> {
    Some(match text {
        "tentative" => ScanConfidence::Tentative,
        "firm" => ScanConfidence::Firm,
        "certain" => ScanConfidence::Certain,
        _ => return None,
    })
}

/// The SQL rank of a row's severity then confidence: severity decides, and
/// confidence breaks a tie. `t` is the table or `excluded`.
fn rank_sql(t: &str) -> String {
    format!(
        "(CASE {t}.severity WHEN 'high' THEN 12 WHEN 'medium' THEN 8 WHEN 'low' THEN 4 ELSE 0 END \
          + CASE {t}.confidence WHEN 'certain' THEN 2 WHEN 'firm' THEN 1 ELSE 0 END)"
    )
}

fn severity_sql(t: &str) -> String {
    format!(
        "(CASE {t}.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)"
    )
}

/// Whether `new` is a sighting of the problem `old` states: anything but a
/// note, or a note where the issue is no more than one. A value that now comes
/// back encoded is only a note: it is kept as an occurrence and does not make
/// the issue seen again (owner test 0.12.0 F5). One graded lower that could
/// still do harm does (RX-1).
fn as_bad_sql(new: &str, old: &str) -> String {
    format!(
        "({new}.severity <> 'info' OR {} >= {})",
        severity_sql(new),
        severity_sql(old)
    )
}

/// Writes the 0.11.0 row, unchanged in behaviour, for a lossless way back
/// to schema 13.
fn upsert_legacy(
    tx: &rusqlite::Transaction<'_>,
    f: &NewFinding,
    at: i64,
) -> Result<(), StoreError> {
    let sql = format!(
        "INSERT INTO scan_finding
           (kind, severity, confidence, title, detail, remediation,
            host, path, exchange_id, evidence, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT (kind, host, path) DO UPDATE SET
            severity = excluded.severity,
            confidence = excluded.confidence,
            title = excluded.title,
            detail = excluded.detail,
            remediation = excluded.remediation,
            exchange_id = excluded.exchange_id,
            evidence = excluded.evidence,
            created_at = excluded.created_at
         WHERE {} >= {}",
        rank_sql("excluded"),
        rank_sql("scan_finding")
    );
    tx.prepare_cached(&sql)
        .map_err(map_sqlite_err)?
        .execute(rusqlite::params![
            f.kind,
            severity_text(f.severity),
            confidence_text(f.confidence),
            f.title,
            f.detail,
            f.remediation,
            f.host,
            f.path,
            f.exchange_id,
            f.evidence,
            at,
        ])
        .map_err(map_sqlite_err)?;
    Ok(())
}

/// Adds one finding to its issue and occurrence.
fn upsert_issue(tx: &rusqlite::Transaction<'_>, f: &NewFinding, at: i64) -> Result<(), StoreError> {
    let key = identity(f);
    // An issue marked as fixed is seen again only in an answer got since: the
    // same old traffic read once more does not undo what the tester checked.
    let again = format!(
        "({} AND (scan_issue.fixed_at IS NULL OR ?18 IS NULL OR ?18 > scan_issue.fixed_at))",
        as_bad_sql("excluded", "scan_issue")
    );
    let sql = format!(
        "INSERT INTO scan_issue
           (identity, kind, severity, confidence, title, detail, remediation,
            scheme, host, port, path, point_kind, point_name, exchange_id, evidence,
            created_at, last_seen_at, evidence_exchange_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16, ?17)
         ON CONFLICT (identity) DO UPDATE SET
            last_seen_at    = CASE WHEN {again} THEN excluded.last_seen_at ELSE scan_issue.last_seen_at END,
            retest_clean_at = CASE WHEN {again} THEN NULL ELSE scan_issue.retest_clean_at END,
            retest_note     = CASE WHEN {again} THEN NULL ELSE scan_issue.retest_note END,
            retest_unproven = CASE WHEN {again} THEN 0 ELSE scan_issue.retest_unproven END,
            fixed_at        = CASE WHEN {again} THEN NULL ELSE scan_issue.fixed_at END,
            severity    = CASE WHEN {new} >= {old} THEN excluded.severity    ELSE scan_issue.severity END,
            confidence  = CASE WHEN {new} >= {old} THEN excluded.confidence  ELSE scan_issue.confidence END,
            title       = CASE WHEN {new} >= {old} THEN excluded.title       ELSE scan_issue.title END,
            detail      = CASE WHEN {new} >= {old} THEN excluded.detail      ELSE scan_issue.detail END,
            remediation = CASE WHEN {new} >= {old} THEN excluded.remediation ELSE scan_issue.remediation END,
            exchange_id = CASE WHEN {new} >= {old} THEN excluded.exchange_id ELSE scan_issue.exchange_id END,
            evidence    = CASE WHEN {new} >= {old} THEN excluded.evidence    ELSE scan_issue.evidence END,
            evidence_exchange_id = CASE WHEN {new} >= {old} THEN excluded.evidence_exchange_id
                                        ELSE scan_issue.evidence_exchange_id END,
            evidence_gone = CASE WHEN {new} >= {old} THEN 0 ELSE scan_issue.evidence_gone END",
        new = rank_sql("excluded"),
        old = rank_sql("scan_issue"),
    );
    let port = port_or_default(f.scheme, f.port);
    tx.prepare_cached(&sql)
        .map_err(map_sqlite_err)?
        .execute(rusqlite::params![
            key,
            f.kind,
            severity_text(f.severity),
            confidence_text(f.confidence),
            f.title,
            f.detail,
            f.remediation,
            scheme_text(f.scheme),
            normalise_host(&f.host),
            port,
            issue_path(&f.kind, &f.path),
            f.point.as_ref().map(|p| point_kind_text(p.kind)),
            f.point.as_ref().map(|p| p.name.as_str()),
            f.exchange_id,
            f.evidence,
            at,
            f.evidence_exchange_id,
            f.observed_at,
        ])
        .map_err(map_sqlite_err)?;
    let issue_id: i64 = tx
        .prepare_cached("SELECT id FROM scan_issue WHERE identity = ?1")
        .map_err(map_sqlite_err)?
        .query_row([&key], |r| r.get(0))
        .map_err(map_sqlite_err)?;

    let okey = occurrence_key(f);
    let exists: Option<i64> = tx
        .prepare_cached("SELECT id FROM scan_occurrence WHERE issue_id = ?1 AND key = ?2")
        .map_err(map_sqlite_err)?
        .query_row(rusqlite::params![issue_id, okey], |r| r.get(0))
        .optional()
        .map_err(map_sqlite_err)?;
    if exists.is_none() {
        let kept: i64 = tx
            .prepare_cached("SELECT COUNT(*) FROM scan_occurrence WHERE issue_id = ?1")
            .map_err(map_sqlite_err)?
            .query_row([issue_id], |r| r.get(0))
            .map_err(map_sqlite_err)?;
        if kept >= i64::from(MAX_OCCURRENCES_PER_ISSUE) {
            tx.prepare_cached("UPDATE scan_issue SET dropped = dropped + 1 WHERE id = ?1")
                .map_err(map_sqlite_err)?
                .execute([issue_id])
                .map_err(map_sqlite_err)?;
            return Ok(());
        }
    }
    let sql = format!(
        "INSERT INTO scan_occurrence
           (issue_id, key, exchange_id, target, severity, confidence, detail, evidence,
            first_seen_at, last_seen_at, evidence_exchange_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10)
         ON CONFLICT (issue_id, key) DO UPDATE SET
            last_seen_at = CASE WHEN {as_bad} THEN excluded.last_seen_at ELSE scan_occurrence.last_seen_at END,
            severity   = CASE WHEN {new} >= {old} THEN excluded.severity   ELSE scan_occurrence.severity END,
            confidence = CASE WHEN {new} >= {old} THEN excluded.confidence ELSE scan_occurrence.confidence END,
            detail     = CASE WHEN {new} >= {old} THEN excluded.detail     ELSE scan_occurrence.detail END,
            evidence   = CASE WHEN {new} >= {old} THEN excluded.evidence   ELSE scan_occurrence.evidence END,
            evidence_exchange_id = CASE WHEN {new} >= {old} THEN excluded.evidence_exchange_id
                                        ELSE scan_occurrence.evidence_exchange_id END,
            evidence_gone = CASE WHEN {new} >= {old} THEN 0 ELSE scan_occurrence.evidence_gone END",
        as_bad = as_bad_sql("excluded", "scan_occurrence"),
        new = rank_sql("excluded"),
        old = rank_sql("scan_occurrence"),
    );
    tx.prepare_cached(&sql)
        .map_err(map_sqlite_err)?
        .execute(rusqlite::params![
            issue_id,
            okey,
            f.exchange_id,
            f.path,
            severity_text(f.severity),
            confidence_text(f.confidence),
            f.detail,
            f.evidence,
            at,
            f.evidence_exchange_id,
        ])
        .map_err(map_sqlite_err)?;
    Ok(())
}

/// Writes findings inside a transaction the caller holds, so they commit or
/// fail together with what raised them.
pub(crate) fn upsert_in(
    tx: &rusqlite::Transaction<'_>,
    findings: &[NewFinding],
) -> Result<(), StoreError> {
    let at = now_millis()?;
    for f in findings {
        upsert_legacy(tx, f, at)?;
        upsert_issue(tx, f, at)?;
    }
    Ok(())
}

/// Marks each existing issue at a re-tested place that none of `findings`
/// raised again: "not found in last scan" when the scan showed it is gone,
/// and otherwise the reason it did not (RX-2), or that no answer to this check
/// can show it (RX-4, RX-5).
fn mark_retested(
    tx: &rusqlite::Transaction<'_>,
    findings: &[NewFinding],
    retests: &[ScanRetest],
) -> Result<(), StoreError> {
    let at = now_millis()?;
    let seen: std::collections::HashSet<(String, bool)> = findings
        .iter()
        .map(|f| (identity(f), f.severity == ScanSeverity::Info))
        .collect();
    for retest in retests {
        let key = place_identity(&retest.place);
        let issue: Option<(i64, String)> = tx
            .prepare_cached("SELECT id, severity FROM scan_issue WHERE identity = ?1")
            .map_err(map_sqlite_err)?
            .query_row([&key], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((id, severity)) = issue else {
            continue;
        };
        // The same rule as `as_bad_sql`: a note is no sighting of a problem.
        let note = severity == severity_text(ScanSeverity::Info);
        if seen.contains(&(key.clone(), false)) || (note && seen.contains(&(key, true))) {
            continue;
        }
        let mut raised = tx
            .prepare_cached(
                "SELECT exchange_id FROM scan_occurrence
                  WHERE issue_id = ?1 AND exchange_id IS NOT NULL
                    AND (severity <> 'info' OR ?2)",
            )
            .map_err(map_sqlite_err)?;
        let raised: std::collections::HashSet<i64> = raised
            .query_map(rusqlite::params![id, note], |r| r.get(0))
            .map_err(map_sqlite_err)?
            .collect::<Result<_, _>>()
            .map_err(map_sqlite_err)?;
        let (unproven, note) = match retest.verdict(&raised) {
            Verdict::Gone => {
                tx.prepare_cached(
                    "UPDATE scan_issue SET retest_clean_at = ?2, retest_note = NULL,
                            retest_unproven = 0 WHERE id = ?1",
                )
                .map_err(map_sqlite_err)?
                .execute(rusqlite::params![id, at])
                .map_err(map_sqlite_err)?;
                continue;
            }
            Verdict::Unproven => (true, None),
            Verdict::NotRetested(why) => (false, Some(why)),
        };
        // An issue an earlier scan showed to be gone, or the tester marked as
        // fixed, stays as it is.
        tx.prepare_cached(
            "UPDATE scan_issue SET retest_note = ?2, retest_unproven = ?3
              WHERE id = ?1 AND retest_clean_at IS NULL AND fixed_at IS NULL",
        )
        .map_err(map_sqlite_err)?
        .execute(rusqlite::params![id, note, unproven])
        .map_err(map_sqlite_err)?;
    }
    Ok(())
}

/// Checks whose detail names the parameter in backquotes, for reading the
/// point back out of a finding stored before 0.12.0.
const PARAM_KINDS: &[&str] = &[
    "reflected-input",
    "sql-error",
    "open-redirect",
    "template-injection",
    "path-traversal",
    "command-injection",
    "header-injection",
    "ssrf-oob",
    "command-injection-oob",
];

/// The first `quoted` name in a detail text.
fn first_backquoted(text: &str) -> Option<String> {
    let start = text.find('`')? + 1;
    let len = text[start..].find('`')?;
    let name = &text[start..start + len];
    (!name.is_empty()).then(|| name.to_owned())
}

/// The point of a finding stored before 0.12.0, read from where that build
/// put it: the parameter in the detail, the cookie name as the evidence, the
/// header name before the colon of the evidence.
fn legacy_point(kind: &str, detail: &str, evidence: Option<&str>) -> Option<ScanPoint> {
    if PARAM_KINDS.contains(&kind) {
        return first_backquoted(detail).map(|name| ScanPoint {
            kind: ScanPointKind::Param,
            name,
        });
    }
    if kind.starts_with("cookie-") {
        return evidence.filter(|e| !e.is_empty()).map(|name| ScanPoint {
            kind: ScanPointKind::Cookie,
            name: name.to_owned(),
        });
    }
    if kind == "version-disclosure" {
        return evidence
            .and_then(|e| e.split_once(':'))
            .map(|(name, _)| ScanPoint {
                kind: ScanPointKind::Header,
                name: name.trim().to_owned(),
            });
    }
    if kind == "session-token-in-url" {
        return evidence.and_then(first_backquoted).map(|name| ScanPoint {
            kind: ScanPointKind::Param,
            name,
        });
    }
    None
}

/// Brings the rows of the 0.11.0 table into issues and occurrences, once.
/// Idempotent: the `scan_import` flag is set in the same transaction.
pub(crate) fn import_legacy(conn: &mut rusqlite::Connection) -> Result<(), StoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    let done: i64 = tx
        .query_row("SELECT done FROM scan_import WHERE id = 1", [], |r| {
            r.get(0)
        })
        .map_err(map_sqlite_err)?;
    if done == 1 {
        return Ok(());
    }
    let rows = {
        let mut stmt = tx
            .prepare(
                "SELECT f.kind, f.severity, f.confidence, f.title, f.detail, f.remediation,
                        f.host, f.path, f.exchange_id, f.evidence, f.created_at,
                        e.scheme, e.port
                   FROM scan_finding f LEFT JOIN exchange e ON e.id = f.exchange_id
                  ORDER BY f.id",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<i64>>(12)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?
    };
    for (kind, sev, conf, title, detail, remediation, host, path, ex, evidence, at, sch, port) in
        rows
    {
        let point = legacy_point(&kind, &detail, evidence.as_deref());
        let f = NewFinding {
            severity: severity_of(&sev).ok_or(StoreError::Corrupt)?,
            confidence: confidence_of(&conf).ok_or(StoreError::Corrupt)?,
            kind,
            title,
            detail,
            remediation,
            scheme: sch.as_deref().and_then(scheme_of),
            host,
            port: port.and_then(|p| u16::try_from(p).ok()),
            path,
            point,
            exchange_id: ex,
            evidence,
            evidence_exchange_id: None,
            observed_at: None,
        };
        // Keep the old row's time as when the issue was first seen.
        upsert_issue(&tx, &f, at)?;
    }
    tx.execute("UPDATE scan_import SET done = 1 WHERE id = 1", [])
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)
}

const ISSUE_COLUMNS: &str = "i.id, i.kind, i.severity, i.confidence, i.title, i.detail,
    i.remediation, i.scheme, i.host, i.port, i.path, i.point_kind, i.point_name,
    i.exchange_id, i.evidence, i.dropped, i.created_at, i.last_seen_at,
    (SELECT COUNT(*) FROM scan_occurrence o WHERE o.issue_id = i.id),
    i.retest_clean_at, i.dismissed_at, i.evidence_exchange_id, i.evidence_gone,
    i.retest_note, i.retest_unproven, i.fixed_at";

fn issue_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<ScanIssue, StoreError>> {
    let severity: String = r.get(2)?;
    let confidence: String = r.get(3)?;
    let scheme: String = r.get(7)?;
    let port: Option<i64> = r.get(9)?;
    let point_kind: Option<String> = r.get(11)?;
    let point_name: Option<String> = r.get(12)?;
    let dropped: i64 = r.get(15)?;
    let count: i64 = r.get(18)?;
    let build = || -> Result<ScanIssue, StoreError> {
        let point = match (point_kind, point_name) {
            (Some(k), Some(name)) => Some(ScanPoint {
                kind: point_kind_of(&k).ok_or(StoreError::Corrupt)?,
                name,
            }),
            (None, None) => None,
            _ => return Err(StoreError::Corrupt),
        };
        Ok(ScanIssue {
            id: r.get(0).map_err(map_sqlite_err)?,
            kind: r.get(1).map_err(map_sqlite_err)?,
            severity: severity_of(&severity).ok_or(StoreError::Corrupt)?,
            confidence: confidence_of(&confidence).ok_or(StoreError::Corrupt)?,
            title: r.get(4).map_err(map_sqlite_err)?,
            detail: r.get(5).map_err(map_sqlite_err)?,
            remediation: r.get(6).map_err(map_sqlite_err)?,
            scheme: scheme_of(&scheme),
            host: r.get(8).map_err(map_sqlite_err)?,
            port: port
                .map(|p| u16::try_from(p).map_err(|_| StoreError::Corrupt))
                .transpose()?,
            path: r.get(10).map_err(map_sqlite_err)?,
            point,
            exchange_id: r.get(13).map_err(map_sqlite_err)?,
            evidence: r.get(14).map_err(map_sqlite_err)?,
            occurrences: u32::try_from(count).map_err(|_| StoreError::Corrupt)?,
            occurrences_dropped: u32::try_from(dropped).unwrap_or(u32::MAX),
            created_at: r.get(16).map_err(map_sqlite_err)?,
            last_seen_at: r.get(17).map_err(map_sqlite_err)?,
            retest_clean_at: r.get(19).map_err(map_sqlite_err)?,
            dismissed_at: r.get(20).map_err(map_sqlite_err)?,
            evidence_exchange_id: r.get(21).map_err(map_sqlite_err)?,
            evidence_deleted: r.get::<_, i64>(22).map_err(map_sqlite_err)? != 0,
            retest_note: r.get(23).map_err(map_sqlite_err)?,
            retest_unproven: r.get(24).map_err(map_sqlite_err)?,
            fixed_at: r.get(25).map_err(map_sqlite_err)?,
        })
    };
    Ok(build())
}

impl ProjectDb {
    /// Records findings. Each joins the issue with its identity (see
    /// [`identity`]) as an occurrence; the strongest severity and confidence
    /// seen is kept for the issue and for each occurrence.
    pub fn scan_upsert(&self, findings: &[NewFinding]) -> Result<(), StoreError> {
        if findings.is_empty() {
            return Ok(());
        }
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        upsert_in(&tx, findings)?;
        tx.commit().map_err(map_sqlite_err)
    }

    /// Records what an active scan that is over showed of each place it
    /// re-tested. `findings` are all it raised, each stored by
    /// [`Self::scan_upsert`] when it was. The caller never lists a passive or
    /// out-of-band check.
    pub fn scan_mark_retested(
        &self,
        findings: &[NewFinding],
        retests: &[ScanRetest],
    ) -> Result<(), StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        mark_retested(&tx, findings, retests)?;
        tx.commit().map_err(map_sqlite_err)
    }

    /// Dismisses an issue (dismissed is true), which says that it is no real
    /// issue and so is no longer "marked as fixed", or reopens it, which
    /// clears every mark. The issue and its occurrences stay either way.
    /// `NotFound` when there is no such issue.
    pub fn scan_issue_set_dismissed(
        &self,
        issue_id: i64,
        dismissed: bool,
    ) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let changed = if dismissed {
            writer
                .execute(
                    "UPDATE scan_issue SET dismissed_at = ?1, fixed_at = NULL WHERE id = ?2",
                    rusqlite::params![now_millis()?, issue_id],
                )
                .map_err(map_sqlite_err)?
        } else {
            writer
                .execute(
                    "UPDATE scan_issue SET dismissed_at = NULL, retest_clean_at = NULL,
                            retest_note = NULL, retest_unproven = 0, fixed_at = NULL
                      WHERE id = ?1",
                    [issue_id],
                )
                .map_err(map_sqlite_err)?
        };
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Marks an issue as fixed: the tester checked that it is gone. Unlike a
    /// dismissal, which this takes back, a later sighting as bad as the issue
    /// opens it again. `NotFound` when there is no such issue.
    pub fn scan_issue_mark_fixed(&self, issue_id: i64) -> Result<(), StoreError> {
        let changed = self
            .lock_writer()?
            .execute(
                "UPDATE scan_issue SET fixed_at = ?1, dismissed_at = NULL, retest_note = NULL,
                        retest_unproven = 0 WHERE id = ?2",
                rusqlite::params![now_millis()?, issue_id],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Every issue, worst first, each with its occurrence count.
    pub fn scan_findings(&self) -> Result<Vec<ScanIssue>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(&format!(
                "SELECT {ISSUE_COLUMNS} FROM scan_issue i
                  ORDER BY CASE i.severity
                             WHEN 'high' THEN 0
                             WHEN 'medium' THEN 1
                             WHEN 'low' THEN 2
                             ELSE 3 END, i.id"
            ))
            .map_err(map_sqlite_err)?;
        let rows = stmt.query_map([], issue_row).map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite_err)??);
        }
        Ok(out)
    }

    /// The occurrences of one issue, strongest first, then most recent.
    /// `NotFound` when there is no such issue.
    pub fn scan_occurrences(&self, issue_id: i64) -> Result<Vec<ScanOccurrence>, StoreError> {
        let reader = self.lock_reader()?;
        let found: Option<i64> = reader
            .query_row("SELECT id FROM scan_issue WHERE id = ?1", [issue_id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(map_sqlite_err)?;
        if found.is_none() {
            return Err(StoreError::NotFound);
        }
        let mut stmt = reader
            .prepare_cached(&format!(
                "SELECT id, issue_id, exchange_id, target, severity, confidence, detail,
                        evidence, first_seen_at, last_seen_at, evidence_exchange_id,
                        evidence_gone
                   FROM scan_occurrence o WHERE issue_id = ?1
                  ORDER BY {} DESC, last_seen_at DESC, id DESC",
                rank_sql("o")
            ))
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([issue_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, i64>(11)? != 0,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                issue_id,
                exchange_id,
                target,
                sev,
                conf,
                detail,
                evidence,
                first,
                last,
                evidence_exchange_id,
                evidence_deleted,
            ) = row.map_err(map_sqlite_err)?;
            out.push(ScanOccurrence {
                id,
                issue_id,
                exchange_id,
                target,
                severity: severity_of(&sev).ok_or(StoreError::Corrupt)?,
                confidence: confidence_of(&conf).ok_or(StoreError::Corrupt)?,
                detail,
                evidence,
                first_seen_at: first,
                last_seen_at: last,
                evidence_exchange_id,
                evidence_deleted,
            });
        }
        Ok(out)
    }

    /// Removes every finding: issues, occurrences and the 0.11.0 rows.
    pub fn scan_clear(&self) -> Result<(), StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        tx.execute("DELETE FROM scan_occurrence", [])
            .map_err(map_sqlite_err)?;
        tx.execute("DELETE FROM scan_issue", [])
            .map_err(map_sqlite_err)?;
        tx.execute("DELETE FROM scan_finding", [])
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(kind: &str, path: &str, point: Option<(&str, ScanPointKind)>) -> NewFinding {
        NewFinding {
            kind: kind.into(),
            severity: ScanSeverity::High,
            confidence: ScanConfidence::Firm,
            title: "t".into(),
            detail: "d".into(),
            remediation: "r".into(),
            scheme: Some(Scheme::Http),
            host: "Lab.Test.".into(),
            port: Some(8080),
            path: path.into(),
            point: point.map(|(name, kind)| ScanPoint {
                kind,
                name: name.into(),
            }),
            exchange_id: Some(1),
            evidence: None,
            evidence_exchange_id: None,
            observed_at: None,
        }
    }

    #[test]
    fn paths_lose_query_and_fragment_only() {
        assert_eq!(normalise_path("/a/B?x=1#f"), "/a/B");
        assert_eq!(normalise_path("/a%2Fb"), "/a%2Fb");
        assert_eq!(normalise_path("?x"), "/");
        assert_eq!(normalise_path("http://h:1/p?q"), "/p");
        assert_eq!(normalise_path("https://h"), "/");
        assert_eq!(normalise_path("*"), "*");
    }

    #[test]
    fn query_strings_do_not_split_an_injection_issue() {
        let p = Some(("q", ScanPointKind::Param));
        assert_eq!(
            identity(&f("reflected-input", "/s?q=1", p)),
            identity(&f("reflected-input", "/s?q=2&x=1", p))
        );
    }

    #[test]
    fn distinct_root_causes_stay_distinct() {
        let q = Some(("q", ScanPointKind::Param));
        let base = identity(&f("reflected-input", "/s?q=1", q));
        // Another parameter, path, kind, port or scheme is another issue.
        assert_ne!(
            base,
            identity(&f(
                "reflected-input",
                "/s?q=1",
                Some(("Q", ScanPointKind::Param))
            ))
        );
        assert_ne!(base, identity(&f("reflected-input", "/t?q=1", q)));
        assert_ne!(base, identity(&f("sql-error", "/s?q=1", q)));
        let mut other_port = f("reflected-input", "/s?q=1", q);
        other_port.port = Some(9090);
        assert_ne!(base, identity(&other_port));
        let mut other_scheme = f("reflected-input", "/s?q=1", q);
        other_scheme.scheme = Some(Scheme::Https);
        assert_ne!(base, identity(&other_scheme));
        // A parameter and a header of the same name are different inputs.
        assert_ne!(
            base,
            identity(&f(
                "reflected-input",
                "/s?q=1",
                Some(("q", ScanPointKind::Header))
            ))
        );
        // Two cookies with the same weakness are two issues.
        assert_ne!(
            identity(&f(
                "cookie-no-httponly",
                "/",
                Some(("a", ScanPointKind::Cookie))
            )),
            identity(&f(
                "cookie-no-httponly",
                "/",
                Some(("b", ScanPointKind::Cookie))
            ))
        );
    }

    #[test]
    fn origin_wide_checks_ignore_the_path_and_the_default_port_is_one_origin() {
        assert_eq!(
            identity(&f("clickjacking", "/a?x", None)),
            identity(&f("clickjacking", "/b", None))
        );
        let mut implicit = f("clickjacking", "/", None);
        implicit.port = None;
        let mut explicit = f("clickjacking", "/", None);
        explicit.port = Some(80);
        assert_eq!(identity(&implicit), identity(&explicit));
        // A page-content check stays per path.
        assert_ne!(
            identity(&f("error-disclosure", "/a", None)),
            identity(&f("error-disclosure", "/b", None))
        );
        // A header name is compared without case.
        assert_eq!(
            identity(&f(
                "version-disclosure",
                "/",
                Some(("Server", ScanPointKind::Header))
            )),
            identity(&f(
                "version-disclosure",
                "/x",
                Some(("server", ScanPointKind::Header))
            ))
        );
    }

    #[test]
    fn hosts_compare_without_case_or_trailing_dot() {
        let mut a = f("clickjacking", "/", None);
        a.host = "lab.test".into();
        assert_eq!(identity(&a), identity(&f("clickjacking", "/", None)));
    }

    #[test]
    fn legacy_points_are_read_from_where_0_11_put_them() {
        assert_eq!(
            legacy_point("reflected-input", "The value of `q` came back", None),
            Some(ScanPoint {
                kind: ScanPointKind::Param,
                name: "q".into()
            })
        );
        assert_eq!(
            legacy_point("cookie-no-secure", "x", Some("sid")),
            Some(ScanPoint {
                kind: ScanPointKind::Cookie,
                name: "sid".into()
            })
        );
        assert_eq!(
            legacy_point("version-disclosure", "x", Some("server: nginx/1.2")),
            Some(ScanPoint {
                kind: ScanPointKind::Header,
                name: "server".into()
            })
        );
        assert_eq!(
            legacy_point("session-token-in-url", "x", Some("query parameter `sid`")),
            Some(ScanPoint {
                kind: ScanPointKind::Param,
                name: "sid".into()
            })
        );
        assert_eq!(legacy_point("clickjacking", "`x`", None), None);
        assert_eq!(legacy_point("sql-error", "no quotes", None), None);
    }
}
