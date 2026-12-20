// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Scan findings, saved per project. One row per kind of issue at a host and
//! path: seeing the same issue again updates that row rather than piling up.

use aegis_model::{ScanConfidence, ScanIssue, ScanSeverity};
use rusqlite::TransactionBehavior;

use crate::{
    ProjectDb,
    db::now_millis,
    error::{StoreError, map_sqlite_err},
};

/// A finding to record. The store adds the id and the time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFinding {
    pub kind: String,
    pub severity: ScanSeverity,
    pub confidence: ScanConfidence,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    pub host: String,
    pub path: String,
    pub exchange_id: Option<i64>,
    pub evidence: Option<String>,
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

impl ProjectDb {
    /// Records findings, replacing any with the same kind, host and path. The
    /// highest severity and confidence seen for a kind at a location is kept.
    pub fn scan_upsert(&self, findings: &[NewFinding]) -> Result<(), StoreError> {
        if findings.is_empty() {
            return Ok(());
        }
        let at = now_millis()?;
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        {
            let mut insert = tx
                .prepare_cached(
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
                     WHERE (CASE excluded.severity WHEN 'high' THEN 12 WHEN 'medium' THEN 8 WHEN 'low' THEN 4 ELSE 0 END + CASE excluded.confidence WHEN 'certain' THEN 2 WHEN 'firm' THEN 1 ELSE 0 END)
                        >= (CASE scan_finding.severity WHEN 'high' THEN 12 WHEN 'medium' THEN 8 WHEN 'low' THEN 4 ELSE 0 END + CASE scan_finding.confidence WHEN 'certain' THEN 2 WHEN 'firm' THEN 1 ELSE 0 END)",
                )
                .map_err(map_sqlite_err)?;
            for f in findings {
                insert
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
            }
        }
        tx.commit().map_err(map_sqlite_err)
    }

    /// Every finding, worst first.
    pub fn scan_findings(&self) -> Result<Vec<ScanIssue>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT id, kind, severity, confidence, title, detail, remediation,
                        host, path, exchange_id, evidence, created_at
                   FROM scan_finding
                  ORDER BY CASE severity
                             WHEN 'high' THEN 0
                             WHEN 'medium' THEN 1
                             WHEN 'low' THEN 2
                             ELSE 3 END, id",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, i64>(11)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                kind,
                severity,
                confidence,
                title,
                detail,
                remediation,
                host,
                path,
                ex,
                ev,
                at,
            ) = row.map_err(map_sqlite_err)?;
            out.push(ScanIssue {
                id,
                kind,
                severity: severity_of(&severity).ok_or(StoreError::Corrupt)?,
                confidence: confidence_of(&confidence).ok_or(StoreError::Corrupt)?,
                title,
                detail,
                remediation,
                host,
                path,
                exchange_id: ex,
                evidence: ev,
                created_at: at,
            });
        }
        Ok(out)
    }

    /// Removes every finding.
    pub fn scan_clear(&self) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        writer
            .execute("DELETE FROM scan_finding", [])
            .map_err(map_sqlite_err)?;
        Ok(())
    }
}
