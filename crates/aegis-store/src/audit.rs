// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Tamper-evident hash chaining, rotation, and verification for `audit_log` (SEC-3).

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use aegis_model::ProjectId;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::{
    db::{ensure_dir_0700, now_millis},
    error::{StoreError, map_sqlite_err},
    store::{AuditActor, AuditEvent, AuditOutcome},
};

/// Maximum live `audit_log` rows before automatic rotation moves older entries
/// into an archived segment file.
pub const MAX_LIVE_AUDIT_ENTRIES: usize = 10_000;
/// Live entries retained after an automatic rotation.
pub const DEFAULT_KEEP_LIVE_AUDIT_ENTRIES: usize = 2_000;

const ARCHIVE_DIR: &str = "audit-archive";
const GENESIS_HASH: &str = "GENESIS";

/// Summary of one rotated audit log archive segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditArchiveSummary {
    pub id: i64,
    pub min_id: i64,
    pub max_id: i64,
    pub entry_count: u64,
    pub first_at: i64,
    pub last_at: i64,
    pub first_hash: String,
    pub last_hash: String,
    pub file_name: String,
    pub file_sha256: String,
    pub created_at: i64,
}

/// Summary returned by [`crate::Store::verify_audit_log`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerification {
    pub archived_files: usize,
    pub archived_entries: u64,
    pub live_entries: u64,
    pub unhashed_legacy_entries: u64,
    pub head_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChainRow {
    id: i64,
    at: i64,
    actor: AuditActor,
    action: String,
    project_id: Option<ProjectId>,
    operation_id: Option<String>,
    approval_ref: Option<String>,
    outcome: AuditOutcome,
    prev_hash: String,
    entry_hash: String,
}

fn feed_str(hasher: &mut Sha256, value: &str) {
    let bytes = value.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

fn feed_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        None => hasher.update([0u8]),
        Some(v) => {
            hasher.update([1u8]);
            feed_str(hasher, v);
        }
    }
}

struct HashFields<'a> {
    id: i64,
    at: i64,
    actor: AuditActor,
    action: &'a str,
    project_id: Option<&'a str>,
    operation_id: Option<&'a str>,
    approval_ref: Option<&'a str>,
    outcome: AuditOutcome,
    prev_hash: &'a str,
}

fn compute_hash(fields: &HashFields<'_>) -> String {
    let mut h = Sha256::new();
    h.update(b"aegis-audit-v1\0");
    h.update(fields.id.to_be_bytes());
    h.update(fields.at.to_be_bytes());
    feed_str(&mut h, fields.actor.as_str());
    feed_str(&mut h, fields.action);
    feed_opt_str(&mut h, fields.project_id);
    feed_opt_str(&mut h, fields.operation_id);
    feed_opt_str(&mut h, fields.approval_ref);
    feed_str(&mut h, fields.outcome.as_str());
    feed_str(&mut h, fields.prev_hash);
    hex_lower(&h.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_opt_json_str(out: &mut String, value: Option<&str>) {
    match value {
        None => out.push_str("null"),
        Some(s) => write_json_str(out, s),
    }
}

fn serialize_jsonl_row(row: &ChainRow) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(256);
    let _ = write!(out, "{{\"id\":{},\"at\":{},\"actor\":", row.id, row.at);
    write_json_str(&mut out, row.actor.as_str());
    out.push_str(",\"action\":");
    write_json_str(&mut out, &row.action);
    out.push_str(",\"project_id\":");
    write_opt_json_str(&mut out, row.project_id.as_ref().map(ProjectId::as_str));
    out.push_str(",\"operation_id\":");
    write_opt_json_str(&mut out, row.operation_id.as_deref());
    out.push_str(",\"approval_ref\":");
    write_opt_json_str(&mut out, row.approval_ref.as_deref());
    out.push_str(",\"outcome\":");
    write_json_str(&mut out, row.outcome.as_str());
    out.push_str(",\"prev_hash\":");
    write_json_str(&mut out, &row.prev_hash);
    out.push_str(",\"entry_hash\":");
    write_json_str(&mut out, &row.entry_hash);
    out.push('}');
    out
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(line: &'a str) -> Self {
        Self {
            bytes: line.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), StoreError> {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(StoreError::Corrupt)
        }
    }

    fn expect_key(&mut self, key: &str) -> Result<(), StoreError> {
        let parsed = self.parse_str()?;
        if parsed != key {
            return Err(StoreError::Corrupt);
        }
        self.expect_byte(b':')
    }

    fn parse_i64(&mut self) -> Result<i64, StoreError> {
        self.skip_ws();
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(StoreError::Corrupt);
        }
        let s =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| StoreError::Corrupt)?;
        s.parse::<i64>().map_err(|_| StoreError::Corrupt)
    }

    fn parse_str(&mut self) -> Result<String, StoreError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or(StoreError::Corrupt)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or(StoreError::Corrupt)?;
                        self.pos += 4;
                        let hex_str = std::str::from_utf8(hex).map_err(|_| StoreError::Corrupt)?;
                        let code =
                            u32::from_str_radix(hex_str, 16).map_err(|_| StoreError::Corrupt)?;
                        let ch = char::from_u32(code).ok_or(StoreError::Corrupt)?;
                        out.push(ch);
                    }
                    _ => return Err(StoreError::Corrupt),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| StoreError::Corrupt)?;
                let ch = rest.chars().next().ok_or(StoreError::Corrupt)?;
                if (ch as u32) < 0x20 {
                    return Err(StoreError::Corrupt);
                }
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(StoreError::Corrupt)
    }

    fn parse_opt_str(&mut self) -> Result<Option<String>, StoreError> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(None)
        } else {
            Ok(Some(self.parse_str()?))
        }
    }

    fn finish(&mut self) -> Result<(), StoreError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(StoreError::Corrupt)
        }
    }
}

fn parse_jsonl_row(line: &str) -> Result<ChainRow, StoreError> {
    let mut p = Parser::new(line);
    p.expect_byte(b'{')?;
    p.expect_key("id")?;
    let id = p.parse_i64()?;
    p.expect_byte(b',')?;
    p.expect_key("at")?;
    let at = p.parse_i64()?;
    p.expect_byte(b',')?;
    p.expect_key("actor")?;
    let actor_raw = p.parse_str()?;
    let actor = AuditActor::from_db(&actor_raw)?;
    p.expect_byte(b',')?;
    p.expect_key("action")?;
    let action = p.parse_str()?;
    p.expect_byte(b',')?;
    p.expect_key("project_id")?;
    let project_id = match p.parse_opt_str()? {
        None => None,
        Some(raw) => Some(ProjectId::parse(&raw).ok_or(StoreError::Corrupt)?),
    };
    p.expect_byte(b',')?;
    p.expect_key("operation_id")?;
    let operation_id = p.parse_opt_str()?;
    p.expect_byte(b',')?;
    p.expect_key("approval_ref")?;
    let approval_ref = p.parse_opt_str()?;
    p.expect_byte(b',')?;
    p.expect_key("outcome")?;
    let outcome_raw = p.parse_str()?;
    let outcome = AuditOutcome::from_db(&outcome_raw)?;
    p.expect_byte(b',')?;
    p.expect_key("prev_hash")?;
    let prev_hash = p.parse_str()?;
    p.expect_byte(b',')?;
    p.expect_key("entry_hash")?;
    let entry_hash = p.parse_str()?;
    p.expect_byte(b'}')?;
    p.finish()?;
    Ok(ChainRow {
        id,
        at,
        actor,
        action,
        project_id,
        operation_id,
        approval_ref,
        outcome,
        prev_hash,
        entry_hash,
    })
}

fn row_from_sql(row: &rusqlite::Row<'_>) -> Result<ChainRow, rusqlite::Error> {
    let id: i64 = row.get(0)?;
    let at: i64 = row.get(1)?;
    let actor_raw: String = row.get(2)?;
    let action: String = row.get(3)?;
    let project_raw: Option<String> = row.get(4)?;
    let operation_id: Option<String> = row.get(5)?;
    let approval_ref: Option<String> = row.get(6)?;
    let outcome_raw: String = row.get(7)?;
    let prev_hash: String = row.get(8)?;
    let entry_hash: String = row.get(9)?;
    let actor = AuditActor::from_db(&actor_raw).map_err(|_| {
        rusqlite::Error::InvalidColumnType(2, "actor".into(), rusqlite::types::Type::Text)
    })?;
    let outcome = AuditOutcome::from_db(&outcome_raw).map_err(|_| {
        rusqlite::Error::InvalidColumnType(7, "outcome".into(), rusqlite::types::Type::Text)
    })?;
    let project_id = match project_raw {
        None => None,
        Some(raw) => Some(ProjectId::parse(&raw).ok_or_else(|| {
            rusqlite::Error::InvalidColumnType(4, "project_id".into(), rusqlite::types::Type::Text)
        })?),
    };
    Ok(ChainRow {
        id,
        at,
        actor,
        action,
        project_id,
        operation_id,
        approval_ref,
        outcome,
        prev_hash,
        entry_hash,
    })
}

fn validate_archive_filename(name: &str) -> Result<(), StoreError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.ends_with(".jsonl")
    {
        return Err(StoreError::Corrupt);
    }
    Ok(())
}

/// Appends one entry to `audit_log` inside an `IMMEDIATE` transaction, linking
/// its SHA-256 hash to the previous chain head. Automatically rotates older
/// entries when live count exceeds [`MAX_LIVE_AUDIT_ENTRIES`].
pub(crate) fn append_audit(
    conn: &mut Connection,
    root: &Path,
    at: i64,
    event: &AuditEvent,
) -> Result<(), StoreError> {
    let live_count: usize = {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let (last_id, last_hash): (i64, String) = tx
            .query_row(
                "SELECT last_id, last_hash FROM audit_chain_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?
            .ok_or(StoreError::Corrupt)?;
        let max_live_id: i64 = tx
            .query_row("SELECT COALESCE(MAX(id), 0) FROM audit_log", [], |r| {
                r.get(0)
            })
            .map_err(map_sqlite_err)?;
        let next_id = last_id
            .max(max_live_id)
            .checked_add(1)
            .ok_or(StoreError::Database)?;
        let prev_hash = if last_hash.is_empty() {
            GENESIS_HASH.to_owned()
        } else {
            last_hash
        };
        let project_str = event.project_id.as_ref().map(ProjectId::as_str);
        let entry_hash = compute_hash(&HashFields {
            id: next_id,
            at,
            actor: event.actor,
            action: &event.action,
            project_id: project_str,
            operation_id: event.operation_id.as_deref(),
            approval_ref: event.approval_ref.as_deref(),
            outcome: event.outcome,
            prev_hash: &prev_hash,
        });
        tx.execute(
            "INSERT INTO audit_log
                (id, at, actor, action, project_id, operation_id, approval_ref, outcome, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                next_id,
                at,
                event.actor.as_str(),
                event.action,
                project_str,
                event.operation_id,
                event.approval_ref,
                event.outcome.as_str(),
                prev_hash,
                entry_hash,
            ],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE audit_chain_state SET last_id = ?1, last_hash = ?2 WHERE id = 1",
            rusqlite::params![next_id, entry_hash],
        )
        .map_err(map_sqlite_err)?;
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        usize::try_from(count).unwrap_or(usize::MAX)
    };
    if live_count > MAX_LIVE_AUDIT_ENTRIES {
        let _ = rotate(conn, root, DEFAULT_KEEP_LIVE_AUDIT_ENTRIES)?;
    }
    Ok(())
}

/// Rotates oldest live `audit_log` rows into a sealed JSONL archive file under
/// `<root>/audit-archive/`, keeping at most `keep_recent` live entries.
pub(crate) fn rotate(
    conn: &mut Connection,
    root: &Path,
    keep_recent: usize,
) -> Result<Option<AuditArchiveSummary>, StoreError> {
    let created_at = now_millis()?;
    let archive_dir = root.join(ARCHIVE_DIR);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    let total_i64: i64 = tx
        .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
        .map_err(map_sqlite_err)?;
    let total = usize::try_from(total_i64).map_err(|_| StoreError::Corrupt)?;
    if total <= keep_recent {
        return Ok(None);
    }
    let to_archive = total - keep_recent;

    let mut rows = Vec::with_capacity(to_archive);
    {
        let mut stmt = tx
            .prepare(
                "SELECT id, at, actor, action, project_id, operation_id, approval_ref, outcome, prev_hash, entry_hash
                 FROM audit_log ORDER BY id ASC LIMIT ?1",
            )
            .map_err(map_sqlite_err)?;
        let iter = stmt
            .query_map(
                [i64::try_from(to_archive).map_err(|_| StoreError::Database)?],
                row_from_sql,
            )
            .map_err(map_sqlite_err)?;
        for item in iter {
            rows.push(item.map_err(map_sqlite_err)?);
        }
    }
    let (Some(first), Some(last)) = (rows.first(), rows.last()) else {
        return Ok(None);
    };
    let min_id = first.id;
    let max_id = last.id;
    let first_at = first.at;
    let last_at = last.at;
    let first_hash = first.entry_hash.clone();
    let last_hash = last.entry_hash.clone();
    let entry_count = u64::try_from(rows.len()).map_err(|_| StoreError::Database)?;

    let mut payload = String::new();
    for r in &rows {
        payload.push_str(&serialize_jsonl_row(r));
        payload.push('\n');
    }
    let file_sha256 = sha256_hex(payload.as_bytes());
    let file_name = format!("audit-{min_id:012}-{max_id:012}.jsonl");

    ensure_dir_0700(&archive_dir)?;
    let final_path = archive_dir.join(&file_name);
    if let Ok(meta) = fs::symlink_metadata(&final_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StoreError::UnsafePermissions);
        }
        let registered: bool = tx
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM audit_archive WHERE file_name = ?1)",
                [&file_name],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if registered {
            return Err(StoreError::Corrupt);
        }
        // Crash recovery: an unreferenced file left by a crash between rename
        // and commit can be safely replaced.
        fs::remove_file(&final_path)?;
    }
    let temp_path = archive_dir.join(format!(".tmp-{file_name}-{}", uuid::Uuid::new_v4()));
    let write_res = (|| -> Result<(), StoreError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)?;
        f.write_all(payload.as_bytes())?;
        f.sync_all()?;
        fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp_path, &final_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(err.into());
    }
    if let Ok(dir_handle) = File::open(&archive_dir) {
        let _ = dir_handle.sync_all();
    }

    let archive_id = (|| -> Result<i64, StoreError> {
        tx.execute(
            "INSERT INTO audit_archive
                (min_id, max_id, entry_count, first_at, last_at, first_hash, last_hash, file_name, file_sha256, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                min_id,
                max_id,
                i64::try_from(entry_count).map_err(|_| StoreError::Database)?,
                first_at,
                last_at,
                first_hash,
                last_hash,
                file_name,
                file_sha256,
                created_at,
            ],
        )
        .map_err(map_sqlite_err)?;
        let archive_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT OR REPLACE INTO audit_rotation_gate (id, allow_until_id) VALUES (1, ?1)",
            [max_id],
        )
        .map_err(map_sqlite_err)?;
        tx.execute("DELETE FROM audit_log WHERE id <= ?1", [max_id])
            .map_err(map_sqlite_err)?;
        tx.execute("DELETE FROM audit_rotation_gate", [])
            .map_err(map_sqlite_err)?;
        Ok(archive_id)
    })();
    let archive_id = match archive_id {
        Ok(id) => id,
        Err(err) => {
            let _ = fs::remove_file(&final_path);
            return Err(err);
        }
    };
    if let Err(err) = tx.commit() {
        let _ = fs::remove_file(&final_path);
        return Err(map_sqlite_err(err));
    }

    Ok(Some(AuditArchiveSummary {
        id: archive_id,
        min_id,
        max_id,
        entry_count,
        first_at,
        last_at,
        first_hash,
        last_hash,
        file_name,
        file_sha256,
        created_at,
    }))
}

pub(crate) fn archives(conn: &Connection) -> Result<Vec<AuditArchiveSummary>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, min_id, max_id, entry_count, first_at, last_at, first_hash, last_hash, file_name, file_sha256, created_at
             FROM audit_archive ORDER BY min_id ASC, id ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |r| {
            let entry_count: i64 = r.get(3)?;
            Ok(AuditArchiveSummary {
                id: r.get(0)?,
                min_id: r.get(1)?,
                max_id: r.get(2)?,
                entry_count: u64::try_from(entry_count).unwrap_or(0),
                first_at: r.get(4)?,
                last_at: r.get(5)?,
                first_hash: r.get(6)?,
                last_hash: r.get(7)?,
                file_name: r.get(8)?,
                file_sha256: r.get(9)?,
                created_at: r.get(10)?,
            })
        })
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(map_sqlite_err)?);
    }
    Ok(out)
}

struct ChainVerifier {
    expected_next_id: i64,
    legacy_max_id: i64,
    expected_prev_hash: Option<String>,
    last_id: i64,
    last_hash: String,
    unhashed_legacy: u64,
}

impl ChainVerifier {
    fn new(legacy_max_id: i64) -> Self {
        Self {
            expected_next_id: 1,
            legacy_max_id,
            expected_prev_hash: None,
            last_id: 0,
            last_hash: String::new(),
            unhashed_legacy: 0,
        }
    }

    fn feed(&mut self, row: &ChainRow) -> Result<(), StoreError> {
        if row.id != self.expected_next_id {
            return Err(StoreError::Corrupt);
        }
        self.expected_next_id = row.id.checked_add(1).ok_or(StoreError::Corrupt)?;
        self.last_id = row.id;

        if row.entry_hash.is_empty() && row.prev_hash.is_empty() {
            if self.expected_prev_hash.is_some() || row.id > self.legacy_max_id {
                return Err(StoreError::Corrupt);
            }
            self.unhashed_legacy = self.unhashed_legacy.saturating_add(1);
            return Ok(());
        }

        let expected_prev = self.expected_prev_hash.as_deref().unwrap_or(GENESIS_HASH);
        if row.prev_hash != expected_prev {
            return Err(StoreError::Corrupt);
        }
        let expected_hash = compute_hash(&HashFields {
            id: row.id,
            at: row.at,
            actor: row.actor,
            action: &row.action,
            project_id: row.project_id.as_ref().map(ProjectId::as_str),
            operation_id: row.operation_id.as_deref(),
            approval_ref: row.approval_ref.as_deref(),
            outcome: row.outcome,
            prev_hash: &row.prev_hash,
        });
        if row.entry_hash != expected_hash {
            return Err(StoreError::Corrupt);
        }
        self.expected_prev_hash = Some(row.entry_hash.clone());
        self.last_hash = row.entry_hash.clone();
        Ok(())
    }
}

/// Verifies all archived audit segments and all live `audit_log` rows against
/// their SHA-256 hash chain and `audit_chain_state`.
pub(crate) fn verify_audit_log_conn(
    conn: &Connection,
    root: &Path,
) -> Result<AuditVerification, StoreError> {
    let gate_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM audit_rotation_gate", [], |r| r.get(0))
        .map_err(map_sqlite_err)?;
    if gate_count != 0 {
        return Err(StoreError::Corrupt);
    }

    let (state_id, state_hash, legacy_max_id): (i64, String, i64) = conn
        .query_row(
            "SELECT last_id, last_hash, legacy_max_id FROM audit_chain_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?
        .ok_or(StoreError::Corrupt)?;

    let archived = archives(conn)?;
    let mut verifier = ChainVerifier::new(legacy_max_id);
    let mut archived_entries: u64 = 0;

    if !archived.is_empty() {
        let archive_dir = root.join(ARCHIVE_DIR);
        let dir_meta = fs::symlink_metadata(&archive_dir).map_err(|_| StoreError::Corrupt)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(StoreError::UnsafePermissions);
        }
        if dir_meta.permissions().mode() & 0o777 != 0o700 {
            return Err(StoreError::UnsafePermissions);
        }

        for seg in &archived {
            validate_archive_filename(&seg.file_name)?;
            let path = archive_dir.join(&seg.file_name);
            let meta = fs::symlink_metadata(&path).map_err(|_| StoreError::Corrupt)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(StoreError::UnsafePermissions);
            }
            if meta.permissions().mode() & 0o777 != 0o600 {
                return Err(StoreError::UnsafePermissions);
            }
            let bytes = fs::read(&path).map_err(|_| StoreError::Corrupt)?;
            if sha256_hex(&bytes) != seg.file_sha256 {
                return Err(StoreError::Corrupt);
            }
            let text = std::str::from_utf8(&bytes).map_err(|_| StoreError::Corrupt)?;
            let mut seg_rows = Vec::new();
            for line in text.lines() {
                if line.is_empty() {
                    return Err(StoreError::Corrupt);
                }
                let row = parse_jsonl_row(line)?;
                verifier.feed(&row)?;
                seg_rows.push(row);
            }
            let actual_count = u64::try_from(seg_rows.len()).map_err(|_| StoreError::Corrupt)?;
            if actual_count == 0 || actual_count != seg.entry_count {
                return Err(StoreError::Corrupt);
            }
            let (Some(first), Some(last)) = (seg_rows.first(), seg_rows.last()) else {
                return Err(StoreError::Corrupt);
            };
            if first.id != seg.min_id
                || last.id != seg.max_id
                || first.at != seg.first_at
                || last.at != seg.last_at
                || first.entry_hash != seg.first_hash
                || last.entry_hash != seg.last_hash
            {
                return Err(StoreError::Corrupt);
            }
            archived_entries = archived_entries.saturating_add(actual_count);
        }
    }

    let mut stmt = conn
        .prepare(
            "SELECT id, at, actor, action, project_id, operation_id, approval_ref, outcome, prev_hash, entry_hash
             FROM audit_log ORDER BY id ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt.query_map([], row_from_sql).map_err(map_sqlite_err)?;
    let mut live_entries: u64 = 0;
    for item in rows {
        let row = item.map_err(map_sqlite_err)?;
        verifier.feed(&row)?;
        live_entries = live_entries.saturating_add(1);
    }

    if state_id != verifier.last_id || state_hash != verifier.last_hash {
        return Err(StoreError::Corrupt);
    }

    Ok(AuditVerification {
        archived_files: archived.len(),
        archived_entries,
        live_entries,
        unhashed_legacy_entries: verifier.unhashed_legacy,
        head_hash: verifier.last_hash,
    })
}
