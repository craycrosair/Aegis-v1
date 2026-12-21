// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use aegis_model::{Project, ProjectId, ProjectSettings};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use crate::{
    audit::{
        AuditArchiveSummary, AuditVerification, append_audit, archives, rotate,
        verify_audit_log_conn,
    },
    db::{
        APP_MIGRATIONS, APP_SCHEMA_VERSION, PROJECT_MIGRATIONS, PROJECT_SCHEMA_VERSION,
        create_new_dir_0700, create_new_file_0600, ensure_dir_0700, ensure_file_0600, now_millis,
        open_and_migrate, open_reader, run_check_pragma, verify_existing_dir_0700,
        verify_existing_file_0600,
    },
    error::{StoreError, map_sqlite_err},
    project_db::ProjectDb,
};

pub(crate) const MAX_PROJECT_NAME_CHARS: usize = 100;

/// Actor recorded in the application audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditActor {
    Operator,
    Agent,
    System,
}

impl AuditActor {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Agent => "agent",
            Self::System => "system",
        }
    }

    pub(crate) fn from_db(value: &str) -> Result<Self, StoreError> {
        match value {
            "operator" => Ok(Self::Operator),
            "agent" => Ok(Self::Agent),
            "system" => Ok(Self::System),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Outcome recorded in the application audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Ok,
    Denied,
    Failed,
}

impl AuditOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Failed => "failed",
        }
    }

    pub(crate) fn from_db(value: &str) -> Result<Self, StoreError> {
        match value {
            "ok" => Ok(Self::Ok),
            "denied" => Ok(Self::Denied),
            "failed" => Ok(Self::Failed),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Event input written to the append-only audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub actor: AuditActor,
    pub action: String,
    pub project_id: Option<ProjectId>,
    pub operation_id: Option<String>,
    pub approval_ref: Option<String>,
    pub outcome: AuditOutcome,
}

/// Persisted entry read from the append-only audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub at: i64,
    pub actor: AuditActor,
    pub action: String,
    pub project_id: Option<ProjectId>,
    pub operation_id: Option<String>,
    pub approval_ref: Option<String>,
    pub outcome: AuditOutcome,
}

/// Application registry and audit log store backed by `<root>/app.db`.
const TRASH: &str = ".trash-";

/// The operating system releases the lock when the file is closed, so a crashed
/// process leaves nothing to clean up. Verifies the opened handle is the same
/// regular 0600 file checked before opening (SEC-1 F3).
fn lock_directory(root: &Path) -> Result<fs::File, StoreError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let path = root.join("lock");
    ensure_file_0600(&path)?;
    let before = fs::symlink_metadata(&path)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(StoreError::UnsafePermissions);
    }
    let file = fs::File::options().write(true).open(&path)?;
    let after = file.metadata()?;
    if after.dev() != before.dev()
        || after.ino() != before.ino()
        || !after.is_file()
        || (after.permissions().mode() & 0o777) != 0o600
    {
        return Err(StoreError::UnsafePermissions);
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(StoreError::InUse),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Settles a deletion that was interrupted: files go back if the project is
/// still registered and are removed if it is not.
fn finish_deletions(conn: &Connection, projects_dir: &Path) -> Result<(), StoreError> {
    for entry in fs::read_dir(projects_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_prefix(TRASH))
            .and_then(ProjectId::parse)
        else {
            continue;
        };
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let registered: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM project WHERE id = ?1)",
                [id.as_str()],
                |row| row.get(0),
            )
            .map_err(map_sqlite_err)?;
        if registered {
            fs::rename(entry.path(), projects_dir.join(id.as_str()))?;
        } else {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

pub struct Store {
    /// Held for as long as the store is open: one process per data directory.
    _lock: fs::File,
    root: PathBuf,
    projects_dir: PathBuf,
    conn: Mutex<Connection>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

impl Store {
    /// Opens or initialises the application store at `root`.
    pub fn open(root: &Path) -> Result<Self, StoreError> {
        ensure_dir_0700(root)?;
        // Before anything is read or repaired. A scope change must be able to
        // stop the requests it affects, which it cannot do in another process.
        let lock = lock_directory(root)?;
        let projects_dir = root.join("projects");
        ensure_dir_0700(&projects_dir)?;

        let app_db_path = root.join("app.db");
        ensure_file_0600(&app_db_path)?;

        let conn = open_and_migrate(&app_db_path, APP_MIGRATIONS, APP_SCHEMA_VERSION, false)?;
        run_check_pragma(&conn, "PRAGMA quick_check")?;
        verify_audit_log_conn(&conn, root)?;
        finish_deletions(&conn, &projects_dir)?;
        crate::archive::clear_staging(&projects_dir)?;

        Ok(Self {
            _lock: lock,
            root: root.to_path_buf(),
            projects_dir,
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn projects_dir(&self) -> &Path {
        &self.projects_dir
    }

    pub(crate) fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::Database)
    }

    #[cfg(test)]
    pub(crate) fn with_conn_for_test<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Connection) -> R,
    {
        let conn = self.conn.lock().expect("store lock");
        f(&conn)
    }

    pub fn create_project(&self, name: &str) -> Result<Project, StoreError> {
        let name = validate_project_name(name)?;
        let uuid_str = uuid::Uuid::new_v4().to_string();
        let id = ProjectId::parse(&uuid_str).ok_or(StoreError::Database)?;
        let created_at = now_millis()?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO project (id, name, created_at, archived) VALUES (?1, ?2, ?3, 0)",
            rusqlite::params![id.as_str(), name, created_at],
        )
        .map_err(map_sqlite_err)?;

        let project_dir = self.projects_dir.join(id.as_str());
        create_new_dir_0700(&project_dir)?;
        if let Err(err) = init_project_db(&project_dir, &id) {
            let _ = fs::remove_dir_all(&project_dir);
            return Err(err);
        }

        if let Err(err) = tx.commit() {
            let _ = fs::remove_dir_all(&project_dir);
            return Err(map_sqlite_err(err));
        }

        Ok(Project {
            id,
            name,
            created_at,
            archived: false,
        })
    }

    pub fn list_projects(&self) -> Result<Vec<Project>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, created_at, archived FROM project \
                 ORDER BY archived ASC, name COLLATE NOCASE ASC, id ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(RawProjectRow {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    created_at: row.get(2)?,
                    archived: row.get(3)?,
                })
            })
            .map_err(map_sqlite_err)?;

        let mut projects = Vec::new();
        for raw in rows {
            let raw = raw.map_err(map_sqlite_err)?;
            projects.push(raw.into_project()?);
        }
        Ok(projects)
    }

    pub fn project(&self, id: &ProjectId) -> Result<Project, StoreError> {
        let conn = self.lock_conn()?;
        let raw = conn
            .query_row(
                "SELECT id, name, created_at, archived FROM project WHERE id = ?1",
                [id.as_str()],
                |row| {
                    Ok(RawProjectRow {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        created_at: row.get(2)?,
                        archived: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)?
            .ok_or(StoreError::NotFound)?;

        raw.into_project()
    }

    pub fn rename_project(&self, id: &ProjectId, name: &str) -> Result<(), StoreError> {
        let name = validate_project_name(name)?;
        let conn = self.lock_conn()?;
        let updated = conn
            .execute(
                "UPDATE project SET name = ?1 WHERE id = ?2",
                rusqlite::params![name, id.as_str()],
            )
            .map_err(map_sqlite_err)?;
        if updated == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn set_archived(&self, id: &ProjectId, archived: bool) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        let updated = conn
            .execute(
                "UPDATE project SET archived = ?1 WHERE id = ?2",
                rusqlite::params![i64::from(archived), id.as_str()],
            )
            .map_err(map_sqlite_err)?;
        if updated == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn delete_project(&self, id: &ProjectId, confirm_name: &str) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT name, archived FROM project WHERE id = ?1",
                [id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let (name, archived) = row.ok_or(StoreError::NotFound)?;
        let archived = parse_archived(archived)?;
        if !archived || name != confirm_name {
            return Err(StoreError::DeleteRefused);
        }

        // Move the files aside, drop the row, then remove the files: a failure
        // before the last step leaves the project as it was.
        let project_dir = self.projects_dir.join(id.as_str());
        let trash = self.projects_dir.join(format!("{TRASH}{}", id.as_str()));
        let present = match fs::symlink_metadata(&project_dir) {
            Ok(meta) if meta.is_dir() => true,
            Ok(_) => return Err(StoreError::DeleteRefused),
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err.into()),
        };
        if present {
            fs::rename(&project_dir, &trash)?;
        }
        match conn.execute("DELETE FROM project WHERE id = ?1", [id.as_str()]) {
            Ok(1) => {}
            result => {
                if present {
                    fs::rename(&trash, &project_dir)?;
                }
                return Err(result.map_or_else(map_sqlite_err, |_| StoreError::Corrupt));
            }
        }
        if present {
            fs::remove_dir_all(&trash)?;
        }
        Ok(())
    }

    pub fn open_project(&self, id: &ProjectId) -> Result<ProjectDb, StoreError> {
        let conn = self.lock_conn()?;
        let archived_raw: Option<i64> = conn
            .query_row(
                "SELECT archived FROM project WHERE id = ?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let archived_raw = archived_raw.ok_or(StoreError::NotFound)?;
        if parse_archived(archived_raw)? {
            return Err(StoreError::Archived);
        }

        let project_dir = self.projects_dir.join(id.as_str());
        verify_existing_dir_0700(&project_dir)?;
        let db_path = project_dir.join("project.db");
        verify_existing_file_0600(&db_path)?;

        let mut writer =
            open_and_migrate(&db_path, PROJECT_MIGRATIONS, PROJECT_SCHEMA_VERSION, true)?;
        verify_project_row(&writer, id)?;
        crate::scan::import_legacy(&mut writer)?;
        let reader = open_reader(&db_path)?;

        let opened_at = now_millis()?;
        let updated = conn
            .execute(
                "UPDATE project SET last_opened_at = ?1 WHERE id = ?2",
                rusqlite::params![opened_at, id.as_str()],
            )
            .map_err(map_sqlite_err)?;
        if updated != 1 {
            return Err(StoreError::Corrupt);
        }

        Ok(ProjectDb::from_connections(
            id.clone(),
            db_path,
            writer,
            reader,
        ))
    }

    pub fn last_opened(&self) -> Result<Option<ProjectId>, StoreError> {
        let conn = self.lock_conn()?;
        let raw_id: Option<String> = conn
            .query_row(
                "SELECT id FROM project \
                 WHERE archived = 0 AND last_opened_at IS NOT NULL \
                 ORDER BY last_opened_at DESC, id ASC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        match raw_id {
            None => Ok(None),
            Some(id_str) => Ok(Some(ProjectId::parse(&id_str).ok_or(StoreError::Corrupt)?)),
        }
    }

    pub fn audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        let at = now_millis()?;
        let mut conn = self.lock_conn()?;
        append_audit(&mut conn, &self.root, at, event)
    }

    pub fn rotate_audit_log(
        &self,
        keep_recent: usize,
    ) -> Result<Option<AuditArchiveSummary>, StoreError> {
        let mut conn = self.lock_conn()?;
        rotate(&mut conn, &self.root, keep_recent)
    }

    pub fn verify_audit_log(&self) -> Result<AuditVerification, StoreError> {
        let conn = self.lock_conn()?;
        verify_audit_log_conn(&conn, &self.root)
    }

    pub fn audit_archives(&self) -> Result<Vec<AuditArchiveSummary>, StoreError> {
        let conn = self.lock_conn()?;
        archives(&conn)
    }

    pub fn audit_entries(&self, limit: u32) -> Result<Vec<AuditEntry>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, at, actor, action, project_id, operation_id, approval_ref, outcome \
                 FROM audit_log ORDER BY id DESC LIMIT ?1",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([i64::from(limit)], |row| {
                Ok(RawAuditRow {
                    id: row.get(0)?,
                    at: row.get(1)?,
                    actor: row.get(2)?,
                    action: row.get(3)?,
                    project_id: row.get(4)?,
                    operation_id: row.get(5)?,
                    approval_ref: row.get(6)?,
                    outcome: row.get(7)?,
                })
            })
            .map_err(map_sqlite_err)?;

        let mut entries = Vec::new();
        for raw in rows {
            let raw = raw.map_err(map_sqlite_err)?;
            entries.push(raw.into_audit_entry()?);
        }
        Ok(entries)
    }
}

fn init_project_db(project_dir: &Path, id: &ProjectId) -> Result<(), StoreError> {
    let db_path = project_dir.join("project.db");
    create_new_file_0600(&db_path)?;

    let mut proj_conn =
        open_and_migrate(&db_path, PROJECT_MIGRATIONS, PROJECT_SCHEMA_VERSION, false)?;
    let defaults = ProjectSettings::default();
    let tx = proj_conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    tx.execute(
        "INSERT INTO project (id, scope_revision, rate_per_sec, max_redirects, timeout_secs) \
         VALUES (?1, 0, ?2, ?3, ?4)",
        rusqlite::params![
            id.as_str(),
            defaults.rate_per_sec,
            i64::from(defaults.max_redirects),
            i64::from(defaults.timeout_secs),
        ],
    )
    .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(())
}

fn verify_project_row(conn: &Connection, expected_id: &ProjectId) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare("SELECT id FROM project")
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query([]).map_err(map_sqlite_err)?;
    let Some(first) = rows.next().map_err(map_sqlite_err)? else {
        return Err(StoreError::Corrupt);
    };
    let stored_id: String = first.get(0).map_err(map_sqlite_err)?;
    if stored_id != expected_id.as_str() || rows.next().map_err(map_sqlite_err)?.is_some() {
        return Err(StoreError::Corrupt);
    }
    Ok(())
}

pub(crate) fn validate_project_name(name: &str) -> Result<String, StoreError> {
    let trimmed = name.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > MAX_PROJECT_NAME_CHARS || trimmed.chars().any(char::is_control) {
        return Err(StoreError::InvalidName);
    }
    Ok(trimmed.to_owned())
}

fn parse_archived(value: i64) -> Result<bool, StoreError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::Corrupt),
    }
}

struct RawProjectRow {
    id: String,
    name: String,
    created_at: i64,
    archived: i64,
}

impl RawProjectRow {
    fn into_project(self) -> Result<Project, StoreError> {
        let id = ProjectId::parse(&self.id).ok_or(StoreError::Corrupt)?;
        let archived = parse_archived(self.archived)?;
        Ok(Project {
            id,
            name: self.name,
            created_at: self.created_at,
            archived,
        })
    }
}

struct RawAuditRow {
    id: i64,
    at: i64,
    actor: String,
    action: String,
    project_id: Option<String>,
    operation_id: Option<String>,
    approval_ref: Option<String>,
    outcome: String,
}

impl RawAuditRow {
    fn into_audit_entry(self) -> Result<AuditEntry, StoreError> {
        let actor = AuditActor::from_db(&self.actor)?;
        let outcome = AuditOutcome::from_db(&self.outcome)?;
        let project_id = match self.project_id {
            None => None,
            Some(raw) => Some(ProjectId::parse(&raw).ok_or(StoreError::Corrupt)?),
        };
        Ok(AuditEntry {
            id: self.id,
            at: self.at,
            actor,
            action: self.action,
            project_id,
            operation_id: self.operation_id,
            approval_ref: self.approval_ref,
            outcome,
        })
    }
}
