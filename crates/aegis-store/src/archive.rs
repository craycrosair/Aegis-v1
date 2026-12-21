// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The database half of project archives (ADR-0041): a consistent copy of an
//! open project, and a checked import of such a copy as a new project.

use std::{
    fs,
    path::{Path, PathBuf},
};

use aegis_model::{Project, ProjectId};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use crate::{
    db::{
        PROJECT_MIGRATIONS, PROJECT_SCHEMA_VERSION, create_new_dir_0700, now_millis,
        open_and_migrate, run_check_pragma,
    },
    error::{StoreError, map_sqlite_err},
    project_db::ProjectDb,
    store::{Store, validate_project_name},
};

/// Files being imported start with this, in the projects folder, and are
/// removed when the store next opens if an import was cut short.
pub(crate) const STAGING: &str = ".import-";

/// A file in the projects folder that an archive is decrypted into. Removed
/// when dropped unless an import took it.
#[derive(Debug)]
pub struct Staged {
    path: PathBuf,
}

impl Staged {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the staged file for writing, readable by its owner only.
    pub fn writer(&self) -> Result<fs::File, StoreError> {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(StoreError::from)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Removes staged files left by an import that was cut short.
pub(crate) fn clear_staging(projects_dir: &Path) -> Result<(), StoreError> {
    for entry in fs::read_dir(projects_dir)? {
        let entry = entry?;
        let staged = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(STAGING));
        if staged && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

impl ProjectDb {
    /// Writes a consistent copy of the database to `dst`, which must not
    /// exist. The project stays open and writable meanwhile.
    pub fn snapshot_to(&self, dst: &Path) -> Result<(), StoreError> {
        let target = dst.to_str().ok_or(StoreError::InvalidInput)?;
        // A connection of its own: the shared reader is query-only, which
        // VACUUM INTO counts as a write.
        let conn = Connection::open_with_flags(self.path(), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map_sqlite_err)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(map_sqlite_err)?;
        conn.execute("VACUUM INTO ?1", [target])
            .map_err(map_sqlite_err)?;
        Ok(())
    }
}

/// One `sqlite_schema` row: type, name, table and SQL.
type SchemaRow = (String, String, String, Option<String>);

/// `sqlite_schema` as (type, name, table, sql), sorted, without the planner's
/// statistics tables.
fn schema_of(conn: &Connection) -> Result<Vec<SchemaRow>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT type, name, tbl_name, sql FROM sqlite_schema \
             WHERE name NOT LIKE 'sqlite_stat%' ORDER BY type, name",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(map_sqlite_err)?;
    rows.collect::<Result<_, _>>().map_err(map_sqlite_err)
}

/// The schema this build's migrations produce at `version`.
fn reference_schema(version: i32) -> Result<Vec<SchemaRow>, StoreError> {
    let conn = Connection::open_in_memory().map_err(map_sqlite_err)?;
    for &(v, sql) in PROJECT_MIGRATIONS {
        if v <= version {
            conn.execute_batch(sql).map_err(map_sqlite_err)?;
        }
    }
    schema_of(&conn)
}

/// Checks a staged database before anything trusts it: a sound file, a
/// schema version this build knows, exactly the schema its migrations make,
/// and one project row. Returns the schema version.
fn check_staged(path: &Path) -> Result<i32, StoreError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| StoreError::Corrupt)?;
    conn.pragma_update(None, "trusted_schema", "OFF")
        .map_err(map_sqlite_err)?;
    run_check_pragma(&conn, "PRAGMA integrity_check").map_err(|_| StoreError::Corrupt)?;
    let version: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|_| StoreError::Corrupt)?;
    if version > PROJECT_SCHEMA_VERSION {
        return Err(StoreError::NewerSchema);
    }
    if version < 1 || schema_of(&conn)? != reference_schema(version)? {
        return Err(StoreError::Corrupt);
    }
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM project", [], |r| r.get(0))
        .map_err(map_sqlite_err)?;
    if rows != 1 {
        return Err(StoreError::Corrupt);
    }
    Ok(version)
}

impl Store {
    /// A new, empty staging file in the projects folder, for an archive being
    /// written or read.
    pub fn stage(&self) -> Result<Staged, StoreError> {
        let path = self
            .projects_dir()
            .join(format!("{STAGING}{}", uuid::Uuid::new_v4().simple()));
        crate::db::create_new_file_0600(&path)?;
        Ok(Staged { path })
    }

    /// Imports a staged project database as a new project named `name` (or
    /// `name (2)` and so on when the name is taken). The file is checked
    /// first (ADR-0041 rule 4), gets a new id and is migrated to this build's
    /// schema; match-and-replace, upstream and session rules, the
    /// Collaborator setting and Repeater's redirect following arrive turned
    /// off (rule 6). On any failure
    /// nothing is left behind.
    pub fn import_project(&self, staged: Staged, name: &str) -> Result<Project, StoreError> {
        let base = validate_project_name(name)?;
        check_staged(staged.path())?;
        let uuid_str = uuid::Uuid::new_v4().to_string();
        let id = ProjectId::parse(&uuid_str).ok_or(StoreError::Database)?;
        let created_at = now_millis()?;
        let project_dir = self.projects_dir().join(id.as_str());
        create_new_dir_0700(&project_dir)?;
        let result = (|| {
            let db_path = project_dir.join("project.db");
            fs::rename(staged.path(), &db_path)?;
            {
                let conn =
                    open_and_migrate(&db_path, PROJECT_MIGRATIONS, PROJECT_SCHEMA_VERSION, true)?;
                let changed = conn
                    .execute("UPDATE project SET id = ?1", [id.as_str()])
                    .map_err(map_sqlite_err)?;
                if changed != 1 {
                    return Err(StoreError::Corrupt);
                }
                let broken: i64 = conn
                    .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                        r.get(0)
                    })
                    .map_err(map_sqlite_err)?;
                if broken != 0 {
                    return Err(StoreError::Corrupt);
                }
                // ADR-0041 rule 6: whatever would change, without a word,
                // where traffic goes or what it carries arrives turned off.
                // Scope arrives as the archive had it. No archive carries a
                // keyring secret, so no upstream claims one.
                conn.execute_batch(
                    "BEGIN IMMEDIATE;
                     UPDATE match_rule SET enabled = 0;
                     UPDATE upstream_rule SET enabled = 0;
                     UPDATE upstream_proxy SET has_credentials = 0;
                     UPDATE session_rule SET enabled = 0;
                     UPDATE oob_settings SET enabled = 0;
                     UPDATE repeater_settings SET follow = 'never', cookies = 0;
                     COMMIT;",
                )
                .map_err(map_sqlite_err)?;
            }
            self.register_imported(&id, &base, created_at)
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&project_dir);
        }
        result
    }

    fn register_imported(
        &self,
        id: &ProjectId,
        base: &str,
        created_at: i64,
    ) -> Result<Project, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let mut name = base.to_owned();
        for n in 2..=100 {
            let taken: bool = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM project WHERE name = ?1)",
                    [&name],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            if !taken {
                break;
            }
            let suffix = format!(" ({n})");
            let room = crate::store::MAX_PROJECT_NAME_CHARS - suffix.chars().count();
            name = format!("{}{suffix}", base.chars().take(room).collect::<String>());
        }
        tx.execute(
            "INSERT INTO project (id, name, created_at, archived) VALUES (?1, ?2, ?3, 0)",
            rusqlite::params![id.as_str(), name, created_at],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Project {
            id: id.clone(),
            name,
            created_at,
            archived: false,
        })
    }
}
