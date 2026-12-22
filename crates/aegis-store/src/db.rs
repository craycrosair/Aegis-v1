// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use crate::error::{StoreError, map_sqlite_err};

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) const APP_SCHEMA_VERSION: i32 = 2;
pub const PROJECT_SCHEMA_VERSION: i32 = 23;

pub(crate) const APP_MIGRATIONS: &[(i32, &str)] = &[
    (1, include_str!("../migrations/app_0001.sql")),
    (2, include_str!("../migrations/app_0002.sql")),
];

pub(crate) const PROJECT_MIGRATIONS: &[(i32, &str)] = &[
    (1, include_str!("../migrations/project_0001.sql")),
    (2, include_str!("../migrations/project_0002.sql")),
    (3, include_str!("../migrations/project_0003.sql")),
    (4, include_str!("../migrations/project_0004.sql")),
    (5, include_str!("../migrations/project_0005.sql")),
    (6, include_str!("../migrations/project_0006.sql")),
    (7, include_str!("../migrations/project_0007.sql")),
    (8, include_str!("../migrations/project_0008.sql")),
    (9, include_str!("../migrations/project_0009.sql")),
    (10, include_str!("../migrations/project_0010.sql")),
    (11, include_str!("../migrations/project_0011.sql")),
    (12, include_str!("../migrations/project_0012.sql")),
    (13, include_str!("../migrations/project_0013.sql")),
    (14, include_str!("../migrations/project_0014.sql")),
    (15, include_str!("../migrations/project_0015.sql")),
    (16, include_str!("../migrations/project_0016.sql")),
    (17, include_str!("../migrations/project_0017.sql")),
    (18, include_str!("../migrations/project_0018.sql")),
    (19, include_str!("../migrations/project_0019.sql")),
    (20, include_str!("../migrations/project_0020.sql")),
    (21, include_str!("../migrations/project_0021.sql")),
    (22, include_str!("../migrations/project_0022.sql")),
    (23, include_str!("../migrations/project_0023.sql")),
];

pub(crate) fn now_millis() -> Result<i64, StoreError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::Database)?;
    i64::try_from(dur.as_millis()).map_err(|_| StoreError::Database)
}

pub(crate) fn ensure_dir_0700(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StoreError::UnsafePermissions);
            }
            if meta.mode() & 0o777 != 0o700 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(path)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(StoreError::UnsafePermissions);
                    }
                }
                Err(e) => return Err(e.into()),
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn create_new_dir_0700(path: &Path) -> Result<(), StoreError> {
    DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub(crate) fn ensure_file_0600(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(StoreError::UnsafePermissions);
            }
            if meta.mode() & 0o777 != 0o600 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
            tighten_wal_sidecars(path)?;
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            create_new_file_0600(path)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn create_new_file_0600(path: &Path) -> Result<(), StoreError> {
    let _file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub(crate) fn verify_existing_dir_0700(path: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path).map_err(|_| StoreError::Corrupt)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StoreError::Corrupt);
    }
    if meta.mode() & 0o777 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn verify_existing_file_0600(path: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path).map_err(|_| StoreError::Corrupt)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(StoreError::Corrupt);
    }
    if meta.mode() & 0o777 != 0o600 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    tighten_wal_sidecars(path)?;
    Ok(())
}

fn tighten_wal_sidecars(db_path: &Path) -> Result<(), StoreError> {
    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = PathBuf::from(os);
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(StoreError::UnsafePermissions);
                }
                if meta.mode() & 0o777 != 0o600 {
                    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))?;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

pub(crate) fn configure_connection(conn: &Connection) -> Result<(), StoreError> {
    conn.busy_timeout(BUSY_TIMEOUT).map_err(map_sqlite_err)?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(map_sqlite_err)?;
    conn.pragma_update(None, "journal_mode", "WAL")
        .map_err(map_sqlite_err)?;
    conn.pragma_update(None, "synchronous", "NORMAL")
        .map_err(map_sqlite_err)?;
    conn.pragma_update(None, "secure_delete", "ON")
        .map_err(map_sqlite_err)?;
    conn.pragma_update(None, "trusted_schema", "OFF")
        .map_err(map_sqlite_err)?;
    Ok(())
}

pub(crate) fn open_and_migrate(
    path: &Path,
    migrations: &[(i32, &str)],
    latest: i32,
    require_existing_schema: bool,
) -> Result<Connection, StoreError> {
    let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(map_sqlite_err)?;
    conn.busy_timeout(BUSY_TIMEOUT).map_err(map_sqlite_err)?;

    // Check schema version before switching journal_mode so newer/corrupt files stay untouched.
    let current: i32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(map_sqlite_err)?;
    if current < 0 || (require_existing_schema && current == 0) {
        return Err(StoreError::Corrupt);
    }
    if current > latest {
        return Err(StoreError::NewerSchema);
    }

    configure_connection(&conn)?;

    for &(version, sql) in migrations {
        if current < version {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            tx.execute_batch(sql).map_err(map_sqlite_err)?;
            tx.pragma_update(None, "user_version", version)
                .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
        }
    }

    Ok(conn)
}

pub(crate) fn open_reader(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(map_sqlite_err)?;
    configure_connection(&conn)?;
    conn.pragma_update(None, "query_only", "ON")
        .map_err(map_sqlite_err)?;
    Ok(conn)
}

pub(crate) fn run_check_pragma(conn: &Connection, pragma: &str) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(pragma).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_sqlite_err)?;
    let mut results = Vec::new();
    for row in rows {
        results.push(row.map_err(map_sqlite_err)?);
    }
    if results.len() != 1 || results[0] != "ok" {
        return Err(StoreError::Corrupt);
    }
    Ok(())
}
