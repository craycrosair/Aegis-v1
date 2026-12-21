// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Test code: a failed assumption should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::MetadataExt as _;
use std::{fs, os::unix::fs::PermissionsExt};

use aegis_store::{Store, StoreError};
use rusqlite::Connection;
use tempfile::tempdir;

#[test]
fn permissions_are_created_and_tightened_to_0700_and_0600() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("store_root");

    // Pre-create with overly permissive modes.
    fs::create_dir_all(root.join("projects")).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(root.join("projects"), fs::Permissions::from_mode(0o755)).unwrap();
    let app_db = root.join("app.db");
    fs::write(&app_db, b"").unwrap();
    fs::set_permissions(&app_db, fs::Permissions::from_mode(0o644)).unwrap();

    let store = Store::open(&root).unwrap();
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(root.join("projects")).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::metadata(&app_db).unwrap().mode() & 0o777, 0o600);

    let project = store.create_project("Perms").unwrap();
    let p_dir = root.join("projects").join(project.id.as_str());
    let p_db = p_dir.join("project.db");
    assert_eq!(fs::metadata(&p_dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&p_db).unwrap().mode() & 0o777, 0o600);
}

#[test]
fn migration_from_empty_and_idempotent_reopen() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("fresh");

    let created_id = {
        let store = Store::open(&root).unwrap();
        let p = store.create_project("Alpha").unwrap();
        let _db = store.open_project(&p.id).unwrap();
        p.id
    };

    // Check user_version on both databases.
    {
        let raw_app = Connection::open(root.join("app.db")).unwrap();
        let v: i32 = raw_app
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, 2);

        let raw_proj = Connection::open(
            root.join("projects")
                .join(created_id.as_str())
                .join("project.db"),
        )
        .unwrap();
        let pv: i32 = raw_proj
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(pv, aegis_store::PROJECT_SCHEMA_VERSION);
    }

    // Reopen is idempotent and preserves state.
    let store = Store::open(&root).unwrap();
    let p = store.project(&created_id).unwrap();
    assert_eq!(p.name, "Alpha");
    assert_eq!(store.last_opened().unwrap(), Some(created_id.clone()));
    let db = store.open_project(&created_id).unwrap();
    db.integrity_check().unwrap();
}

#[test]
fn newer_schema_is_refused_and_left_untouched() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("newer_app");
    {
        let store = Store::open(&root).unwrap();
        let p = store.create_project("Proj").unwrap();
        drop(store);

        // Bump project.db user_version in delete mode? Keep exact bytes before reopen.
        let p_db = root.join("projects").join(p.id.as_str()).join("project.db");
        {
            let raw = Connection::open(&p_db).unwrap();
            raw.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
            raw.pragma_update(None, "journal_mode", "DELETE").unwrap();
            raw.pragma_update(None, "user_version", 99).unwrap();
        }
        let before_proj_bytes = fs::read(&p_db).unwrap();

        let store = Store::open(&root).unwrap();
        assert_eq!(
            store.open_project(&p.id).unwrap_err(),
            StoreError::NewerSchema
        );
        let after_proj_bytes = fs::read(&p_db).unwrap();
        assert_eq!(before_proj_bytes, after_proj_bytes);
    }

    // Also bump app.db user_version and confirm Store::open leaves it untouched.
    let app_db = root.join("app.db");
    {
        let raw = Connection::open(&app_db).unwrap();
        raw.pragma_update(None, "wal_checkpoint", "TRUNCATE")
            .unwrap();
        raw.pragma_update(None, "journal_mode", "DELETE").unwrap();
        raw.pragma_update(None, "user_version", 42).unwrap();
    }
    let before_app_bytes = fs::read(&app_db).unwrap();
    assert_eq!(Store::open(&root).unwrap_err(), StoreError::NewerSchema);
    let after_app_bytes = fs::read(&app_db).unwrap();
    assert_eq!(before_app_bytes, after_app_bytes);
}

#[test]
fn corrupt_or_missing_databases_are_refused_and_not_overwritten() {
    let dir = tempdir().unwrap();
    let garbage = b"definitely not a valid sqlite database file at all!!";

    // Corrupt app.db.
    let bad_root = dir.path().join("bad_app");
    fs::create_dir_all(&bad_root).unwrap();
    let bad_app_db = bad_root.join("app.db");
    fs::write(&bad_app_db, garbage).unwrap();
    assert_eq!(Store::open(&bad_root).unwrap_err(), StoreError::Corrupt);
    assert_eq!(fs::read(&bad_app_db).unwrap(), garbage);

    // Corrupt project.db, missing project.db, and mismatched project.id.
    let good_root = dir.path().join("good_root");
    let store = Store::open(&good_root).unwrap();

    let p_corrupt = store.create_project("CorruptDb").unwrap();
    let p_corrupt_db = good_root
        .join("projects")
        .join(p_corrupt.id.as_str())
        .join("project.db");
    fs::write(&p_corrupt_db, garbage).unwrap();
    assert_eq!(
        store.open_project(&p_corrupt.id).unwrap_err(),
        StoreError::Corrupt
    );
    assert_eq!(fs::read(&p_corrupt_db).unwrap(), garbage);

    // Truncated 0-byte project.db must also be Corrupt and stay empty.
    fs::write(&p_corrupt_db, b"").unwrap();
    assert_eq!(
        store.open_project(&p_corrupt.id).unwrap_err(),
        StoreError::Corrupt
    );
    assert!(fs::read(&p_corrupt_db).unwrap().is_empty());

    // Missing project.db must not be recreated.
    let p_missing = store.create_project("MissingDb").unwrap();
    let p_missing_db = good_root
        .join("projects")
        .join(p_missing.id.as_str())
        .join("project.db");
    fs::remove_file(&p_missing_db).unwrap();
    assert_eq!(
        store.open_project(&p_missing.id).unwrap_err(),
        StoreError::Corrupt
    );
    assert!(!p_missing_db.exists());

    // Mismatched project.id inside project.db.
    let p_mismatch = store.create_project("MismatchId").unwrap();
    let p_mismatch_db = good_root
        .join("projects")
        .join(p_mismatch.id.as_str())
        .join("project.db");
    {
        let raw = Connection::open(&p_mismatch_db).unwrap();
        raw.execute(
            "UPDATE project SET id = '00000000-0000-4000-8000-000000000000'",
            [],
        )
        .unwrap();
    }
    assert_eq!(
        store.open_project(&p_mismatch.id).unwrap_err(),
        StoreError::Corrupt
    );
}
