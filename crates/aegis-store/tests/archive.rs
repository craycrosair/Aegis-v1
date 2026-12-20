// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The database half of project archives (ADR-0041).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::{HostKind, RuleAction, ScopeRuleInput};
use aegis_store::{OobSettings, Store, StoreError};

fn rule(host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: false,
        note: Some("from the archive".to_owned()),
    }
}

fn exported(store: &Store, name: &str) -> aegis_store::Staged {
    let project = store.create_project(name).unwrap();
    let db = store.open_project(&project.id).unwrap();
    db.add_rule(&rule("app.example.com")).unwrap();
    db.set_oob_settings(&OobSettings {
        enabled: true,
        poll_url: "http://127.0.0.1:8899".to_owned(),
        payload_domain: "oob.example.net".to_owned(),
    })
    .unwrap();
    let staged = store.stage().unwrap();
    db.snapshot_to(staged.path()).unwrap();
    staged
}

fn project_dirs(root: &std::path::Path) -> usize {
    std::fs::read_dir(root.join("projects")).unwrap().count()
}

#[test]
fn a_snapshot_imports_as_a_new_project_with_its_data() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let staged = exported(&store, "engagement");
    let original = store.list_projects().unwrap()[0].clone();

    let imported = store.import_project(staged, "engagement").unwrap();
    assert_ne!(imported.id, original.id);
    // The name was taken, so the import gets the next free one.
    assert_eq!(imported.name, "engagement (2)");
    let db = store.open_project(&imported.id).unwrap();
    let (_, rules) = db.scope().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].rule.host, "app.example.com");
    assert_eq!(db.oob_settings().unwrap().payload_domain, "oob.example.net");
    db.integrity_check().unwrap();
    // No staging file is left behind.
    assert_eq!(project_dirs(dir.path()), 2);
}

#[test]
fn an_archive_bringing_its_own_schema_is_refused_and_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    for change in [
        "CREATE TRIGGER sneaky AFTER INSERT ON exchange BEGIN DELETE FROM scope_rule; END;",
        "CREATE VIEW extra AS SELECT 1;",
        "CREATE TABLE extra (x);",
        "PRAGMA user_version = 99;",
        "INSERT INTO project (id, scope_revision, rate_per_sec, max_redirects, timeout_secs) \
         VALUES ('123e4567-e89b-12d3-a456-426614174000', 0, 1, 1, 1);",
    ] {
        let staged = exported(&store, &format!("p{}", change.len()));
        let conn = rusqlite::Connection::open(staged.path()).unwrap();
        conn.execute_batch(change).unwrap();
        drop(conn);
        let before = project_dirs(dir.path());
        let err = store.import_project(staged, "imported").unwrap_err();
        assert!(
            matches!(err, StoreError::Corrupt | StoreError::NewerSchema),
            "{change}: {err:?}"
        );
        // The staged file is gone and no project folder was made.
        assert_eq!(project_dirs(dir.path()), before - 1, "{change}");
    }
    assert!(
        store
            .list_projects()
            .unwrap()
            .iter()
            .all(|p| p.name != "imported")
    );
}

#[test]
fn a_file_that_is_not_a_database_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let staged = store.stage().unwrap();
    std::fs::write(staged.path(), b"not sqlite at all, just bytes").unwrap();
    assert!(matches!(
        store.import_project(staged, "x").unwrap_err(),
        StoreError::Corrupt
    ));
    assert_eq!(project_dirs(dir.path()), 0);
}

#[test]
fn staging_files_left_by_a_crash_are_removed_on_open() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = Store::open(dir.path()).unwrap();
        let staged = store.stage().unwrap();
        std::mem::forget(staged);
        assert_eq!(project_dirs(dir.path()), 1);
    }
    let _store = Store::open(dir.path()).unwrap();
    assert_eq!(project_dirs(dir.path()), 0);
}
