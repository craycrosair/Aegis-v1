// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Environments: saving, limits, one active at a time, deleting, and the
//! upgrade of a version 3 project database.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_store::{
    Environment, MAX_ENVIRONMENTS, ProjectDb, Store, StoreError, Variable, valid_variable_name,
};
use rusqlite::Connection;

fn open() -> (tempfile::TempDir, Store, ProjectDb) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("envs").unwrap();
    let db = store.open_project(&project.id).unwrap();
    (dir, store, db)
}

fn var(name: &str, value: &str, secret: bool) -> Variable {
    Variable {
        name: name.to_owned(),
        value: value.to_owned(),
        secret,
    }
}

fn env(id: i64, name: &str, variables: Vec<Variable>) -> Environment {
    Environment {
        id,
        name: name.to_owned(),
        active: false,
        variables,
    }
}

#[test]
fn an_environment_is_saved_and_read_back_in_order() {
    let (_dir, _store, db) = open();
    let id = db
        .save_environment(env(
            0,
            "  Staging ",
            vec![
                var("zeta", " spaced value ", false),
                var("token", "s3cret", true),
            ],
        ))
        .unwrap();
    let all = db.environments().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].id, id);
    assert_eq!(all[0].name, "Staging");
    assert!(!all[0].active);
    assert_eq!(
        all[0].variables,
        vec![
            var("zeta", " spaced value ", false),
            var("token", "s3cret", true)
        ]
    );

    // Saving again replaces the variables and the name.
    db.save_environment(env(id, "Prod", vec![var("only", "1", false)]))
        .unwrap();
    let all = db.environments().unwrap();
    assert_eq!(all[0].name, "Prod");
    assert_eq!(all[0].variables, vec![var("only", "1", false)]);
}

#[test]
fn names_values_and_counts_are_checked() {
    let (_dir, _store, db) = open();
    for name in ["a", "_x", "api.key", "user-1", "A9"] {
        assert!(valid_variable_name(name), "{name}");
    }
    for name in ["", "1a", "a b", "a*b", "é", "{{a}}", &"a".repeat(65)] {
        assert!(!valid_variable_name(name), "{name}");
    }
    let refused = [
        env(0, " ", vec![]),
        env(0, &"n".repeat(65), vec![]),
        env(0, "ok", vec![var("bad name", "", false)]),
        env(0, "ok", vec![var("a", "1", false), var("a", "2", false)]),
        env(0, "ok", vec![var("big", &"x".repeat(64 * 1024 + 1), false)]),
        env(
            0,
            "ok",
            (0..201).map(|i| var(&format!("v{i}"), "", false)).collect(),
        ),
    ];
    for e in refused {
        assert!(
            matches!(db.save_environment(e), Err(StoreError::InvalidInput)),
            "should be refused"
        );
    }
    assert!(db.environments().unwrap().is_empty());

    db.save_environment(env(0, "dup", vec![])).unwrap();
    assert!(matches!(
        db.save_environment(env(0, "dup", vec![])),
        Err(StoreError::NameTaken)
    ));
    assert!(matches!(
        db.save_environment(env(999, "missing", vec![])),
        Err(StoreError::NotFound)
    ));
    for i in 1..MAX_ENVIRONMENTS {
        db.save_environment(env(0, &format!("e{i}"), vec![]))
            .unwrap();
    }
    assert!(matches!(
        db.save_environment(env(0, "one too many", vec![])),
        Err(StoreError::InvalidInput)
    ));
}

#[test]
fn one_environment_is_active_at_a_time() {
    let (_dir, _store, db) = open();
    let a = db
        .save_environment(env(0, "a", vec![var("t", "A", false)]))
        .unwrap();
    let b = db.save_environment(env(0, "b", vec![])).unwrap();
    assert!(db.active_environment().unwrap().is_none());
    db.set_active_environment(Some(a)).unwrap();
    assert_eq!(db.active_environment().unwrap().unwrap().id, a);
    db.set_active_environment(Some(b)).unwrap();
    let all = db.environments().unwrap();
    assert_eq!(
        all.iter()
            .filter(|e| e.active)
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec![b]
    );
    // Saving keeps it active; an unknown id changes nothing.
    db.save_environment(env(b, "b2", vec![])).unwrap();
    assert!(matches!(
        db.set_active_environment(Some(12345)),
        Err(StoreError::NotFound)
    ));
    assert_eq!(db.active_environment().unwrap().unwrap().name, "b2");
    db.set_active_environment(None).unwrap();
    assert!(db.active_environment().unwrap().is_none());
}

#[test]
fn deleting_removes_the_variables_too() {
    let (_dir, _store, db) = open();
    let a = db
        .save_environment(env(0, "a", vec![var("t", "1", true)]))
        .unwrap();
    db.set_active_environment(Some(a)).unwrap();
    db.delete_environment(a).unwrap();
    assert!(db.environments().unwrap().is_empty());
    assert!(db.active_environment().unwrap().is_none());
    assert!(matches!(
        db.delete_environment(a),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn a_version_3_project_is_upgraded_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("v3").unwrap();
    let path = dir
        .path()
        .join("projects")
        .join(project.id.as_str())
        .join("project.db");
    drop(store.open_project(&project.id).unwrap());
    {
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(
            "DROP TABLE repeater_settings; DROP TRIGGER scan_evidence_deleted; DROP TABLE upstream_rule; DROP TABLE upstream_proxy; ALTER TABLE exchange DROP COLUMN upstream; DROP INDEX exchange_source; ALTER TABLE exchange DROP COLUMN hold_ms; DROP TABLE scan_import; DROP TABLE scan_occurrence; DROP TABLE scan_issue; DROP TABLE oob_cursor; DROP TABLE oob_interaction; DROP TABLE oob_payload; DROP TABLE oob_settings; ALTER TABLE intercept_settings DROP COLUMN websockets; DROP TABLE ws_message; DROP TABLE session_rule; DROP TABLE session_macro_extractor; DROP TABLE session_macro_step; DROP TABLE session_macro; DROP TABLE cookie_jar; DROP TABLE organizer_item; DROP TABLE scan_finding; ALTER TABLE exchange DROP COLUMN tool; DROP TABLE match_rule; DROP TABLE access_role_header; DROP TABLE access_role;
             DROP TABLE environment_variable; DROP TABLE environment; PRAGMA user_version = 3;",
        )
        .unwrap();
    }
    let db = store.open_project(&project.id).unwrap();
    assert!(db.environments().unwrap().is_empty());
    db.save_environment(env(0, "after upgrade", vec![var("x", "1", false)]))
        .unwrap();
    let raw = Connection::open(&path).unwrap();
    let version: i32 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, aegis_store::PROJECT_SCHEMA_VERSION);
}
