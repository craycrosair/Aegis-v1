// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Access roles: saving, limits and deleting, and the upgrade of a version 4
//! project database.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_store::{
    AccessRole, MAX_ROLE_HEADERS, MAX_ROLES, ProjectDb, RoleHeader, Store, StoreError,
    valid_header_name,
};
use rusqlite::Connection;

fn open() -> (tempfile::TempDir, Store, ProjectDb) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("roles").unwrap();
    let db = store.open_project(&project.id).unwrap();
    (dir, store, db)
}

fn header(name: &str, value: &str) -> RoleHeader {
    RoleHeader {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

fn role(id: i64, name: &str, headers: Vec<RoleHeader>) -> AccessRole {
    AccessRole {
        id,
        name: name.to_owned(),
        headers,
    }
}

#[test]
fn a_role_is_saved_and_read_back_in_order() {
    let (_dir, _store, db) = open();
    let user = db
        .save_access_role(role(
            0,
            "  user  ",
            vec![
                header("Cookie", "session=u1"),
                header("Authorization", ""),
                header("X-Csrf", " spaced "),
            ],
        ))
        .unwrap();
    let anon = db
        .save_access_role(role(0, "anonymous", vec![header("Cookie", "")]))
        .unwrap();
    let roles = db.access_roles().unwrap();
    assert_eq!(roles.len(), 2);
    assert_eq!(roles[0].id, anon);
    assert_eq!(roles[1].name, "user");
    assert_eq!(
        roles[1].headers,
        vec![
            header("Cookie", "session=u1"),
            header("Authorization", ""),
            header("X-Csrf", " spaced "),
        ]
    );

    // Saving again replaces the headers and keeps the id.
    db.save_access_role(role(user, "user", vec![header("Cookie", "session=u2")]))
        .unwrap();
    let roles = db.access_roles().unwrap();
    assert_eq!(roles[1].id, user);
    assert_eq!(roles[1].headers, vec![header("Cookie", "session=u2")]);

    // Values do not reach debug output.
    let shown = format!("{:?}", roles[1]);
    assert!(!shown.contains("session=u2"), "{shown}");

    db.delete_access_role(user).unwrap();
    assert_eq!(db.access_roles().unwrap().len(), 1);
    assert!(matches!(
        db.delete_access_role(user),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn bad_roles_are_refused() {
    let (_dir, _store, db) = open();
    for bad in [
        role(0, " ", vec![]),
        role(0, &"x".repeat(65), vec![]),
        role(0, "a", vec![header("Bad Name", "v")]),
        role(0, "a", vec![header("X", "a\r\nInjected: 1")]),
        role(0, "a", vec![header("Cookie", "1"), header("cookie", "2")]),
        role(0, "a", vec![header("X", &"v".repeat(16 * 1024 + 1))]),
        role(
            0,
            "a",
            (0..=MAX_ROLE_HEADERS)
                .map(|i| header(&format!("X-{i}"), "v"))
                .collect(),
        ),
    ] {
        assert!(
            matches!(db.save_access_role(bad), Err(StoreError::InvalidInput)),
            "accepted a bad role"
        );
    }
    db.save_access_role(role(0, "dup", vec![])).unwrap();
    assert!(matches!(
        db.save_access_role(role(0, "dup", vec![])),
        Err(StoreError::NameTaken)
    ));
    assert!(matches!(
        db.save_access_role(role(999, "missing", vec![])),
        Err(StoreError::NotFound)
    ));
    for i in 1..MAX_ROLES {
        db.save_access_role(role(0, &format!("r{i}"), vec![]))
            .unwrap();
    }
    assert!(matches!(
        db.save_access_role(role(0, "one too many", vec![])),
        Err(StoreError::InvalidInput)
    ));
    assert!(valid_header_name("X-Api-Key"));
    assert!(!valid_header_name("X:Key"));
    assert!(!valid_header_name(""));
}

#[test]
fn a_version_4_project_is_upgraded_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("v4").unwrap();
    let path = dir
        .path()
        .join("projects")
        .join(project.id.as_str())
        .join("project.db");
    drop(store.open_project(&project.id).unwrap());
    {
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(
            "DROP TABLE repeater_settings; DROP TRIGGER scan_evidence_deleted; DROP TABLE upstream_rule; DROP TABLE upstream_proxy; ALTER TABLE exchange DROP COLUMN upstream; DROP INDEX exchange_source; ALTER TABLE exchange DROP COLUMN hold_ms; DROP TABLE scan_import; DROP TABLE scan_occurrence; DROP TABLE scan_issue; DROP TABLE oob_cursor; DROP TABLE oob_interaction; DROP TABLE oob_payload; DROP TABLE oob_settings; ALTER TABLE intercept_settings DROP COLUMN websockets; DROP TABLE ws_message; DROP TABLE session_rule; DROP TABLE session_macro_extractor; DROP TABLE session_macro_step; DROP TABLE session_macro; DROP TABLE cookie_jar; DROP TABLE organizer_item; DROP TABLE scan_finding; ALTER TABLE exchange DROP COLUMN tool; DROP TABLE match_rule; DROP TABLE access_role_header; DROP TABLE access_role; PRAGMA user_version = 4;",
        )
        .unwrap();
    }
    let db = store.open_project(&project.id).unwrap();
    assert!(db.access_roles().unwrap().is_empty());
    db.save_access_role(role(0, "after upgrade", vec![header("Cookie", "")]))
        .unwrap();
    let raw = Connection::open(&path).unwrap();
    let version: i32 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, aegis_store::PROJECT_SCHEMA_VERSION);
}
