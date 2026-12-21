// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Match-and-replace rules: order, limits and the upgrade of a version 5
//! project database.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::{MatchRule, MatchTarget};
use aegis_store::{MAX_MATCH_RULES, Store, StoreError};
use rusqlite::Connection;

fn rule(target: MatchTarget, pattern: &str, replacement: &str) -> MatchRule {
    MatchRule {
        enabled: true,
        target,
        regex: false,
        pattern: pattern.to_owned(),
        replacement: replacement.to_owned(),
        comment: String::new(),
    }
}

#[test]
fn rules_keep_their_order_and_are_replaced_as_a_whole() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("rules").unwrap();
    let db = store.open_project(&project.id).unwrap();
    assert!(db.match_rules().unwrap().is_empty());

    let mut second = rule(MatchTarget::ResponseBody, "secret", "[hidden]");
    second.enabled = false;
    second.regex = true;
    second.comment = "hide the word".to_owned();
    let rules = vec![
        rule(
            MatchTarget::RequestHead,
            "^User-Agent:.*$",
            "User-Agent: Aegis",
        ),
        second,
        rule(MatchTarget::RequestHead, "", "X-Test: 1"),
    ];
    db.set_match_rules(&rules).unwrap();
    assert_eq!(db.match_rules().unwrap(), rules);

    db.set_match_rules(&rules[2..]).unwrap();
    assert_eq!(db.match_rules().unwrap(), rules[2..].to_vec());
    db.set_match_rules(&[]).unwrap();
    assert!(db.match_rules().unwrap().is_empty());
}

#[test]
fn too_many_rules_or_a_long_comment_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("limits").unwrap();
    let db = store.open_project(&project.id).unwrap();
    let many = vec![rule(MatchTarget::RequestBody, "a", "b"); MAX_MATCH_RULES + 1];
    assert!(matches!(
        db.set_match_rules(&many),
        Err(StoreError::InvalidInput)
    ));
    let mut long = rule(MatchTarget::RequestBody, "a", "b");
    long.comment = "x".repeat(201);
    assert!(matches!(
        db.set_match_rules(&[long]),
        Err(StoreError::InvalidInput)
    ));
    assert!(db.match_rules().unwrap().is_empty());
}

#[test]
fn a_version_5_project_is_upgraded_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("v5").unwrap();
    let path = dir
        .path()
        .join("projects")
        .join(project.id.as_str())
        .join("project.db");
    drop(store.open_project(&project.id).unwrap());
    {
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch("DROP TABLE repeater_settings; DROP TRIGGER scan_evidence_deleted; DROP TABLE upstream_rule; DROP TABLE upstream_proxy; ALTER TABLE exchange DROP COLUMN upstream; DROP INDEX exchange_source; ALTER TABLE exchange DROP COLUMN hold_ms; DROP TABLE scan_import; DROP TABLE scan_occurrence; DROP TABLE scan_issue; DROP TABLE oob_cursor; DROP TABLE oob_interaction; DROP TABLE oob_payload; DROP TABLE oob_settings; ALTER TABLE intercept_settings DROP COLUMN websockets; DROP TABLE ws_message; DROP TABLE session_rule; DROP TABLE session_macro_extractor; DROP TABLE session_macro_step; DROP TABLE session_macro; DROP TABLE cookie_jar; DROP TABLE organizer_item; DROP TABLE scan_finding; ALTER TABLE exchange DROP COLUMN tool; DROP TABLE match_rule; PRAGMA user_version = 5;")
            .unwrap();
    }
    let db = store.open_project(&project.id).unwrap();
    assert!(db.match_rules().unwrap().is_empty());
    db.set_match_rules(&[rule(MatchTarget::ResponseHead, "a", "b")])
        .unwrap();
    let raw = Connection::open(&path).unwrap();
    let version: i32 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, aegis_store::PROJECT_SCHEMA_VERSION);
}
