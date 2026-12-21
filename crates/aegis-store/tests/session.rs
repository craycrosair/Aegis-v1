// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Test code: a failed assumption should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::{
    MacroExtractSource, MacroExtractor, RepeaterVersion, Scheme, SessionCookie, SessionMacro,
    SessionMacroStep, SessionRule, SessionValidityCheck,
};
use aegis_store::{Store, StoreError};
use rusqlite::Connection;
use tempfile::tempdir;

#[test]
fn cookie_jar_macros_and_rules_persist_and_validate() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let p = store.create_project("SessionStore").unwrap();
    let db = store.open_project(&p.id).unwrap();

    // Cookie jar: upsert by (domain, path, name) and delete expired on upsert.
    db.upsert_session_cookie(SessionCookie {
        id: 0,
        domain: "Example.Test".to_owned(),
        path: "/app".to_owned(),
        name: "sid".to_owned(),
        value: "v1".to_owned(),
        secure: true,
        http_only: true,
        expires_at: None,
        updated_at: 0,
    })
    .unwrap();
    db.upsert_session_cookie(SessionCookie {
        id: 0,
        domain: "example.test".to_owned(),
        path: "/app".to_owned(),
        name: "sid".to_owned(),
        value: "v2".to_owned(),
        secure: true,
        http_only: true,
        expires_at: None,
        updated_at: 0,
    })
    .unwrap();
    let cookies = db.session_cookies().unwrap();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].domain, "example.test");
    assert_eq!(cookies[0].value, "v2");

    // Expired cookie deletes matching entry.
    db.upsert_session_cookie(SessionCookie {
        id: 0,
        domain: "example.test".to_owned(),
        path: "/app".to_owned(),
        name: "sid".to_owned(),
        value: String::new(),
        secure: true,
        http_only: true,
        expires_at: Some(1),
        updated_at: 0,
    })
    .unwrap();
    assert!(db.session_cookies().unwrap().is_empty());

    // Macro save and read back with steps and extractors.
    let macro_id = db
        .save_session_macro(SessionMacro {
            id: 0,
            name: "Login".to_owned(),
            steps: vec![
                SessionMacroStep {
                    scheme: Scheme::Https,
                    host: "app.test".to_owned(),
                    port: 443,
                    protocol: RepeaterVersion::Http1,
                    request: "GET /login HTTP/1.1\r\nHost: app.test\r\n\r\n".to_owned(),
                    extractors: vec![MacroExtractor {
                        name: "csrf".to_owned(),
                        source: MacroExtractSource::InputField,
                        pattern: "csrf_token".to_owned(),
                    }],
                },
                SessionMacroStep {
                    scheme: Scheme::Https,
                    host: "app.test".to_owned(),
                    port: 443,
                    protocol: RepeaterVersion::Http1,
                    request:
                        "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Length: 10\r\n\r\nt={{macro.csrf}}"
                            .to_owned(),
                    extractors: vec![],
                },
            ],
        })
        .unwrap();
    let macros = db.session_macros().unwrap();
    assert_eq!(macros.len(), 1);
    assert_eq!(macros[0].steps.len(), 2);
    assert_eq!(macros[0].steps[0].extractors[0].name, "csrf");

    // Rule referencing macro; deleting macro sets macro_id = NULL.
    let rule_id = db
        .save_session_rule(SessionRule {
            id: 0,
            enabled: true,
            name: "Keep session alive".to_owned(),
            position: 0,
            host_pattern: ".app.test".to_owned(),
            apply_repeater: true,
            apply_scanner: true,
            apply_intruder: false,
            apply_crawler: true,
            use_cookie_jar: true,
            macro_id: Some(macro_id),
            refresh_before_send: false,
            validity: Some(SessionValidityCheck {
                status_codes: vec![401, 403],
                redirect_contains: Some("/login".to_owned()),
                body_contains: Some("session expired".to_owned()),
            }),
        })
        .unwrap();
    assert_eq!(db.session_rules().unwrap()[0].macro_id, Some(macro_id));

    db.delete_session_macro(macro_id).unwrap();
    let rules = db.session_rules().unwrap();
    assert_eq!(rules[0].id, rule_id);
    assert_eq!(rules[0].macro_id, None);
    assert_eq!(
        db.delete_session_rule(999).unwrap_err(),
        StoreError::NotFound
    );
}

#[test]
fn a_version_9_project_is_upgraded_in_place() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let p = store.create_project("V9").unwrap();
    let p_db = dir
        .path()
        .join("projects")
        .join(p.id.as_str())
        .join("project.db");
    {
        let raw = Connection::open(&p_db).unwrap();
        raw.execute_batch(
            "DROP TABLE repeater_settings; DROP TRIGGER scan_evidence_deleted; DROP TABLE upstream_rule; DROP TABLE upstream_proxy; ALTER TABLE exchange DROP COLUMN upstream; DROP INDEX exchange_source; ALTER TABLE exchange DROP COLUMN hold_ms; DROP TABLE scan_import; DROP TABLE scan_occurrence; DROP TABLE scan_issue; DROP TABLE oob_cursor; DROP TABLE oob_interaction; DROP TABLE oob_payload; DROP TABLE oob_settings; ALTER TABLE intercept_settings DROP COLUMN websockets; DROP TABLE ws_message; DROP TABLE session_rule;
             DROP TABLE session_macro_extractor;
             DROP TABLE session_macro_step;
             DROP TABLE session_macro;
             DROP TABLE cookie_jar;
             PRAGMA user_version = 9;",
        )
        .unwrap();
    }
    let db = store.open_project(&p.id).unwrap();
    assert!(db.session_cookies().unwrap().is_empty());
    assert!(db.session_macros().unwrap().is_empty());
    assert!(db.session_rules().unwrap().is_empty());
}

#[test]
fn expired_cookies_are_filtered_and_projects_stay_isolated() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let a = store.create_project("Alpha").unwrap();
    let b = store.create_project("Beta").unwrap();
    let db_a = store.open_project(&a.id).unwrap();
    let db_b = store.open_project(&b.id).unwrap();

    // A future cookie persists, while an already-expired cookie is not returned.
    db_a.upsert_session_cookie(SessionCookie {
        id: 0,
        domain: "app.test".to_owned(),
        path: "/".to_owned(),
        name: "live".to_owned(),
        value: "v1".to_owned(),
        secure: true,
        http_only: true,
        expires_at: Some(i64::MAX),
        updated_at: 0,
    })
    .unwrap();
    // Insert a row directly with an expired timestamp in the past to verify read filtering.
    {
        let raw = rusqlite::Connection::open(
            dir.path()
                .join("projects")
                .join(a.id.as_str())
                .join("project.db"),
        )
        .unwrap();
        raw.execute(
            "INSERT INTO cookie_jar (domain, path, name, value, secure, http_only, expires_at, updated_at)
             VALUES ('app.test', '/', 'stale', 'old', 0, 0, 1000, 1000)",
            [],
        )
        .unwrap();
    }
    let list_a = db_a.session_cookies().unwrap();
    assert_eq!(list_a.len(), 1);
    assert_eq!(list_a[0].name, "live");

    // Project B sees nothing from Project A.
    assert!(db_b.session_cookies().unwrap().is_empty());
    assert!(db_b.session_macros().unwrap().is_empty());
    assert!(db_b.session_rules().unwrap().is_empty());

    // Validation rejects malformed cookie domains and refresh-before-send without macro.
    assert!(
        aegis_store::normalize_cookie(SessionCookie {
            id: 0,
            domain: "..app.test".to_owned(),
            path: "/".to_owned(),
            name: "x".to_owned(),
            value: "1".to_owned(),
            secure: false,
            http_only: false,
            expires_at: None,
            updated_at: 0,
        })
        .is_err()
    );
    assert!(
        aegis_store::normalize_rule(SessionRule {
            id: 0,
            enabled: true,
            name: "Bad".to_owned(),
            position: 0,
            host_pattern: String::new(),
            apply_repeater: true,
            apply_scanner: false,
            apply_intruder: false,
            apply_crawler: false,
            use_cookie_jar: true,
            macro_id: None,
            refresh_before_send: true,
            validity: None,
        })
        .is_err()
    );
}
