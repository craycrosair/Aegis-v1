// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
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
            "DROP TABLE session_rule;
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
