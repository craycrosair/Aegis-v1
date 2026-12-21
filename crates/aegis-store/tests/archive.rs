// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The database half of project archives (ADR-0041).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::{
    HostKind, MatchRule, MatchTarget, RedirectFollow, RepeaterSettings, RuleAction, ScopeRuleInput,
    SessionRule, UpstreamHostMatch, UpstreamKind, UpstreamProxyInput, UpstreamRuleInput,
};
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
    db.set_match_rules(&[MatchRule {
        enabled: true,
        target: MatchTarget::RequestHead,
        regex: false,
        pattern: String::new(),
        replacement: "X-From-Archive: 1".to_owned(),
        comment: String::new(),
    }])
    .unwrap();
    let upstream = db
        .save_upstream_proxy(
            None,
            &UpstreamProxyInput {
                name: "their box".to_owned(),
                kind: UpstreamKind::Http,
                host: "198.51.100.4".to_owned(),
                port: 3128,
                allow_cleartext_credentials: false,
            },
            true,
        )
        .unwrap();
    db.set_upstream_rules(&[UpstreamRuleInput {
        host_match: UpstreamHostMatch::Any,
        host: String::new(),
        port: None,
        upstream: Some(upstream.id),
        enabled: true,
    }])
    .unwrap();
    db.save_session_rule(SessionRule {
        id: 0,
        enabled: true,
        name: "Use the jar".to_owned(),
        position: 0,
        host_pattern: String::new(),
        apply_repeater: true,
        apply_scanner: true,
        apply_intruder: true,
        apply_crawler: true,
        use_cookie_jar: true,
        macro_id: None,
        refresh_before_send: false,
        validity: None,
    })
    .unwrap();
    db.set_repeater_settings(RepeaterSettings {
        follow: RedirectFollow::InScope,
        cookies: true,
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

    // ADR-0041 rule 6 (review A-1): the rest arrives, turned off, and no
    // upstream claims a password the keyring does not hold for this project.
    assert!(!db.oob_settings().unwrap().enabled);
    let matches = db.match_rules().unwrap();
    assert_eq!(matches.len(), 1);
    assert!(!matches[0].enabled);
    let upstream = db.upstream_settings().unwrap();
    assert_eq!(upstream.proxies[0].proxy.host, "198.51.100.4");
    assert!(!upstream.proxies[0].has_credentials);
    assert!(!upstream.rules[0].enabled);
    let sessions = db.session_rules().unwrap();
    assert_eq!(sessions[0].name, "Use the jar");
    assert!(!sessions[0].enabled);
    assert_eq!(db.repeater_settings().unwrap(), RepeaterSettings::default());
    // The project it came from is untouched.
    let source = store.open_project(&original.id).unwrap();
    assert!(source.oob_settings().unwrap().enabled);
    assert!(source.match_rules().unwrap()[0].enabled);
    assert!(source.upstream_settings().unwrap().rules[0].enabled);
    assert!(source.upstream_settings().unwrap().proxies[0].has_credentials);
    assert!(source.session_rules().unwrap()[0].enabled);
    assert_eq!(
        source.repeater_settings().unwrap().follow,
        RedirectFollow::InScope
    );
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
