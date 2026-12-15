// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Test code: a failed assumption should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::{HostKind, ProjectSettings, RuleAction, Scheme, ScopeRuleInput};
use aegis_store::{
    AuditActor, AuditEvent, AuditOutcome, ExchangeSource, HistoryFilter, NewExchange, Store,
    StoreError,
};
use rusqlite::Connection;
use tempfile::tempdir;

fn sample_rule(host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Include,
        scheme: Some(Scheme::Https),
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: Some(443),
        path_prefix: Some("/api".to_owned()),
        allow_private: false,
        note: Some("note".to_owned()),
    }
}

fn sample_exchange(host: &str) -> NewExchange {
    NewExchange {
        source: ExchangeSource::Proxy,
        started_at: 1_700_000_000_000,
        duration_ms: Some(12),
        scheme: Scheme::Https,
        host: host.to_owned(),
        port: 443,
        remote_ip: Some("203.0.113.10".to_owned()),
        http_version: "HTTP/1.1".to_owned(),
        method: "GET".to_owned(),
        path: "/api/items".to_owned(),
        status: Some(200),
        mime: Some("application/json".to_owned()),
        request_head: b"GET /api/items HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
        response_head: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
        response_size: Some(42),
        in_scope: true,
        error: None,
    }
}

#[test]
fn projects_are_isolated_for_settings_rules_and_history() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    let pa = store.create_project("ProjectA").unwrap();
    let pb = store.create_project("ProjectB").unwrap();

    let dba = store.open_project(&pa.id).unwrap();
    let dbb = store.open_project(&pb.id).unwrap();

    assert_eq!(dba.id(), &pa.id);
    assert_eq!(dbb.id(), &pb.id);

    // Settings isolation and validation.
    let custom = ProjectSettings {
        rate_per_sec: 25.0,
        max_redirects: 2,
        timeout_secs: 60,
    };
    dba.set_settings(custom).unwrap();
    assert_eq!(dba.settings().unwrap(), custom);
    assert_eq!(dbb.settings().unwrap(), ProjectSettings::default());

    for invalid in [
        ProjectSettings {
            rate_per_sec: 0.05,
            ..ProjectSettings::default()
        },
        ProjectSettings {
            rate_per_sec: f64::NAN,
            ..ProjectSettings::default()
        },
        ProjectSettings {
            max_redirects: 21,
            ..ProjectSettings::default()
        },
        ProjectSettings {
            timeout_secs: 0,
            ..ProjectSettings::default()
        },
        ProjectSettings {
            timeout_secs: 301,
            ..ProjectSettings::default()
        },
    ] {
        assert_eq!(
            dba.set_settings(invalid).unwrap_err(),
            StoreError::InvalidSettings
        );
    }

    // Scope rules & revision isolation.
    assert_eq!(dba.scope().unwrap(), (0, vec![]));
    let r1 = dba.add_rule(&sample_rule("a.example.test")).unwrap();
    let r2 = dba.add_rule(&sample_rule("a2.example.test")).unwrap();
    let (rev_a, rules_a) = dba.scope().unwrap();
    assert_eq!(rev_a, 2);
    assert_eq!(rules_a, vec![r1.clone(), r2.clone()]);
    assert_eq!(dbb.scope().unwrap(), (0, vec![]));

    dba.remove_rule(r1.id).unwrap();
    let (rev_a2, rules_a2) = dba.scope().unwrap();
    assert_eq!(rev_a2, 3);
    assert_eq!(rules_a2, vec![r2]);

    assert_eq!(dba.remove_rule(r1.id).unwrap_err(), StoreError::NotFound);
    assert_eq!(dba.scope().unwrap().0, 3);

    // History isolation.
    dba.record_exchange(&sample_exchange("a.example.test"))
        .unwrap();
    assert_eq!(dba.history_count().unwrap(), 1);
    assert_eq!(dbb.history_count().unwrap(), 0);
    assert!(
        dbb.history(&HistoryFilter::default(), None, 50)
            .unwrap()
            .entries
            .is_empty()
    );
}

#[test]
fn corrupt_enum_row_in_scope_rule_is_refused_never_skipped() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let p = store.create_project("CorruptRow").unwrap();
    let db = store.open_project(&p.id).unwrap();

    let p_db_path = dir
        .path()
        .join("projects")
        .join(p.id.as_str())
        .join("project.db");
    {
        let raw = Connection::open(&p_db_path).unwrap();
        raw.pragma_update(None, "ignore_check_constraints", "ON")
            .unwrap();
        raw.execute(
            "INSERT INTO scope_rule (action, scheme, host_kind, host, allow_private) \
             VALUES ('bogus_action', 'https', 'exact', 'example.test', 0)",
            [],
        )
        .unwrap();
    }

    assert_eq!(db.scope().unwrap_err(), StoreError::Corrupt);
}

#[test]
fn audit_log_is_append_only_newest_first_and_outlives_deleted_projects() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    let proj = store.create_project("TempProj").unwrap();

    store
        .audit(&AuditEvent {
            actor: AuditActor::Operator,
            action: "project.create".to_owned(),
            project_id: Some(proj.id.clone()),
            operation_id: None,
            approval_ref: None,
            outcome: AuditOutcome::Ok,
        })
        .unwrap();
    store
        .audit(&AuditEvent {
            actor: AuditActor::Agent,
            action: "request.send".to_owned(),
            project_id: Some(proj.id.clone()),
            operation_id: Some("op-1".to_owned()),
            approval_ref: None,
            outcome: AuditOutcome::Denied,
        })
        .unwrap();
    store
        .audit(&AuditEvent {
            actor: AuditActor::System,
            action: "proxy.start".to_owned(),
            project_id: None,
            operation_id: Some("op-2".to_owned()),
            approval_ref: Some("appr-9".to_owned()),
            outcome: AuditOutcome::Failed,
        })
        .unwrap();

    // Archive and delete project; audit entries must remain.
    store.set_archived(&proj.id, true).unwrap();
    store.delete_project(&proj.id, "TempProj").unwrap();

    let top_two = store.audit_entries(2).unwrap();
    assert_eq!(top_two.len(), 2);
    assert_eq!(top_two[0].action, "proxy.start");
    assert_eq!(top_two[0].actor, AuditActor::System);
    assert_eq!(top_two[0].outcome, AuditOutcome::Failed);
    assert_eq!(top_two[1].action, "request.send");
    assert_eq!(top_two[1].project_id, Some(proj.id.clone()));

    let all = store.audit_entries(100).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[2].action, "project.create");
    assert_eq!(all[2].project_id, Some(proj.id));

    // UPDATE and DELETE must fail even through a raw SQLite connection.
    let raw = Connection::open(dir.path().join("app.db")).unwrap();
    let upd_err = raw
        .execute("UPDATE audit_log SET action = 'tampered'", [])
        .unwrap_err();
    assert!(upd_err.to_string().contains("append-only"));

    let del_err = raw.execute("DELETE FROM audit_log", []).unwrap_err();
    assert!(del_err.to_string().contains("append-only"));
}

#[test]
fn audit_log_hash_chain_detects_tampering_and_survives_rotation() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let root = dir.path().join("data");
    let store = Store::open(&root).unwrap();

    for i in 0..7 {
        store
            .audit(&AuditEvent {
                actor: if i % 2 == 0 {
                    AuditActor::Operator
                } else {
                    AuditActor::Agent
                },
                action: format!("action.\"{i}\"\\line\nend"),
                project_id: None,
                operation_id: Some(format!("op-{i}")),
                approval_ref: (i % 3 == 0).then(|| format!("appr-{i}")),
                outcome: AuditOutcome::Ok,
            })
            .unwrap();
    }

    let v0 = store.verify_audit_log().unwrap();
    assert_eq!(v0.archived_files, 0);
    assert_eq!(v0.archived_entries, 0);
    assert_eq!(v0.live_entries, 7);
    assert!(!v0.head_hash.is_empty());

    // Rotate keeping 3 live entries -> 4 entries archived.
    let seg1 = store.rotate_audit_log(3).unwrap().expect("archive created");
    assert_eq!(seg1.min_id, 1);
    assert_eq!(seg1.max_id, 4);
    assert_eq!(seg1.entry_count, 4);
    let archive_path = root.join("audit-archive").join(&seg1.file_name);
    assert_eq!(
        std::fs::metadata(&archive_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(store.audit_entries(100).unwrap().len(), 3);

    // Append more entries and rotate again to test chaining across multiple segments.
    for i in 7..10 {
        store
            .audit(&AuditEvent {
                actor: AuditActor::System,
                action: format!("later.{i}"),
                project_id: None,
                operation_id: None,
                approval_ref: None,
                outcome: AuditOutcome::Denied,
            })
            .unwrap();
    }
    let seg2 = store
        .rotate_audit_log(2)
        .unwrap()
        .expect("second archive created");
    assert_eq!(seg2.min_id, 5);
    assert_eq!(seg2.max_id, 8);
    assert_eq!(seg2.entry_count, 4);

    let v1 = store.verify_audit_log().unwrap();
    assert_eq!(v1.archived_files, 2);
    assert_eq!(v1.archived_entries, 8);
    assert_eq!(v1.live_entries, 2);
    assert_eq!(store.audit_archives().unwrap().len(), 2);

    // Reopening Store verifies the chain automatically.
    drop(store);
    let reopened = Store::open(&root).unwrap();
    assert_eq!(reopened.verify_audit_log().unwrap(), v1);
    drop(reopened);

    // Tampering with an archived file must fail verification and refuse Store::open.
    let orig = std::fs::read_to_string(&archive_path).unwrap();
    let tampered = orig.replacen("action.", "tamper.", 1);
    std::fs::write(&archive_path, &tampered).unwrap();
    assert_eq!(Store::open(&root).unwrap_err(), StoreError::Corrupt);

    // Restore archive, then tamper with live audit_log row after dropping trigger.
    std::fs::write(&archive_path, orig).unwrap();
    {
        let raw = Connection::open(root.join("app.db")).unwrap();
        raw.execute_batch(
            "DROP TRIGGER audit_log_no_update;
             UPDATE audit_log SET action = 'forged' WHERE id = 9;",
        )
        .unwrap();
    }
    assert_eq!(Store::open(&root).unwrap_err(), StoreError::Corrupt);
}

#[test]
fn version_1_app_db_upgrades_to_v2_and_chains_new_entries() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("v1_root");
    {
        let store = Store::open(&root).unwrap();
        drop(store);
        // Downgrade to v1 schema with one legacy unhashed row.
        let raw = Connection::open(root.join("app.db")).unwrap();
        raw.execute_batch(
            "DROP TRIGGER audit_log_no_delete;
             DROP TRIGGER audit_archive_no_update;
             DROP TRIGGER audit_archive_no_delete;
             DROP TABLE audit_rotation_gate;
             DROP TABLE audit_archive;
             DROP TABLE audit_chain_state;
             ALTER TABLE audit_log DROP COLUMN entry_hash;
             ALTER TABLE audit_log DROP COLUMN prev_hash;
             CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
             BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
             INSERT INTO audit_log (at, actor, action, outcome)
             VALUES (1700000000000, 'operator', 'legacy.create', 'ok');
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }

    let store = Store::open(&root).unwrap();
    let v_before = store.verify_audit_log().unwrap();
    assert_eq!(v_before.unhashed_legacy_entries, 1);
    assert_eq!(v_before.live_entries, 1);
    assert_eq!(v_before.head_hash, "");

    store
        .audit(&AuditEvent {
            actor: AuditActor::Operator,
            action: "v2.event".to_owned(),
            project_id: None,
            operation_id: None,
            approval_ref: None,
            outcome: AuditOutcome::Ok,
        })
        .unwrap();
    let v_after = store.verify_audit_log().unwrap();
    assert_eq!(v_after.unhashed_legacy_entries, 1);
    assert_eq!(v_after.live_entries, 2);
    assert!(!v_after.head_hash.is_empty());
}

#[test]
fn audit_verifier_rejects_injected_zero_id_and_stale_gate_and_recovers_crash_leftover() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let root = dir.path().join("data");
    let store = Store::open(&root).unwrap();
    for i in 0..4 {
        store
            .audit(&AuditEvent {
                actor: AuditActor::Operator,
                action: format!("ev.{i}"),
                project_id: None,
                operation_id: None,
                approval_ref: None,
                outcome: AuditOutcome::Ok,
            })
            .unwrap();
    }

    // Simulate an uncommitted archive file left over after a crash before tx.commit().
    let archive_dir = root.join("audit-archive");
    std::fs::create_dir_all(&archive_dir).unwrap();
    std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let orphan = archive_dir.join("audit-000000000001-000000000002.jsonl");
    std::fs::write(&orphan, b"stale crash leftover\n").unwrap();
    std::fs::set_permissions(&orphan, std::fs::Permissions::from_mode(0o600)).unwrap();

    let seg = store
        .rotate_audit_log(2)
        .unwrap()
        .expect("rotates over orphan");
    assert_eq!(seg.min_id, 1);
    assert_eq!(seg.max_id, 2);
    assert!(store.verify_audit_log().is_ok());
    drop(store);

    // Injecting an unhashed row at id=0 must be rejected.
    {
        let raw = Connection::open(root.join("app.db")).unwrap();
        raw.execute(
            "INSERT INTO audit_log (id, at, actor, action, outcome, prev_hash, entry_hash)
             VALUES (0, 1700000000000, 'operator', 'injected', 'ok', '', '')",
            [],
        )
        .unwrap();
    }
    assert_eq!(Store::open(&root).unwrap_err(), StoreError::Corrupt);

    // Remove the injected row, then leave a non-empty audit_rotation_gate row -> must be Corrupt.
    {
        let raw = Connection::open(root.join("app.db")).unwrap();
        raw.execute(
            "INSERT INTO audit_rotation_gate (id, allow_until_id) VALUES (1, 0)",
            [],
        )
        .unwrap();
        raw.execute("DELETE FROM audit_log WHERE id = 0", [])
            .unwrap();
    }
    assert_eq!(Store::open(&root).unwrap_err(), StoreError::Corrupt);
}
