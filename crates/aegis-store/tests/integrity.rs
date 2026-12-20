// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The integrity check must not report corruption merely because the index was
//! reorganised by writes since this process last searched it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::Scheme;
use aegis_store::{ExchangeSource, HistoryFilter, NewExchange, Store, StoreError};

fn exchange(i: u64) -> NewExchange {
    let path = format!(
        "/users/{:x}/orders/{i}",
        i.wrapping_mul(0x9e37_79b9_7f4a_7c15)
    );
    NewExchange {
        source: ExchangeSource::Proxy,
        started_at: i64::try_from(i).unwrap(),
        duration_ms: None,
        scheme: Scheme::Https,
        host: format!("h{}.example.test", i % 97),
        port: 443,
        remote_ip: None,
        http_version: "HTTP/1.1".to_owned(),
        method: "GET".to_owned(),
        request_head: format!("GET {path} HTTP/1.1\r\n\r\n").into_bytes(),
        path,
        status: Some(200),
        mime: None,
        response_head: None,
        response_size: None,
        in_scope: true,
        error: None,
    }
}

#[test]
fn searching_then_writing_leaves_checks_and_searches_correct() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("data")).unwrap();
    let project = store.create_project("integrity").unwrap();
    let db = store.open_project(&project.id).unwrap();
    let users = HistoryFilter {
        url_contains: Some("users".to_owned()),
        ..HistoryFilter::default()
    };
    let mut next = 0;
    for round in 0..10 {
        let batch: Vec<NewExchange> = (next..next + 200).map(exchange).collect();
        next += 200;
        db.record_exchanges(&batch).unwrap();
        let page = db.history(&users, None, 5).unwrap();
        assert_eq!(page.entries[0].started_at, i64::try_from(next - 1).unwrap());
        // Writes after the search, so the next check follows a reorganisation.
        for i in next..next + 20 {
            db.record_exchange(&exchange(i)).unwrap();
        }
        next += 20;
        if let Err(e) = db.integrity_check() {
            panic!("round {round}: {e:?}");
        }
    }
}

#[test]
fn side_files_are_private_and_the_rule_limit_holds() {
    use std::os::unix::fs::PermissionsExt;

    use aegis_model::{HostKind, RuleAction, ScopeRuleInput};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let store = Store::open(&root).unwrap();
    let project = store.create_project("limits").unwrap();
    let db = store.open_project(&project.id).unwrap();
    db.record_exchange(&exchange(1)).unwrap();
    let folder = root.join("projects").join(project.id.as_str());
    let mut seen = Vec::new();
    for path in [
        folder.join("project.db-wal"),
        folder.join("project.db-shm"),
        root.join("app.db-wal"),
    ] {
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", path.display());
        seen.push(mode);
    }
    assert_eq!(seen.len(), 3);

    let rule = ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: "example.test".to_owned(),
        port: None,
        path_prefix: None,
        allow_private: false,
        note: None,
    };
    for _ in 0..500 {
        db.add_rule(&rule).unwrap();
    }
    assert!(db.add_rule(&rule).is_err(), "the 501st rule");
    assert_eq!(db.scope().unwrap().1.len(), 500);
}

#[test]
fn an_interrupted_deletion_is_settled_on_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let projects = root.join("projects");
    let store = Store::open(&root).unwrap();
    let kept = store.create_project("kept").unwrap();
    let gone = store.create_project("gone").unwrap();
    store.set_archived(&gone.id, true).unwrap();
    store.delete_project(&gone.id, "gone").unwrap();
    assert_eq!(std::fs::read_dir(&projects).unwrap().count(), 1);
    drop(store);

    // Stopped before the row was removed, and after it.
    let aside = |id: &str| projects.join(format!(".trash-{id}"));
    std::fs::rename(projects.join(kept.id.as_str()), aside(kept.id.as_str())).unwrap();
    std::fs::create_dir(aside(gone.id.as_str())).unwrap();

    let store = Store::open(&root).unwrap();
    store
        .open_project(&kept.id)
        .unwrap()
        .integrity_check()
        .unwrap();
    assert!(!aside(gone.id.as_str()).exists());
    assert!(!aside(kept.id.as_str()).exists());
}

/// SEC-1: a scope change must reach every request it affects, so only one
/// process may use a data directory.
#[test]
fn a_data_directory_is_used_by_one_store_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let first = Store::open(&root).unwrap();
    first.create_project("Held").unwrap();
    assert!(matches!(Store::open(&root), Err(StoreError::InUse)));
    // The refusal changed nothing, and the first store carries on.
    assert_eq!(first.list_projects().unwrap().len(), 1);

    drop(first);
    // The lock file stays behind; only a held lock refuses.
    assert!(root.join("lock").exists());
    assert_eq!(
        Store::open(&root).unwrap().list_projects().unwrap().len(),
        1
    );
}

#[test]
fn symlink_lock_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(
        &root,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let target = dir.path().join("outside");
    std::fs::write(&target, b"").unwrap();
    std::os::unix::fs::symlink(&target, root.join("lock")).unwrap();
    assert!(matches!(
        Store::open(&root),
        Err(StoreError::UnsafePermissions)
    ));
}
