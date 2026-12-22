// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Upstream proxy settings and rules (ADR-0044, migration 17).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::{Scheme, UpstreamHostMatch, UpstreamKind, UpstreamProxyInput, UpstreamRuleInput};
use aegis_store::{
    CapturedRequest, CapturedResponse, ExchangeSource, ProjectDb, Store, StoreError,
};
use rusqlite::Connection;

fn open() -> (tempfile::TempDir, Store, ProjectDb) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("upstream").unwrap();
    let db = store.open_project(&project.id).unwrap();
    (dir, store, db)
}

fn proxy(name: &str) -> UpstreamProxyInput {
    UpstreamProxyInput {
        name: name.to_owned(),
        kind: UpstreamKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: 1080,
        allow_cleartext_credentials: false,
    }
}

fn rule(host_match: UpstreamHostMatch, host: &str, upstream: Option<i64>) -> UpstreamRuleInput {
    UpstreamRuleInput {
        host_match,
        host: host.to_owned(),
        port: None,
        upstream,
        enabled: true,
    }
}

#[test]
fn proxies_and_ordered_rules_round_trip() {
    let (_dir, _store, db) = open();
    assert!(db.upstream_settings().unwrap().proxies.is_empty());
    let corp = db
        .save_upstream_proxy(None, &proxy(" corp "), true)
        .unwrap();
    assert_eq!(corp.proxy.name, "corp");
    let tor = db.save_upstream_proxy(None, &proxy("tor"), false).unwrap();
    let rules = vec![
        rule(UpstreamHostMatch::Exact, "Direct.Example.com", None),
        rule(UpstreamHostMatch::Domain, "*.example.com", Some(corp.id)),
        rule(UpstreamHostMatch::Any, "", Some(tor.id)),
    ];
    let saved = db.set_upstream_rules(&rules).unwrap();
    assert_eq!(saved[0].host, "direct.example.com");
    assert_eq!(saved[1].host, "example.com");
    let settings = db.upstream_settings().unwrap();
    assert_eq!(settings.rules, saved);
    assert_eq!(settings.proxies.len(), 2);
    assert!(settings.proxies[0].has_credentials);

    // Changing a proxy keeps its id; the rules still name it.
    let changed = UpstreamProxyInput {
        kind: UpstreamKind::Https,
        host: "proxy.corp".to_owned(),
        ..proxy("corp")
    };
    db.save_upstream_proxy(Some(corp.id), &changed, false)
        .unwrap();
    let settings = db.upstream_settings().unwrap();
    assert_eq!(settings.proxies[0].proxy.kind, UpstreamKind::Https);
    assert!(!settings.proxies[0].has_credentials);
    db.set_upstream_has_credentials(corp.id, true).unwrap();
    assert!(db.upstream_settings().unwrap().proxies[0].has_credentials);
}

#[test]
fn bad_settings_are_refused_and_nothing_is_half_saved() {
    let (_dir, _store, db) = open();
    let corp = db.save_upstream_proxy(None, &proxy("corp"), false).unwrap();
    assert_eq!(
        db.save_upstream_proxy(None, &proxy("corp"), false)
            .unwrap_err(),
        StoreError::NameTaken
    );
    let bad_host = UpstreamProxyInput {
        host: "proxy:3128".to_owned(),
        ..proxy("x")
    };
    assert_eq!(
        db.save_upstream_proxy(None, &bad_host, false).unwrap_err(),
        StoreError::InvalidInput
    );
    db.set_upstream_rules(&[rule(UpstreamHostMatch::Any, "", Some(corp.id))])
        .unwrap();
    // A rule naming a proxy that does not exist refuses the whole list.
    let mixed = [
        rule(UpstreamHostMatch::Exact, "a.test", None),
        rule(UpstreamHostMatch::Any, "", Some(corp.id + 99)),
    ];
    assert_eq!(
        db.set_upstream_rules(&mixed).unwrap_err(),
        StoreError::InvalidInput
    );
    assert_eq!(db.upstream_settings().unwrap().rules.len(), 1);
    // A proxy a rule names cannot be deleted; once unused it can.
    assert_eq!(
        db.delete_upstream_proxy(corp.id).unwrap_err(),
        StoreError::InvalidInput
    );
    db.set_upstream_rules(&[]).unwrap();
    db.delete_upstream_proxy(corp.id).unwrap();
    assert!(db.upstream_settings().unwrap().proxies.is_empty());
    for i in 0..aegis_model::MAX_UPSTREAM_PROXIES {
        db.save_upstream_proxy(None, &proxy(&format!("p{i}")), false)
            .unwrap();
    }
    assert_eq!(
        db.save_upstream_proxy(None, &proxy("one more"), false)
            .unwrap_err(),
        StoreError::InvalidInput
    );
}

fn request() -> CapturedRequest {
    let head = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
    CapturedRequest {
        source: ExchangeSource::Proxy,
        started_at: 1_000,
        scheme: Scheme::Http,
        host: "a.test".to_owned(),
        port: 80,
        http_version: "HTTP/1.1".to_owned(),
        method: "GET".to_owned(),
        path: "/".to_owned(),
        search_text: String::new(),
        head,
        body: None,
        in_scope: true,
        original: None,
        note: None,
    }
}

#[test]
fn history_records_the_upstream_that_carried_an_exchange() {
    let (_dir, _store, db) = open();
    let via = db.begin_exchange(&request()).unwrap();
    db.complete_exchange(
        via,
        &CapturedResponse {
            status: Some(200),
            head: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
            upstream: Some("corp".to_owned()),
            ..CapturedResponse::default()
        },
    )
    .unwrap();
    let direct = db.begin_exchange(&request()).unwrap();
    db.complete_exchange(
        direct,
        &CapturedResponse {
            status: Some(200),
            head: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
            ..CapturedResponse::default()
        },
    )
    .unwrap();
    assert_eq!(
        db.exchange_entry(via).unwrap().upstream.as_deref(),
        Some("corp")
    );
    assert_eq!(db.exchange_entry(direct).unwrap().upstream, None);
}

#[test]
fn down_migration_to_16_keeps_every_exchange() {
    let (dir, store, db) = open();
    let corp = db.save_upstream_proxy(None, &proxy("corp"), true).unwrap();
    db.set_upstream_rules(&[rule(UpstreamHostMatch::Any, "", Some(corp.id))])
        .unwrap();
    let id = db.begin_exchange(&request()).unwrap();
    db.complete_exchange(
        id,
        &CapturedResponse {
            status: Some(204),
            head: Some(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()),
            upstream: Some("corp".to_owned()),
            ..CapturedResponse::default()
        },
    )
    .unwrap();
    let project = db.id().clone();
    drop(db);
    let path = dir
        .path()
        .join("projects")
        .join(project.as_str())
        .join("project.db");
    {
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0023.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0022.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0021.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0020.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0019.sql"))
            .unwrap();
        // Schema 18 sits on top of 17.
        raw.execute_batch(include_str!("../migrations/down/project_0018.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0017.sql"))
            .unwrap();
        let version: i32 = raw
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 16);
        let rows: i64 = raw
            .query_row("SELECT COUNT(*) FROM exchange", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }
    // Opening it again upgrades it, with no upstream settings left.
    let db = store.open_project(&project).unwrap();
    assert!(db.upstream_settings().unwrap().proxies.is_empty());
    assert_eq!(db.exchange_entry(id).unwrap().upstream, None);
    assert_eq!(db.exchange_entry(id).unwrap().status, Some(204));
}

/// migrations/down/project_0019.sql: schema 18 cannot hold a rule that is
/// off, so those go rather than come back on; the rest stay in order.
#[test]
fn down_migration_to_18_drops_only_the_rules_that_were_off() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let db = store
        .open_project(&store.create_project("down19").unwrap().id)
        .unwrap();
    let corp = db.save_upstream_proxy(None, &proxy("corp"), false).unwrap();
    let mut off = rule(UpstreamHostMatch::Exact, "off.test", Some(corp.id));
    off.enabled = false;
    db.set_upstream_rules(&[
        rule(UpstreamHostMatch::Exact, "first.test", Some(corp.id)),
        off,
        rule(UpstreamHostMatch::Any, "", None),
    ])
    .unwrap();
    let project = db.id().clone();
    drop(db);
    let path = dir
        .path()
        .join("projects")
        .join(project.as_str())
        .join("project.db");
    {
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0023.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0022.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0021.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0020.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0019.sql"))
            .unwrap();
        let version: i32 = raw
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 18);
        let hosts: Vec<String> = raw
            .prepare("SELECT host FROM upstream_rule ORDER BY position")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(hosts, ["first.test", ""]);
    }
    // Opening it again upgrades it, with the kept rules on.
    let db = store.open_project(&project).unwrap();
    let rules = db.upstream_settings().unwrap().rules;
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|r| r.enabled));
}
