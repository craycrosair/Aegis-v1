// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! How Repeater follows redirects (migration 20).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::{RedirectFollow, RepeaterSettings, Scheme};
use aegis_store::{CapturedRequest, ExchangeSource, Store};
use rusqlite::Connection;

fn request() -> CapturedRequest {
    CapturedRequest {
        source: ExchangeSource::Repeater,
        started_at: 1_000,
        scheme: Scheme::Http,
        host: "a.test".to_owned(),
        port: 80,
        http_version: "HTTP/1.1".to_owned(),
        method: "GET".to_owned(),
        path: "/".to_owned(),
        search_text: String::new(),
        head: b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
        body: None,
        in_scope: true,
        original: None,
        note: Some("Followed the 302 redirect from exchange 1".to_owned()),
    }
}

#[test]
fn settings_start_at_never_and_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let id = store.create_project("r").unwrap().id;
    let db = store.open_project(&id).unwrap();
    assert_eq!(db.repeater_settings().unwrap(), RepeaterSettings::default());
    assert_eq!(RepeaterSettings::default().follow, RedirectFollow::Never);
    let chosen = RepeaterSettings {
        follow: RedirectFollow::SameHost,
        cookies: true,
    };
    db.set_repeater_settings(chosen).unwrap();
    drop(db);
    assert_eq!(
        store
            .open_project(&id)
            .unwrap()
            .repeater_settings()
            .unwrap(),
        chosen
    );
}

/// migrations/down/project_0020.sql.
#[test]
fn down_migration_to_19_keeps_every_exchange() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let id = store.create_project("down20").unwrap().id;
    let db = store.open_project(&id).unwrap();
    db.set_repeater_settings(RepeaterSettings {
        follow: RedirectFollow::InScope,
        cookies: true,
    })
    .unwrap();
    db.begin_exchange(&request()).unwrap();
    drop(db);
    let path = dir
        .path()
        .join("projects")
        .join(id.as_str())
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
        let version: i32 = raw
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 19);
        let rows: i64 = raw
            .query_row("SELECT COUNT(*) FROM exchange", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }
    // Opening it again upgrades it, with following back at never.
    let db = store.open_project(&id).unwrap();
    assert_eq!(db.repeater_settings().unwrap(), RepeaterSettings::default());
}
