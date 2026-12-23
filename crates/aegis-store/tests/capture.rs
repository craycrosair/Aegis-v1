// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! M1 capture: attempt-first recording with bodies, detail, full-text search
//! and the new filters, intercept settings, Repeater tabs, and the upgrade of a
//! version 1 project database.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::Scheme;
use aegis_store::{
    CapturedBody, CapturedRequest, CapturedResponse, ExchangeSource, HistoryFilter,
    InterceptSettings, ProjectDb, RepeaterProtocol, RepeaterTab, Store, StoreError,
};
use rusqlite::Connection;

fn request(host: &str, path: &str, body: Option<&[u8]>, text: &str) -> CapturedRequest {
    let head =
        format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Trace: {text}\r\n\r\n").into_bytes();
    CapturedRequest {
        source: ExchangeSource::Proxy,
        started_at: 1_000,
        scheme: Scheme::Https,
        host: host.to_owned(),
        port: 443,
        http_version: "HTTP/1.1".to_owned(),
        method: "POST".to_owned(),
        path: path.to_owned(),
        search_text: String::from_utf8_lossy(&head).into_owned(),
        head,
        body: body.map(|b| CapturedBody {
            data: b.to_vec(),
            size: b.len() as u64,
            truncated: false,
        }),
        in_scope: true,
        original: None,
        note: None,
    }
}

fn response(status: u16, mime: &str, body: &[u8], text: &str) -> CapturedResponse {
    let head = format!("HTTP/1.1 {status} OK\r\nContent-Type: {mime}\r\n\r\n").into_bytes();
    CapturedResponse {
        duration_ms: Some(12),
        hold_ms: None,
        remote_ip: Some("127.0.0.1".to_owned()),
        upstream: None,
        http_version: None,
        status: Some(status),
        mime: Some(mime.to_owned()),
        head: Some(head),
        body: Some(CapturedBody {
            data: body.to_vec(),
            size: body.len() as u64,
            truncated: false,
        }),
        original: None,
        note: None,
        error: None,
        search_text: format!("{}\n{text}", String::from_utf8_lossy(body)),
    }
}

fn open() -> (tempfile::TempDir, Store, ProjectDb) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("capture").unwrap();
    let db = store.open_project(&project.id).unwrap();
    (dir, store, db)
}

fn ids(db: &ProjectDb, filter: &HistoryFilter) -> Vec<i64> {
    db.history(filter, None, 100)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.id)
        .collect()
}

#[test]
fn attempt_first_then_completed_with_bodies() {
    let (_dir, _store, db) = open();
    let id = db
        .begin_exchange(&request(
            "a.test",
            "/login",
            Some(b"{\"user\":\"x\"}"),
            "one",
        ))
        .unwrap();
    let pending = db.exchange_detail(id).unwrap();
    assert_eq!(pending.entry.status, None);
    assert_eq!(
        pending.request_body.as_ref().unwrap().data,
        b"{\"user\":\"x\"}"
    );
    assert!(pending.response_head.is_none());

    let big: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    db.complete_exchange(id, &response(200, "application/octet-stream", &big, ""))
        .unwrap();
    let done = db.exchange_detail(id).unwrap();
    assert_eq!(done.entry.status, Some(200));
    // The row alone, without its bodies, reads the same.
    assert_eq!(db.exchange_entry(id).unwrap(), done.entry);
    assert!(matches!(
        db.exchange_entry(id + 1000),
        Err(aegis_store::StoreError::NotFound)
    ));
    assert_eq!(done.entry.duration_ms, Some(12));
    let body = done.response_body.unwrap();
    assert_eq!(body.data, big);
    assert_eq!(body.size, 5_000_000);
    assert!(!body.truncated);
    assert_eq!(
        done.entry.response_size,
        Some(i64::try_from(done.response_head.unwrap().len() + big.len()).unwrap())
    );
    assert_eq!(db.body_bytes_used().unwrap(), 5_000_000 + 12);

    // The same body again is stored once.
    let again = db
        .begin_exchange(&request(
            "a.test",
            "/again",
            Some(b"{\"user\":\"x\"}"),
            "two",
        ))
        .unwrap();
    assert!(again > id);
    assert_eq!(db.body_bytes_used().unwrap(), 5_000_000 + 12);
    assert_eq!(
        db.complete_exchange(999, &CapturedResponse::default()),
        Err(StoreError::NotFound)
    );
}

/// F-09: time held in Intercept is kept apart from the total, and an
/// exchange that was never held says so.
#[test]
fn hold_time_is_stored_apart_from_the_total() {
    let (_dir, _store, db) = open();
    let held = db
        .begin_exchange(&request("a.test", "/held", None, ""))
        .unwrap();
    let mut answer = response(200, "text/plain", b"ok", "");
    answer.duration_ms = Some(162_000);
    answer.hold_ms = Some(160_500);
    db.complete_exchange(held, &answer).unwrap();
    let plain = db
        .begin_exchange(&request("a.test", "/plain", None, ""))
        .unwrap();
    db.complete_exchange(plain, &response(200, "text/plain", b"ok", ""))
        .unwrap();

    let entry = db.exchange_entry(held).unwrap();
    assert_eq!(entry.duration_ms, Some(162_000));
    assert_eq!(entry.hold_ms, Some(160_500));
    assert_eq!(db.exchange_entry(plain).unwrap().hold_ms, None);
    let listed: Vec<_> = db
        .history(&HistoryFilter::default(), None, 10)
        .unwrap()
        .entries
        .into_iter()
        .map(|e| (e.id, e.hold_ms))
        .collect();
    assert!(listed.contains(&(held, Some(160_500))));
    assert!(listed.contains(&(plain, None)));
}

#[test]
fn down_migration_to_14_keeps_every_exchange() {
    let (dir, store, db) = open();
    let id = db
        .begin_exchange(&request("a.test", "/held", None, ""))
        .unwrap();
    let mut answer = response(200, "text/plain", b"ok", "");
    answer.hold_ms = Some(900);
    db.complete_exchange(id, &answer).unwrap();
    let project = db.id().clone();
    drop(db);
    let path = dir
        .path()
        .join("projects")
        .join(project.as_str())
        .join("project.db");
    {
        let raw = Connection::open(&path).unwrap();
        // Schemas 16 and 17 sit on top of 15; going down to 14 passes through them.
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
        raw.execute_batch(include_str!("../migrations/down/project_0016.sql"))
            .unwrap();
        raw.execute_batch(include_str!("../migrations/down/project_0015.sql"))
            .unwrap();
        let version: i32 = raw
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 14);
        let rows: i64 = raw
            .query_row("SELECT COUNT(*) FROM exchange", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }
    // Opening it again upgrades it; the hold is gone, the exchange is not.
    let db = store.open_project(&project).unwrap();
    let entry = db.exchange_entry(id).unwrap();
    assert_eq!(entry.hold_ms, None);
    assert_eq!(entry.duration_ms, Some(12));
}

#[test]
fn failures_and_edits_are_kept() {
    let (_dir, _store, db) = open();
    let mut edited = request("a.test", "/x", None, "t");
    edited.original = Some(b"POST /x HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec());
    edited.note = Some("edited in Intercept".to_owned());
    let id = db.begin_exchange(&edited).unwrap();
    db.complete_exchange(
        id,
        &CapturedResponse {
            error: Some("upstream certificate is not trusted".to_owned()),
            ..CapturedResponse::default()
        },
    )
    .unwrap();
    let detail = db.exchange_detail(id).unwrap();
    assert!(detail.entry.edited);
    assert_eq!(detail.entry.note.as_deref(), Some("edited in Intercept"));
    assert_eq!(
        detail.entry.error.as_deref(),
        Some("upstream certificate is not trusted")
    );
    assert_eq!(detail.original_request, edited.original);
}

#[test]
fn full_text_and_new_filters_are_exact() {
    let (_dir, _store, db) = open();
    let a = db
        .begin_exchange(&request("a.test", "/a", None, "needle-in-request"))
        .unwrap();
    db.complete_exchange(
        a,
        &response(200, "text/html; charset=utf-8", b"<p>hello</p>", ""),
    )
    .unwrap();
    let b = db
        .begin_exchange(&request("b.test", "/b", None, "other"))
        .unwrap();
    db.complete_exchange(
        b,
        &response(404, "application/json", b"{\"needle-in-body\":1}", ""),
    )
    .unwrap();
    let mut out = request("c.test", "/c", None, "other");
    out.in_scope = false;
    let c = db.begin_exchange(&out).unwrap();

    let text = |t: &str| HistoryFilter {
        text: Some(t.to_owned()),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &text("needle-in-request")), vec![a]);
    assert_eq!(ids(&db, &text("needle-in-body")), vec![b]);
    assert_eq!(ids(&db, &text("needle")), vec![b, a]);
    assert_eq!(ids(&db, &text("Host: c.test")), vec![c]);
    assert!(ids(&db, &text("absent-term")).is_empty());
    assert_eq!(
        db.history(&text("ab"), None, 10).unwrap_err(),
        StoreError::InvalidInput
    );

    let mime = HistoryFilter {
        mime: Some("text/html".to_owned()),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &mime), vec![a]);
    let scope = HistoryFilter {
        in_scope: Some(false),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &scope), vec![c]);
    let class = HistoryFilter {
        status_class: Some(4),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &class), vec![b]);
    let both = HistoryFilter {
        status_class: Some(2),
        text: Some("needle".to_owned()),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &both), vec![a]);

    db.delete_exchange(b).unwrap();
    assert_eq!(ids(&db, &text("needle")), vec![a]);
    db.integrity_check().unwrap();
}

#[test]
fn intercept_settings_and_repeater_tabs_persist() {
    let dir = tempfile::tempdir().unwrap();
    let id = {
        let store = Store::open(dir.path()).unwrap();
        let project = store.create_project("persist").unwrap();
        let db = store.open_project(&project.id).unwrap();
        assert_eq!(
            db.intercept_settings().unwrap(),
            InterceptSettings::default()
        );
        db.set_intercept_settings(InterceptSettings {
            requests: true,
            responses: false,
            websockets: true,
        })
        .unwrap();
        let mut tab = RepeaterTab {
            id: 0,
            position: 0,
            title: "login".to_owned(),
            scheme: Scheme::Https,
            host: "a.test".to_owned(),
            port: 443,
            protocol: RepeaterProtocol::Http2,
            request: b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            update_length: true,
            last_exchange: None,
        };
        tab.id = db.save_repeater_tab(&tab).unwrap();
        tab.title = "renamed".to_owned();
        db.save_repeater_tab(&tab).unwrap();
        let second = RepeaterTab {
            id: 0,
            position: 1,
            protocol: RepeaterProtocol::Http1,
            ..tab.clone()
        };
        let second_id = db.save_repeater_tab(&second).unwrap();
        db.delete_repeater_tab(second_id).unwrap();
        assert_eq!(db.delete_repeater_tab(second_id), Err(StoreError::NotFound));
        project.id
    };
    let store = Store::open(dir.path()).unwrap();
    let db = store.open_project(&id).unwrap();
    assert_eq!(
        db.intercept_settings().unwrap(),
        InterceptSettings {
            requests: true,
            responses: false,
            websockets: true,
        }
    );
    let tabs = db.repeater_tabs().unwrap();
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0].title, "renamed");
    assert_eq!(tabs[0].protocol, RepeaterProtocol::Http2);
}

#[test]
fn a_version_1_project_is_upgraded_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("old").unwrap();
    let path = dir
        .path()
        .join("projects")
        .join(project.id.as_str())
        .join("project.db");
    drop(store.open_project(&project.id).unwrap());
    {
        // Turn the fresh database back into what version 0.1.0 wrote (schema 1).
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(
            "DROP TABLE repeater_settings; DROP TRIGGER scan_evidence_deleted; DROP TABLE upstream_rule; DROP TABLE upstream_proxy; ALTER TABLE exchange DROP COLUMN upstream; DROP INDEX exchange_source; ALTER TABLE exchange DROP COLUMN hold_ms; DROP TABLE scan_import; DROP TABLE scan_occurrence; DROP TABLE scan_issue; DROP TABLE oob_cursor; DROP TABLE oob_interaction; DROP TABLE oob_payload; DROP TABLE oob_settings; ALTER TABLE intercept_settings DROP COLUMN websockets; DROP TABLE ws_message; DROP TABLE session_rule; DROP TABLE session_macro_extractor; DROP TABLE session_macro_step; DROP TABLE session_macro; DROP TABLE cookie_jar; DROP TABLE organizer_item; DROP TABLE scan_finding; ALTER TABLE exchange DROP COLUMN tool; DROP TABLE match_rule; DROP TABLE access_role_header; DROP TABLE access_role;
             DROP TABLE environment_variable; DROP TABLE environment;
             DROP INDEX exchange_tag_by_tag; DROP TABLE exchange_tag; DROP INDEX exchange_highlight;
             ALTER TABLE exchange DROP COLUMN highlight; ALTER TABLE exchange DROP COLUMN comment;
             DROP TRIGGER repeater_tab_limit; DROP TABLE repeater_tab; DROP TABLE intercept_settings;
             DROP TRIGGER exchange_text_fts_cleanup; DROP TABLE exchange_text_fts;
             DROP INDEX exchange_mime; DROP INDEX exchange_scope;
             ALTER TABLE exchange DROP COLUMN note; ALTER TABLE exchange DROP COLUMN original_request;
             ALTER TABLE exchange DROP COLUMN original_response; ALTER TABLE project DROP COLUMN body_bytes;
             INSERT INTO exchange (source, started_at, scheme, host, port, http_version, method, path,
                request_size, request_head, in_scope) VALUES ('operation', 5, 'https', 'old.test', 443,
                'HTTP/1.1', 'GET', '/', 0, X'', 1);
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }
    let db = store.open_project(&project.id).unwrap();
    let page = db.history(&HistoryFilter::default(), None, 10).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].host, "old.test");
    assert_eq!(page.entries[0].hold_ms, None);
    assert!(db.repeater_tabs().unwrap().is_empty());
    let raw = Connection::open(&path).unwrap();
    let version: i32 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, aegis_store::PROJECT_SCHEMA_VERSION);
}

#[test]
fn history_cursors_survive_a_round_trip_through_the_ui() {
    let (_dir, _store, db) = open();
    for i in 0..5 {
        let mut r = request("a.test", &format!("/{i}"), None, "x");
        r.started_at = 1_000 + i;
        db.begin_exchange(&r).unwrap();
    }
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let first = cursor.is_none();
        let page = db.history(&HistoryFilter::default(), cursor, 2).unwrap();
        // F-15: the first page carries the count of everything the filter
        // matches, read with it; later pages carry none.
        assert_eq!(page.total, first.then_some(5));
        seen.extend(page.entries.iter().map(|e| e.id));
        let Some(next) = page.next else { break };
        let token = next.to_token();
        cursor = Some(aegis_store::HistoryCursor::from_token(&token).unwrap());
        assert_eq!(cursor, Some(next));
    }
    assert_eq!(seen.len(), 5);
    let narrowed = HistoryFilter {
        url_contains: Some("/3".to_owned()),
        ..HistoryFilter::default()
    };
    assert_eq!(db.history(&narrowed, None, 2).unwrap().total, Some(1));
    for bad in ["", "t", "t1", "tx.1", "i", "ix", "z1", "t1.2.3"] {
        assert!(
            aegis_store::HistoryCursor::from_token(bad).is_none(),
            "{bad}"
        );
    }
}

#[test]
fn websocket_messages_page_in_order_and_go_with_their_exchange() {
    use aegis_store::{MAX_WS_PAYLOAD, StoredWsMessage, WsMessageKind};
    let (_dir, _store, db) = open();
    let id = db
        .begin_exchange(&request("a.test", "/ws", None, "ws"))
        .unwrap();
    let message = |n: u8, from_client: bool| StoredWsMessage {
        id: 0,
        from_client,
        kind: WsMessageKind::Text,
        payload: vec![b'0' + n],
        size: 1,
        truncated: false,
        compressed: n == 2,
        inflate_failed: false,
        lost_before: u32::from(n == 3),
        at: i64::from(n),
    };
    for n in 0..5u8 {
        db.add_ws_message(id, &message(n, n % 2 == 0)).unwrap();
    }
    let first = db.ws_messages(id, None, 3).unwrap();
    assert_eq!(
        first.iter().map(|m| m.payload.clone()).collect::<Vec<_>>(),
        [b"0".to_vec(), b"1".to_vec(), b"2".to_vec()]
    );
    assert!(first[0].from_client && !first[1].from_client && first[2].compressed);
    let rest = db.ws_messages(id, Some(first[2].id), 3).unwrap();
    assert_eq!(rest.len(), 2);
    assert_eq!(rest[0].lost_before, 1);
    assert_eq!(db.ws_message_count(id).unwrap(), 5);

    // A payload over the keep limit is cut and marked.
    let mut big = message(9, true);
    big.payload = vec![b'x'; MAX_WS_PAYLOAD + 10];
    db.add_ws_message(id, &big).unwrap();
    let last = db.ws_messages(id, Some(rest[1].id), 10).unwrap();
    assert_eq!(last[0].payload.len(), MAX_WS_PAYLOAD);
    assert!(last[0].truncated);

    db.append_exchange_note(id, "WebSocket closed: 6 messages recorded")
        .unwrap();
    assert_eq!(
        db.exchange_entry(id).unwrap().note.as_deref(),
        Some("WebSocket closed: 6 messages recorded")
    );

    db.delete_exchange(id).unwrap();
    assert_eq!(db.ws_message_count(id).unwrap(), 0);
}

/// HTTP history lists proxied and imported traffic; the tools' requests are
/// in Logger. The count is read with the page, so the Dashboard's number and
/// History's agree.
#[test]
fn history_can_ask_for_several_sources_at_once() {
    let (_dir, _store, db) = open();
    let mut ids = Vec::new();
    for source in [
        ExchangeSource::Proxy,
        ExchangeSource::Import,
        ExchangeSource::Repeater,
        ExchangeSource::Intruder,
        ExchangeSource::Scanner,
    ] {
        let mut r = request("a.test", "/x", None, "");
        r.source = source;
        let id = db.begin_exchange(&r).unwrap();
        db.complete_exchange(id, &response(200, "text/plain", b"ok", ""))
            .unwrap();
        ids.push((source, id));
    }
    let both = HistoryFilter {
        sources: vec![ExchangeSource::Proxy, ExchangeSource::Import],
        ..HistoryFilter::default()
    };
    let page = db.history(&both, None, 100).unwrap();
    let mut got: Vec<i64> = page.entries.iter().map(|e| e.id).collect();
    got.sort_unstable();
    let mut want = vec![
        id_of(&ids, ExchangeSource::Proxy),
        id_of(&ids, ExchangeSource::Import),
    ];
    want.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(page.total, Some(2));

    // A source Aegis records with a tool, mixed with a plain one.
    let mixed = HistoryFilter {
        sources: vec![ExchangeSource::Intruder, ExchangeSource::Import],
        ..HistoryFilter::default()
    };
    let mut got: Vec<i64> = db
        .history(&mixed, None, 100)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.id)
        .collect();
    got.sort_unstable();
    let mut want = vec![
        id_of(&ids, ExchangeSource::Intruder),
        id_of(&ids, ExchangeSource::Import),
    ];
    want.sort_unstable();
    assert_eq!(got, want);

    // With `source` too, both must hold.
    let narrowed = HistoryFilter {
        source: Some(ExchangeSource::Proxy),
        ..both
    };
    let page = db.history(&narrowed, None, 100).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].id, id_of(&ids, ExchangeSource::Proxy));
}

fn id_of(ids: &[(ExchangeSource, i64)], source: ExchangeSource) -> i64 {
    ids.iter().find(|(s, _)| *s == source).unwrap().1
}

/// Owner test 0.12.0 F3 and E-2: a CONNECT row written by 0.12.0 has its host
/// twice in every address, and a row whose connection ended early reads as
/// still waiting. Schema 21 repairs both, and only those.
#[test]
fn schema_21_repairs_connect_rows_and_rows_left_open() {
    let (dir, store, db) = open();
    let mut tunnel = request("127.0.0.1", "127.0.0.1:8000", None, "");
    tunnel.method = "CONNECT".to_owned();
    tunnel.port = 8000;
    let tunnel = db.begin_exchange(&tunnel).unwrap();
    let ended = response(200, "text/plain", b"ok", "");
    db.complete_exchange(tunnel, &ended).unwrap();
    let left_open = db
        .begin_exchange(&request("a.test", "/left", None, ""))
        .unwrap();
    let whole = db
        .begin_exchange(&request("a.test", "/whole", None, ""))
        .unwrap();
    db.complete_exchange(whole, &ended).unwrap();
    let mut imported = request("a.test", "/imported", None, "");
    imported.source = ExchangeSource::Import;
    let imported = db.begin_exchange(&imported).unwrap();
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
        let version: i32 = raw
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 20);
    }

    let db = store.open_project(&project).unwrap();
    let entry = db.exchange_entry(tunnel).unwrap();
    assert_eq!(
        (entry.host.as_str(), entry.path.as_str()),
        ("127.0.0.1", "")
    );
    assert_eq!(entry.status, Some(200));
    let find = |url: &str| {
        let filter = HistoryFilter {
            url_contains: Some(url.to_owned()),
            ..HistoryFilter::default()
        };
        let page = db.history(&filter, None, 10).unwrap();
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>()
    };
    assert_eq!(find("https://127.0.0.1:8000"), [tunnel]);
    assert!(find("8000127").is_empty());
    let left = db.exchange_entry(left_open).unwrap();
    assert!(left.error.unwrap().contains("closed first"));
    assert_eq!(db.exchange_entry(whole).unwrap().error, None);
    assert_eq!(db.exchange_entry(imported).unwrap().error, None);

    // A tunnel is not a page.
    let (map, _) = db.site_map().unwrap();
    assert!(map.iter().all(|e| e.method != "CONNECT"), "{map:?}");
    assert_eq!(map.len(), 3);
}

/// E-1 of the Scan history review: "every source but one" is a rule, not a
/// list, so a source this build does not know is met and never passed over
/// without a word.
#[test]
fn history_without_one_source_passes_over_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("sources").unwrap();
    let db = store.open_project(&project.id).unwrap();
    let all = [
        ExchangeSource::Proxy,
        ExchangeSource::Repeater,
        ExchangeSource::Operation,
        ExchangeSource::Import,
        ExchangeSource::Intruder,
        ExchangeSource::Scanner,
        ExchangeSource::Sequencer,
        ExchangeSource::Crawler,
    ];
    for source in all {
        let mut r = request("a.test", "/x", None, "");
        r.source = source;
        let id = db.begin_exchange(&r).unwrap();
        db.complete_exchange(id, &response(200, "text/plain", b"ok", ""))
            .unwrap();
    }
    for left_out in all {
        let filter = HistoryFilter {
            not_source: Some(left_out),
            ..HistoryFilter::default()
        };
        let page = db.history(&filter, None, 100).unwrap();
        let mut got: Vec<_> = page.entries.iter().map(|e| e.source.as_str()).collect();
        got.sort_unstable();
        let mut want: Vec<_> = all.iter().map(|s| s.as_str()).collect();
        want.retain(|s| *s != left_out.as_str());
        want.sort_unstable();
        assert_eq!(got, want);
    }

    // A row of a later build's tool.
    let path = dir.path().join("projects").join(project.id.as_str());
    let raw = Connection::open(path.join("project.db")).unwrap();
    raw.execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    let changed = raw.execute(
        "UPDATE exchange SET tool = 'later' WHERE tool = 'crawler'",
        [],
    );
    assert_eq!(changed.unwrap(), 1);
    let filter = HistoryFilter {
        not_source: Some(ExchangeSource::Scanner),
        ..HistoryFilter::default()
    };
    assert!(db.history(&filter, None, 100).is_err());
}
