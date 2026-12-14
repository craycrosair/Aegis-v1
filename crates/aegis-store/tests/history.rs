// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Test code: a failed assumption should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use aegis_model::Scheme;
use aegis_store::{ExchangeSource, HistoryFilter, NewExchange, ProjectDb, Store, StoreError};
use tempfile::tempdir;

fn make_exchange(
    started_at: i64,
    scheme: Scheme,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    status: Option<u16>,
) -> NewExchange {
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
    NewExchange {
        source: ExchangeSource::Proxy,
        started_at,
        duration_ms: Some(15),
        scheme,
        host: host.to_owned(),
        port,
        remote_ip: Some("203.0.113.5".to_owned()),
        http_version: "HTTP/1.1".to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        status,
        mime: Some("application/json".to_owned()),
        request_head: req,
        response_head: status.map(|s| format!("HTTP/1.1 {s} OK\r\n\r\n").into_bytes()),
        response_size: status.map(|_| 128),
        in_scope: true,
        error: None,
    }
}

fn collect_all_ids(db: &ProjectDb, filter: &HistoryFilter, page_size: u32) -> Vec<i64> {
    let mut ids = Vec::new();
    let mut cursor = None;
    loop {
        let page = db.history(filter, cursor, page_size).unwrap();
        for entry in &page.entries {
            ids.push(entry.id);
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    ids
}

#[test]
fn new_exchange_debug_does_not_leak_heads_or_path() {
    let mut ex = make_exchange(
        1000,
        Scheme::Https,
        "api.example.test",
        443,
        "POST",
        "/reset?token=SECRET_PATH_TOKEN",
        Some(200),
    );
    ex.request_head =
        b"POST /reset HTTP/1.1\r\nAuthorization: Bearer SECRET_REQ_TOKEN\r\n\r\n".to_vec();
    ex.response_head =
        Some(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=SECRET_RESP_TOKEN\r\n\r\n".to_vec());

    let debug_str = format!("{ex:?}");
    assert!(!debug_str.contains("SECRET_PATH_TOKEN"));
    assert!(!debug_str.contains("SECRET_REQ_TOKEN"));
    assert!(!debug_str.contains("SECRET_RESP_TOKEN"));
}

#[test]
fn filters_combined_filters_and_delete_fts_cleanup() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let proj = store.create_project("Filters").unwrap();
    let db = store.open_project(&proj.id).unwrap();

    // Empty batch is a no-op.
    assert!(db.record_exchanges(&[]).unwrap().is_empty());

    let batch = vec![
        make_exchange(
            100,
            Scheme::Https,
            "api.example.test",
            443,
            "GET",
            "/api/v1/users?q=1",
            Some(200),
        ),
        make_exchange(
            200,
            Scheme::Https,
            "api.example.test",
            443,
            "POST",
            "/api/v1/orders?q=2",
            Some(201),
        ),
        make_exchange(
            300,
            Scheme::Http,
            "static.example.test",
            8080,
            "GET",
            "/assets/app.js",
            Some(304),
        ),
        make_exchange(
            400,
            Scheme::Https,
            "api.example.test",
            8443,
            "GET",
            "/a%b/item",
            Some(200),
        ),
        make_exchange(
            500,
            Scheme::Https,
            "api.example.test",
            8443,
            "GET",
            "/axb/item",
            Some(200),
        ),
        make_exchange(
            600,
            Scheme::Https,
            "api.example.test",
            8443,
            "GET",
            "/a_b/item",
            Some(200),
        ),
        make_exchange(
            700,
            Scheme::Https,
            "api.example.test",
            443,
            "DELETE",
            "/api/v2/items/9",
            Some(404),
        ),
    ];
    let ids = db.record_exchanges(&batch).unwrap();
    assert_eq!(ids.len(), 7);
    assert_eq!(db.history_count().unwrap(), 7);

    // Individual filters.
    let by_host = collect_all_ids(
        &db,
        &HistoryFilter {
            host: Some("static.example.test".to_owned()),
            ..Default::default()
        },
        50,
    );
    assert_eq!(by_host, vec![ids[2]]);

    let by_method = collect_all_ids(
        &db,
        &HistoryFilter {
            method: Some("POST".to_owned()),
            ..Default::default()
        },
        50,
    );
    assert_eq!(by_method, vec![ids[1]]);

    let by_status = collect_all_ids(
        &db,
        &HistoryFilter {
            status: Some(404),
            ..Default::default()
        },
        50,
    );
    assert_eq!(by_status, vec![ids[6]]);

    // Time bounds: from inclusive (>=), to exclusive (<).
    let by_time = collect_all_ids(
        &db,
        &HistoryFilter {
            from: Some(200),
            to: Some(500),
            ..Default::default()
        },
        50,
    );
    assert_eq!(by_time, vec![ids[3], ids[2], ids[1]]);

    // path_prefix must use range comparison, so % and _ are literal, never LIKE wildcards.
    let literal_percent = collect_all_ids(
        &db,
        &HistoryFilter {
            path_prefix: Some("/a%b/".to_owned()),
            ..Default::default()
        },
        50,
    );
    assert_eq!(literal_percent, vec![ids[3]]);

    let literal_underscore = collect_all_ids(
        &db,
        &HistoryFilter {
            path_prefix: Some("/a_b/".to_owned()),
            ..Default::default()
        },
        50,
    );
    assert_eq!(literal_underscore, vec![ids[5]]);

    let api_prefix = collect_all_ids(
        &db,
        &HistoryFilter {
            path_prefix: Some("/api/".to_owned()),
            ..Default::default()
        },
        50,
    );
    assert_eq!(api_prefix, vec![ids[6], ids[1], ids[0]]);

    // Combined filters.
    let combined = collect_all_ids(
        &db,
        &HistoryFilter {
            host: Some("api.example.test".to_owned()),
            method: Some("GET".to_owned()),
            status: Some(200),
            from: Some(100),
            to: Some(500),
            path_prefix: Some("/api/".to_owned()),
            url_contains: Some("users".to_owned()),
            ..HistoryFilter::default()
        },
        50,
    );
    assert_eq!(combined, vec![ids[0]]);

    // Verify request_size metadata matches request_head length.
    let page = db
        .history(
            &HistoryFilter {
                host: Some("static.example.test".to_owned()),
                ..Default::default()
            },
            None,
            10,
        )
        .unwrap();
    assert_eq!(
        page.entries[0].request_size,
        batch[2].request_head.len() as i64
    );

    // Delete exchange and verify FTS index is cleaned up too.
    db.delete_exchange(ids[1]).unwrap();
    assert_eq!(db.history_count().unwrap(), 6);
    assert_eq!(
        db.delete_exchange(ids[1]).unwrap_err(),
        StoreError::NotFound
    );
    assert!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("orders".to_owned()),
                ..Default::default()
            },
            50,
        )
        .is_empty()
    );

    db.integrity_check().unwrap();
}

#[test]
fn url_contains_handles_quotes_percent_asterisk_empty_and_short_terms() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let proj = store.create_project("UrlSearch").unwrap();
    let db = store.open_project(&proj.id).unwrap();

    let id_quote = db
        .record_exchange(&make_exchange(
            10,
            Scheme::Https,
            "q.example.test",
            443,
            "GET",
            "/search?q=a\"b",
            Some(200),
        ))
        .unwrap();
    let id_pct = db
        .record_exchange(&make_exchange(
            20,
            Scheme::Https,
            "pct.example.test",
            8443,
            "GET",
            "/discount/100%25off",
            Some(200),
        ))
        .unwrap();
    let id_star = db
        .record_exchange(&make_exchange(
            30,
            Scheme::Http,
            "star.example.test",
            80,
            "GET",
            "/glob/foo*bar/v2",
            Some(200),
        ))
        .unwrap();
    let id_other = db
        .record_exchange(&make_exchange(
            40,
            Scheme::Https,
            "plain.example.test",
            443,
            "GET",
            "/healthz",
            Some(200),
        ))
        .unwrap();

    // Empty url_contains behaves like no filter.
    let all_empty = collect_all_ids(
        &db,
        &HistoryFilter {
            url_contains: Some(String::new()),
            ..Default::default()
        },
        10,
    );
    assert_eq!(all_empty, vec![id_other, id_star, id_pct, id_quote]);

    // 3+ char FTS5 queries with quotes, %, *, and :port.
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("a\"b".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_quote]
    );
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("100%".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_pct]
    );
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("foo*bar".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_star]
    );
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some(":8443/".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_pct]
    );

    // 1-2 char short terms (case-insensitive instr fallback).
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("\"".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_quote]
    );
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("%".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_pct]
    );
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("*".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_star]
    );
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("V2".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_star]
    );
    assert_eq!(
        collect_all_ids(
            &db,
            &HistoryFilter {
                url_contains: Some("Z".to_owned()),
                ..Default::default()
            },
            10,
        ),
        vec![id_other]
    );
}

#[test]
fn pagination_has_no_gaps_or_repeats_with_equal_timestamps_and_clamps_limit() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let proj = store.create_project("Pagination").unwrap();
    let db = store.open_project(&proj.id).unwrap();

    // 12 rows: several share identical timestamps, and 12 is divisible by page size 3.
    let mut batch = Vec::new();
    for i in 0..12_i64 {
        let ts = match i {
            0..=3 => 1000,
            4..=7 => 2000,
            _ => 3000,
        };
        batch.push(make_exchange(
            ts,
            Scheme::Https,
            "page.example.test",
            443,
            "GET",
            &format!("/needle/item/{i}"),
            Some(200),
        ));
    }
    let ids = db.record_exchanges(&batch).unwrap();
    let expected_desc: Vec<i64> = ids.iter().copied().rev().collect();

    // Time-based pagination (page size 3 -> exact multiple of 12).
    let paged_time = collect_all_ids(&db, &HistoryFilter::default(), 3);
    assert_eq!(paged_time, expected_desc);

    // FTS-based pagination (3+ chars).
    let paged_fts = collect_all_ids(
        &db,
        &HistoryFilter {
            url_contains: Some("needle".to_owned()),
            ..Default::default()
        },
        5,
    );
    assert_eq!(paged_fts, expected_desc);

    // Short-term pagination (2 chars).
    let paged_short = collect_all_ids(
        &db,
        &HistoryFilter {
            url_contains: Some("it".to_owned()),
            ..Default::default()
        },
        4,
    );
    assert_eq!(paged_short, expected_desc);

    // Limit clamping: 0 -> clamped to 1.
    let one = db.history(&HistoryFilter::default(), None, 0).unwrap();
    assert_eq!(one.entries.len(), 1);
    assert!(one.next.is_some());

    // Limit clamping: > 500 -> clamped to 500.
    let extra: Vec<NewExchange> = (0..505)
        .map(|i| {
            make_exchange(
                4000 + i,
                Scheme::Https,
                "bulk.example.test",
                443,
                "GET",
                &format!("/bulk/{i}"),
                Some(200),
            )
        })
        .collect();
    db.record_exchanges(&extra).unwrap();
    let capped = db.history(&HistoryFilter::default(), None, 1000).unwrap();
    assert_eq!(capped.entries.len(), 500);
    assert!(capped.next.is_some());
}

#[test]
fn concurrent_writer_and_readers_proceed_without_errors() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let proj = store.create_project("Concurrent").unwrap();
    let db = Arc::new(store.open_project(&proj.id).unwrap());

    let writer_db = Arc::clone(&db);
    let writer = std::thread::spawn(move || {
        for i in 0..200_i64 {
            let ex = make_exchange(
                10_000 + i,
                Scheme::Https,
                "conc.example.test",
                443,
                "GET",
                &format!("/conc/path/{i}"),
                Some(200),
            );
            writer_db.record_exchange(&ex).unwrap();
        }
    });

    let mut readers = Vec::new();
    for _ in 0..3 {
        let reader_db = Arc::clone(&db);
        readers.push(std::thread::spawn(move || {
            let mut prev_count = 0_i64;
            for _ in 0..100 {
                let count = reader_db.history_count().unwrap();
                assert!(count >= prev_count);
                prev_count = count;

                let page = reader_db
                    .history(&HistoryFilter::default(), None, 20)
                    .unwrap();
                assert!(page.entries.len() <= 20);

                let _ = reader_db.scope().unwrap();
                let _ = reader_db.settings().unwrap();
            }
        }));
    }

    writer.join().unwrap();
    for r in readers {
        r.join().unwrap();
    }
    assert_eq!(db.history_count().unwrap(), 200);
    db.integrity_check().unwrap();
}

#[test]
fn site_map_groups_endpoints_by_origin_method_and_path() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let proj = store.create_project("SiteMap").unwrap();
    let db = store.open_project(&proj.id).unwrap();
    let mut out = make_exchange(5, Scheme::Http, "other.test", 80, "GET", "/", Some(404));
    out.in_scope = false;
    db.record_exchanges(&[
        make_exchange(
            1,
            Scheme::Https,
            "shop.test",
            443,
            "GET",
            "/item?id=1",
            Some(200),
        ),
        make_exchange(
            2,
            Scheme::Https,
            "shop.test",
            443,
            "GET",
            "/item?id=2",
            Some(500),
        ),
        make_exchange(
            3,
            Scheme::Https,
            "shop.test",
            443,
            "POST",
            "/item",
            Some(201),
        ),
        make_exchange(4, Scheme::Https, "shop.test", 8443, "GET", "/item", None),
        out,
    ])
    .unwrap();
    let (entries, truncated) = db.site_map().unwrap();
    assert!(!truncated);
    let summary: Vec<_> = entries
        .iter()
        .map(|e| {
            (
                e.host.as_str(),
                e.port,
                e.method.as_str(),
                e.path.as_str(),
                e.count,
                e.with_query,
                e.latest_status,
                e.in_scope,
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("other.test", 80, "GET", "/", 1, 0, Some(404), false),
            ("shop.test", 443, "GET", "/item", 2, 2, Some(500), true),
            ("shop.test", 443, "POST", "/item", 1, 0, Some(201), true),
            ("shop.test", 8443, "GET", "/item", 1, 0, None, true),
        ]
    );
    let newest = entries
        .iter()
        .find(|e| e.method == "GET" && e.port == 443)
        .unwrap();
    assert_eq!(newest.latest_mime.as_deref(), Some("application/json"));
}

#[test]
fn tools_are_recorded_and_filtered_by_what_made_the_request() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let proj = store.create_project("Tools").unwrap();
    let db = store.open_project(&proj.id).unwrap();
    let mut made = Vec::new();
    for (i, source) in [
        ExchangeSource::Proxy,
        ExchangeSource::Repeater,
        ExchangeSource::Intruder,
        ExchangeSource::Intruder,
        ExchangeSource::Scanner,
        ExchangeSource::Sequencer,
    ]
    .into_iter()
    .enumerate()
    {
        let mut ex = make_exchange(
            i64::try_from(i).unwrap(),
            Scheme::Http,
            "lab.test",
            80,
            "GET",
            "/",
            Some(200),
        );
        ex.source = source;
        made.push(ex);
    }
    db.record_exchanges(&made).unwrap();
    let count = |source: ExchangeSource| {
        let filter = HistoryFilter {
            source: Some(source),
            ..HistoryFilter::default()
        };
        let page = db.history(&filter, None, 100).unwrap();
        assert!(page.entries.iter().all(|r| r.source == source));
        page.entries.len()
    };
    assert_eq!(count(ExchangeSource::Proxy), 1);
    assert_eq!(count(ExchangeSource::Repeater), 1);
    assert_eq!(count(ExchangeSource::Intruder), 2);
    assert_eq!(count(ExchangeSource::Scanner), 1);
    assert_eq!(count(ExchangeSource::Sequencer), 1);
    assert_eq!(collect_all_ids(&db, &HistoryFilter::default(), 50).len(), 6);
}
