// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The operator's comments, highlights and tags on exchanges: saving,
//! normalising, filtering, counting, deleting, and the upgrade of a version 2
//! project database.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::Scheme;
use aegis_store::{
    Annotation, CapturedRequest, ExchangeSource, Highlight, HistoryFilter, ProjectDb, Store,
    StoreError, TagCount,
};
use rusqlite::Connection;

fn request(path: &str, started_at: i64) -> CapturedRequest {
    let head = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").into_bytes();
    CapturedRequest {
        source: ExchangeSource::Proxy,
        started_at,
        scheme: Scheme::Https,
        host: "a.test".to_owned(),
        port: 443,
        http_version: "HTTP/1.1".to_owned(),
        method: "GET".to_owned(),
        path: path.to_owned(),
        search_text: String::from_utf8_lossy(&head).into_owned(),
        head,
        body: None,
        in_scope: true,
        original: None,
        note: None,
    }
}

fn open() -> (tempfile::TempDir, Store, ProjectDb) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("marks").unwrap();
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

fn tags(list: &[&str]) -> Vec<String> {
    list.iter().map(|t| (*t).to_owned()).collect()
}

#[test]
fn a_saved_annotation_is_read_back_normalised() {
    let (_dir, _store, db) = open();
    let id = db.begin_exchange(&request("/login", 1)).unwrap();
    db.set_annotation(
        id,
        Annotation {
            comment: Some("  IDOR on user id\nsee step 3  ".to_owned()),
            highlight: Some(Highlight::Red),
            tags: tags(&[" Auth ", "idor", "auth", ""]),
        },
    )
    .unwrap();
    let detail = db.exchange_detail(id).unwrap();
    assert_eq!(
        detail.entry.comment.as_deref(),
        Some("IDOR on user id\nsee step 3")
    );
    assert_eq!(detail.entry.highlight, Some(Highlight::Red));
    assert_eq!(detail.entry.tags, tags(&["auth", "idor"]));
    // The history row carries the same marks, and Aegis's own note is untouched.
    let entry = &db
        .history(&HistoryFilter::default(), None, 10)
        .unwrap()
        .entries[0];
    assert_eq!(entry.tags, tags(&["auth", "idor"]));
    assert_eq!(entry.note, None);
    // Saving again replaces everything; empty values clear.
    db.set_annotation(
        id,
        Annotation {
            comment: Some("   ".to_owned()),
            highlight: None,
            tags: Vec::new(),
        },
    )
    .unwrap();
    let entry = db.exchange_detail(id).unwrap().entry;
    assert_eq!(
        (entry.comment, entry.highlight, entry.tags),
        (None, None, Vec::new())
    );
}

#[test]
fn limits_and_control_characters_are_refused() {
    let (_dir, _store, db) = open();
    let id = db.begin_exchange(&request("/", 1)).unwrap();
    let too_long = Annotation {
        comment: Some("x".repeat(4001)),
        ..Annotation::default()
    };
    assert!(matches!(
        db.set_annotation(id, too_long),
        Err(StoreError::InvalidInput)
    ));
    let control = Annotation {
        comment: Some("a\u{7}b".to_owned()),
        ..Annotation::default()
    };
    assert!(matches!(
        db.set_annotation(id, control),
        Err(StoreError::InvalidInput)
    ));
    let long_tag = Annotation {
        tags: vec!["t".repeat(41)],
        ..Annotation::default()
    };
    assert!(db.set_annotation(id, long_tag).is_err());
    let separator = Annotation {
        tags: vec!["a\u{1f}b".to_owned()],
        ..Annotation::default()
    };
    assert!(db.set_annotation(id, separator).is_err());
    let many = Annotation {
        tags: (0..21).map(|i| format!("t{i}")).collect(),
        ..Annotation::default()
    };
    assert!(db.set_annotation(id, many).is_err());
    // Twenty is fine, and a comment at the limit is kept whole.
    db.set_annotation(
        id,
        Annotation {
            comment: Some("é".repeat(4000)),
            highlight: None,
            tags: (0..20).map(|i| format!("t{i:02}")).collect(),
        },
    )
    .unwrap();
    let entry = db.exchange_detail(id).unwrap().entry;
    assert_eq!(entry.tags.len(), 20);
    assert_eq!(entry.comment.unwrap().chars().count(), 4000);
    // Nothing was half-saved by the refused calls.
    assert!(matches!(
        db.set_annotation(9999, Annotation::default()),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn history_filters_by_tag_highlight_and_annotated() {
    let (_dir, _store, db) = open();
    let a = db.begin_exchange(&request("/a", 1)).unwrap();
    let b = db.begin_exchange(&request("/b", 2)).unwrap();
    let c = db.begin_exchange(&request("/c", 3)).unwrap();
    let d = db.begin_exchange(&request("/d", 4)).unwrap();
    db.set_annotation(
        a,
        Annotation {
            tags: tags(&["auth"]),
            ..Annotation::default()
        },
    )
    .unwrap();
    db.set_annotation(
        b,
        Annotation {
            highlight: Some(Highlight::Yellow),
            tags: tags(&["auth", "upload"]),
            ..Annotation::default()
        },
    )
    .unwrap();
    db.set_annotation(
        c,
        Annotation {
            comment: Some("check later".to_owned()),
            ..Annotation::default()
        },
    )
    .unwrap();
    let by_tag = HistoryFilter {
        tag: Some("auth".to_owned()),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &by_tag), vec![b, a]);
    let by_colour = HistoryFilter {
        highlight: Some(Highlight::Yellow),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &by_colour), vec![b]);
    let marked = HistoryFilter {
        annotated: Some(true),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &marked), vec![c, b, a]);
    let unmarked = HistoryFilter {
        annotated: Some(false),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &unmarked), vec![d]);
    // Filters combine with a URL search.
    let both = HistoryFilter {
        tag: Some("auth".to_owned()),
        url_contains: Some("/b".to_owned()),
        ..HistoryFilter::default()
    };
    assert_eq!(ids(&db, &both), vec![b]);
    // A tag nobody used matches nothing, and a value is a bound parameter.
    let odd = HistoryFilter {
        tag: Some("x' OR 1=1 --".to_owned()),
        ..HistoryFilter::default()
    };
    assert!(ids(&db, &odd).is_empty());

    assert_eq!(
        db.tag_counts().unwrap(),
        vec![
            TagCount {
                tag: "auth".to_owned(),
                count: 2
            },
            TagCount {
                tag: "upload".to_owned(),
                count: 1
            },
        ]
    );
    // Deleting an exchange takes its tags with it.
    db.delete_exchange(b).unwrap();
    assert_eq!(
        db.tag_counts().unwrap(),
        vec![TagCount {
            tag: "auth".to_owned(),
            count: 1
        }]
    );
}

#[test]
fn a_version_2_project_is_upgraded_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("v2").unwrap();
    let path = dir
        .path()
        .join("projects")
        .join(project.id.as_str())
        .join("project.db");
    drop(store.open_project(&project.id).unwrap());
    {
        // Turn the fresh database back into what version 0.3.0 wrote.
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(
            "DROP TABLE repeater_settings; DROP TRIGGER scan_evidence_deleted; DROP TABLE upstream_rule; DROP TABLE upstream_proxy; ALTER TABLE exchange DROP COLUMN upstream; DROP INDEX exchange_source; ALTER TABLE exchange DROP COLUMN hold_ms; DROP TABLE scan_import; DROP TABLE scan_occurrence; DROP TABLE scan_issue; DROP TABLE oob_cursor; DROP TABLE oob_interaction; DROP TABLE oob_payload; DROP TABLE oob_settings; ALTER TABLE intercept_settings DROP COLUMN websockets; DROP TABLE ws_message; DROP TABLE session_rule; DROP TABLE session_macro_extractor; DROP TABLE session_macro_step; DROP TABLE session_macro; DROP TABLE cookie_jar; DROP TABLE organizer_item; DROP TABLE scan_finding; ALTER TABLE exchange DROP COLUMN tool; DROP TABLE match_rule; DROP TABLE access_role_header; DROP TABLE access_role;
             DROP TABLE environment_variable; DROP TABLE environment;
             DROP INDEX exchange_tag_by_tag; DROP TABLE exchange_tag;
             DROP INDEX exchange_highlight;
             ALTER TABLE exchange DROP COLUMN highlight; ALTER TABLE exchange DROP COLUMN comment;
             INSERT INTO exchange (source, started_at, scheme, host, port, http_version, method, path,
                request_size, request_head, in_scope) VALUES ('proxy', 5, 'https', 'old.test', 443,
                'HTTP/1.1', 'GET', '/', 0, X'', 1);
             PRAGMA user_version = 2;",
        )
        .unwrap();
    }
    let db = store.open_project(&project.id).unwrap();
    let page = db.history(&HistoryFilter::default(), None, 10).unwrap();
    assert_eq!(page.entries.len(), 1);
    let old = &page.entries[0];
    assert_eq!(
        (old.comment.as_deref(), old.highlight, old.tags.len()),
        (None, None, 0)
    );
    db.set_annotation(
        old.id,
        Annotation {
            tags: tags(&["kept"]),
            ..Annotation::default()
        },
    )
    .unwrap();
    assert_eq!(db.tag_counts().unwrap().len(), 1);
    let raw = Connection::open(&path).unwrap();
    let version: i32 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, aegis_store::PROJECT_SCHEMA_VERSION);
}
