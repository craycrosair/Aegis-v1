// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Scan findings as logical issues with occurrences (0.12.0, migration 14).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use aegis_model::{ScanConfidence, ScanPoint, ScanPointKind, ScanSeverity, Scheme};
use aegis_store::{
    MAX_OCCURRENCES_PER_ISSUE, NewFinding, ProjectDb, RetestOutcome, ScanRetest, Store,
};
use rusqlite::Connection;

/// A migration file of this crate, read when the test runs, so the tests
/// follow every schema added on top of the ones they are about.
fn migration(kind: &str, version: i32) -> String {
    let path = format!(
        "{}/migrations/{kind}project_{version:04}.sql",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Takes a project database from the current schema down to `target`,
/// running each down migration in turn, the newest first.
fn down_to(raw: &Connection, target: i32) {
    for version in (target + 1..=aegis_store::PROJECT_SCHEMA_VERSION).rev() {
        raw.execute_batch(&migration("down/", version))
            .unwrap_or_else(|e| panic!("down migration {version}: {e}"));
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    id: aegis_model::ProjectId,
    path: PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("scan").unwrap();
    let path = dir
        .path()
        .join("projects")
        .join(project.id.as_str())
        .join("project.db");
    Fixture {
        _dir: dir,
        store,
        id: project.id,
        path,
    }
}

impl Fixture {
    fn db(&self) -> ProjectDb {
        self.store.open_project(&self.id).unwrap()
    }

    /// Adds an exchange row directly and returns its id.
    fn exchange(&self, scheme: &str, host: &str, port: u16, path: &str) -> i64 {
        let raw = Connection::open(&self.path).unwrap();
        raw.execute(
            "INSERT INTO exchange (source, started_at, scheme, host, port, http_version, method,
                path, request_size, request_head, in_scope)
             VALUES ('proxy', 1, ?1, ?2, ?3, 'HTTP/1.1', 'GET', ?4, 0, X'', 1)",
            rusqlite::params![scheme, host, port, path],
        )
        .unwrap();
        raw.last_insert_rowid()
    }
}

fn reflected(path: &str, ex: i64, param: &str) -> NewFinding {
    NewFinding {
        kind: "reflected-input".into(),
        severity: ScanSeverity::High,
        confidence: ScanConfidence::Firm,
        title: "Input reflected into HTML without encoding".into(),
        detail: format!("The value of `{param}` came back"),
        remediation: "Encode".into(),
        scheme: Some(Scheme::Http),
        host: "127.0.0.1".into(),
        port: Some(8080),
        path: path.into(),
        point: Some(ScanPoint {
            kind: ScanPointKind::Param,
            name: param.into(),
        }),
        exchange_id: Some(ex),
        evidence: Some(format!("{path} evidence")),
        evidence_exchange_id: None,
        observed_at: None,
    }
}

fn framing(path: &str, ex: i64) -> NewFinding {
    NewFinding {
        kind: "clickjacking".into(),
        severity: ScanSeverity::Medium,
        confidence: ScanConfidence::Firm,
        title: "No framing protection".into(),
        detail: "d".into(),
        remediation: "r".into(),
        scheme: Some(Scheme::Http),
        host: "127.0.0.1".into(),
        port: Some(8080),
        path: path.into(),
        point: None,
        exchange_id: Some(ex),
        evidence: None,
        evidence_exchange_id: None,
        observed_at: None,
    }
}

/// The owner's 0.11.0 Kali run: one vulnerable parameter seen under five
/// query strings was five High findings; framing protection missing on eleven
/// pages was eleven Medium ones. Now each is one issue with every sighting.
#[test]
fn one_parameter_and_one_header_weakness_are_one_issue_each() {
    let fx = fixture();
    let db = fx.db();
    let mut batch = Vec::new();
    for i in 0..5 {
        let target = format!("/search?q=x{i}");
        let ex = fx.exchange("http", "127.0.0.1", 8080, &target);
        batch.push(reflected(&target, ex, "q"));
    }
    for i in 0..11 {
        let target = format!("/page/{i}?v={i}");
        let ex = fx.exchange("http", "127.0.0.1", 8080, &target);
        batch.push(framing(&target, ex));
    }
    db.scan_upsert(&batch).unwrap();

    let issues = db.scan_findings().unwrap();
    assert_eq!(issues.len(), 2, "{issues:#?}");
    let xss = &issues[0];
    assert_eq!(xss.kind, "reflected-input");
    assert_eq!(xss.path, "/search");
    assert_eq!(xss.port, Some(8080));
    assert_eq!(xss.scheme, Some(Scheme::Http));
    assert_eq!(xss.point.as_ref().unwrap().name, "q");
    assert_eq!(xss.occurrences, 5);
    let frame = &issues[1];
    assert_eq!(frame.kind, "clickjacking");
    assert_eq!(frame.path, "", "an origin-wide issue has no path");
    assert_eq!(frame.occurrences, 11);

    // Every sighting is still linked, with its own target and evidence.
    let occ = db.scan_occurrences(xss.id).unwrap();
    assert_eq!(occ.len(), 5);
    let mut targets: Vec<_> = occ.iter().map(|o| o.target.clone()).collect();
    targets.sort();
    assert_eq!(targets[0], "/search?q=x0");
    assert!(occ.iter().all(|o| o.exchange_id.is_some()));
    assert!(
        occ.iter()
            .all(|o| o.evidence.as_deref() == Some(&format!("{} evidence", o.target)))
    );
}

#[test]
fn distinct_root_causes_are_never_merged() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1&r=2");
    let mut other_port = reflected("/s?q=1&r=2", ex, "q");
    other_port.port = Some(9090);
    db.scan_upsert(&[
        reflected("/s?q=1&r=2", ex, "q"),
        reflected("/s?q=1&r=2", ex, "r"),
        reflected("/t?q=1", ex, "q"),
        other_port,
    ])
    .unwrap();
    assert_eq!(db.scan_findings().unwrap().len(), 4);
}

#[test]
fn rescans_keep_identity_and_the_strongest_sighting() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    let mut weak = reflected("/s?q=1", ex, "q");
    weak.severity = ScanSeverity::Info;
    weak.confidence = ScanConfidence::Tentative;
    weak.title = "Input reflected into the HTML response".into();
    db.scan_upsert(std::slice::from_ref(&weak)).unwrap();
    let first = db.scan_findings().unwrap();
    assert_eq!(first.len(), 1);
    let id = first[0].id;

    // A rescan that confirms it raises the same issue and the same occurrence.
    db.scan_upsert(&[reflected("/s?q=1", ex, "q")]).unwrap();
    let second = db.scan_findings().unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].id, id, "a rescan keeps the issue's id");
    assert_eq!(second[0].severity, ScanSeverity::High);
    assert_eq!(second[0].confidence, ScanConfidence::Firm);
    assert_eq!(second[0].occurrences, 1);
    assert!(second[0].last_seen_at >= first[0].last_seen_at);

    // A later weaker sighting does not lower the issue or the occurrence.
    db.scan_upsert(&[weak]).unwrap();
    let third = db.scan_findings().unwrap();
    assert_eq!(third[0].id, id);
    assert_eq!(third[0].severity, ScanSeverity::High);
    assert_eq!(third[0].title, "Input reflected into HTML without encoding");
    let occ = db.scan_occurrences(id).unwrap();
    assert_eq!(occ.len(), 1);
    assert_eq!(occ[0].severity, ScanSeverity::High);

    // Reopening the project changes nothing.
    drop(db);
    let db = fx.db();
    let again = db.scan_findings().unwrap();
    assert_eq!(again[0].id, id);
    assert_eq!(again[0].occurrences, 1);
}

#[test]
fn occurrences_past_the_cap_are_counted_not_kept() {
    let fx = fixture();
    let db = fx.db();
    let n = MAX_OCCURRENCES_PER_ISSUE + 3;
    let batch: Vec<_> = (0..n)
        .map(|i| {
            let mut f = framing(&format!("/p{i}"), 0);
            f.exchange_id = None;
            f
        })
        .collect();
    db.scan_upsert(&batch).unwrap();
    let issues = db.scan_findings().unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].occurrences, MAX_OCCURRENCES_PER_ISSUE);
    assert_eq!(issues[0].occurrences_dropped, 3);
    // A repeat of a kept sighting is not a new one.
    let mut repeat = framing("/p0", 0);
    repeat.exchange_id = None;
    db.scan_upsert(&[repeat]).unwrap();
    assert_eq!(db.scan_findings().unwrap()[0].occurrences_dropped, 3);
}

#[test]
fn a_deleted_exchange_leaves_its_occurrence_in_place() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    db.scan_upsert(&[reflected("/s?q=1", ex, "q")]).unwrap();
    {
        let raw = Connection::open(&fx.path).unwrap();
        raw.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        raw.execute("DELETE FROM exchange WHERE id = ?1", [ex])
            .unwrap();
    }
    let issue = &db.scan_findings().unwrap()[0];
    assert_eq!(issue.exchange_id, None);
    let occ = db.scan_occurrences(issue.id).unwrap();
    assert_eq!(occ.len(), 1);
    assert_eq!(occ[0].exchange_id, None);
    assert_eq!(occ[0].target, "/s?q=1");
}

#[test]
fn clearing_removes_issues_occurrences_and_old_rows() {
    let fx = fixture();
    let db = fx.db();
    let mut f = framing("/", 0);
    f.exchange_id = None;
    db.scan_upsert(&[f]).unwrap();
    db.scan_clear().unwrap();
    assert!(db.scan_findings().unwrap().is_empty());
    let raw = Connection::open(&fx.path).unwrap();
    for table in ["scan_finding", "scan_issue", "scan_occurrence"] {
        let n: i64 = raw
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "{table}");
    }
}

#[test]
fn an_unknown_issue_has_no_occurrences_to_list() {
    let fx = fixture();
    assert!(matches!(
        fx.db().scan_occurrences(42),
        Err(aegis_store::StoreError::NotFound)
    ));
}

/// The migration keeps every 0.11.0 finding: rows already in scan_finding
/// are imported once into issues, with the scheme and port of their exchange
/// and the point read from their text.
#[test]
fn findings_from_0_11_are_imported_once_and_grouped() {
    let fx = fixture();
    drop(fx.db());
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    {
        let raw = Connection::open(&fx.path).unwrap();
        down_to(&raw, 13);
        raw.execute_batch(&format!(
            "INSERT INTO scan_finding (kind, severity, confidence, title, detail, remediation,
                host, path, exchange_id, evidence, created_at) VALUES
             ('reflected-input', 'high', 'firm', 'X', 'The value of `q` came back', 'r',
                '127.0.0.1', '/s?q=1', {ex}, 'e1', 5),
             ('reflected-input', 'info', 'tentative', 'Y', 'The value of `q` came back', 'r',
                '127.0.0.1', '/s?q=2', NULL, 'e2', 6),
             ('clickjacking', 'medium', 'firm', 'F', 'd', 'r', '127.0.0.1', '/a', {ex}, NULL, 7),
             ('clickjacking', 'medium', 'firm', 'F', 'd', 'r', '127.0.0.1', '/b', {ex}, NULL, 8);"
        ))
        .unwrap();
    }
    let db = fx.db();
    let issues = db.scan_findings().unwrap();
    // The two reflected rows differ in what their exchange says of the
    // origin (one lost its exchange), so they stay two issues rather than
    // guessing a scheme and port; the two clickjacking rows are one.
    let kinds: Vec<_> = issues
        .iter()
        .map(|i| (i.kind.as_str(), i.occurrences))
        .collect();
    assert_eq!(
        kinds,
        [
            ("reflected-input", 1),
            ("clickjacking", 2),
            ("reflected-input", 1)
        ],
        "{issues:#?}"
    );
    assert_eq!(issues[0].created_at, 5, "the old row's time is kept");
    assert_eq!(issues[0].port, Some(8080));
    assert_eq!(issues[2].port, None);
    assert_eq!(issues[2].point.as_ref().unwrap().name, "q");

    // Opening again does not import a second time.
    drop(db);
    let db = fx.db();
    assert_eq!(db.scan_findings().unwrap().len(), 3);
}

/// The down script takes a 0.12.0 project back to schema 13 with every
/// finding still in the 0.11.0 table, including ones written after the
/// upgrade, and a later upgrade rebuilds the issues from it.
#[test]
fn down_migration_to_13_loses_no_finding() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    db.scan_upsert(&[reflected("/s?q=1", ex, "q"), framing("/a", ex)])
        .unwrap();
    drop(db);
    {
        let raw = Connection::open(&fx.path).unwrap();
        down_to(&raw, 13);
        let version: i32 = raw
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 13);
        let n: i64 = raw
            .query_row("SELECT COUNT(*) FROM scan_finding", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
        let tables: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE name IN
                   ('scan_issue', 'scan_occurrence', 'scan_import')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0);
    }
    let db = fx.db();
    let issues = db.scan_findings().unwrap();
    assert_eq!(issues.len(), 2);
}

/// One name in different kinds of input, or a path that differs in case,
/// percent-encoding or a trailing slash, is a different place: never merged.
/// A query string, a fragment and the absolute form of the same target are
/// the same place: always merged.
#[test]
fn changed_places_never_merge_and_equal_places_always_do() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    let at = |path: &str, kind: ScanPointKind, name: &str| {
        let mut f = reflected(path, ex, name);
        f.point = Some(ScanPoint {
            kind,
            name: name.into(),
        });
        f
    };
    let distinct = [
        at("/s?q=1", ScanPointKind::Param, "q"),
        at("/s", ScanPointKind::Json, "q"),
        at("/s", ScanPointKind::Json, "$.q"),
        at("/s", ScanPointKind::Xml, "/q"),
        at("/s", ScanPointKind::Cookie, "q"),
        at("/s", ScanPointKind::Header, "q"),
        at("/s", ScanPointKind::PathSegment, "1"),
        at("/S?q=1", ScanPointKind::Param, "q"),
        at("/s/?q=1", ScanPointKind::Param, "q"),
        at("/%73?q=1", ScanPointKind::Param, "q"),
    ];
    db.scan_upsert(&distinct).unwrap();
    let issues = db.scan_findings().unwrap();
    assert_eq!(issues.len(), distinct.len(), "{issues:#?}");

    let same = [
        at("/s?q=2&z=9", ScanPointKind::Param, "q"),
        at("/s#frag", ScanPointKind::Param, "q"),
        at("http://127.0.0.1:8080/s?q=3", ScanPointKind::Param, "q"),
    ];
    db.scan_upsert(&same).unwrap();
    let after = db.scan_findings().unwrap();
    assert_eq!(after.len(), distinct.len(), "{after:#?}");
    let ids = |v: &[aegis_model::ScanIssue]| {
        let mut ids: Vec<i64> = v.iter().map(|i| i.id).collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(ids(&after), ids(&issues), "no issue changed its id");
    let param = after
        .iter()
        .find(|i| i.path == "/s" && i.point.as_ref().unwrap().kind == ScanPointKind::Param)
        .unwrap();
    assert_eq!(param.occurrences, 4, "each target is its own sighting");
}

/// The id an issue was given survives deleting every exchange behind it,
/// clearing nothing else, and a later scan of the same place.
#[test]
fn an_issue_keeps_its_id_when_its_exchanges_go_and_it_is_seen_again() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    db.scan_upsert(&[reflected("/s?q=1", ex, "q")]).unwrap();
    let id = db.scan_findings().unwrap()[0].id;
    let raw = Connection::open(&fx.path).unwrap();
    raw.execute("PRAGMA foreign_keys = ON", []).unwrap();
    raw.execute("DELETE FROM exchange WHERE id = ?1", [ex])
        .unwrap();
    drop(raw);
    let gone = db.scan_findings().unwrap();
    assert_eq!(gone[0].id, id);
    assert_eq!(gone[0].exchange_id, None);
    let ex2 = fx.exchange("http", "127.0.0.1", 8080, "/s?q=7");
    db.scan_upsert(&[reflected("/s?q=7", ex2, "q")]).unwrap();
    let back = db.scan_findings().unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].id, id);
    assert_eq!(back[0].occurrences, 2);
}

/// Stores what an active scan raised and then what it re-tested.
fn record(
    db: &ProjectDb,
    findings: &[NewFinding],
    retests: &[ScanRetest],
) -> Result<(), aegis_store::StoreError> {
    db.scan_upsert(findings)?;
    db.scan_mark_retested(findings, retests)
}

/// What a scan showed of the place of `f` by the request `f` was found in.
fn retest(f: &NewFinding, outcome: RetestOutcome) -> ScanRetest {
    ScanRetest {
        place: place_of(f),
        requests: vec![(f.exchange_id.unwrap(), outcome)],
    }
}

/// RX-2: an issue stays open, with the reason, unless the request that showed
/// it was re-tested clean and no other request was no re-test.
#[test]
fn an_issue_closes_only_on_what_the_requests_that_showed_it_answered() {
    use RetestOutcome::{Clean, Not, Silent};
    let fx = fixture();
    let db = fx.db();
    let (showed, other) = (
        fx.exchange("http", "127.0.0.1", 8080, "/s?q=1"),
        fx.exchange("http", "127.0.0.1", 8080, "/s?q=1&view=2"),
    );
    let q = reflected("/s?q=1", showed, "q");
    let not = || Not("it got no answer".to_owned());
    let silent = || Silent("the value did not come back".to_owned());
    for (by_showed, by_other, note) in [
        (Some(Clean), Some(Clean), None),
        (Some(Clean), Some(silent()), None),
        (Some(Clean), Some(not()), Some("it got no answer")),
        (
            Some(silent()),
            Some(Clean),
            Some("the value did not come back"),
        ),
        (Some(not()), Some(silent()), Some("it got no answer")),
        (None, Some(silent()), Some("the value did not come back")),
        (None, Some(Clean), None),
    ] {
        // Seen again: no mark and no note.
        db.scan_upsert(std::slice::from_ref(&q)).unwrap();
        let issue = &db.scan_findings().unwrap()[0];
        assert_eq!((issue.retest_clean_at, &issue.retest_note), (None, &None));

        let requests = [(showed, by_showed), (other, by_other)];
        let scan = ScanRetest {
            place: place_of(&q),
            requests: requests
                .into_iter()
                .filter_map(|(id, outcome)| Some((id, outcome?)))
                .collect(),
        };
        record(&db, &[], std::slice::from_ref(&scan)).unwrap();
        let issue = &db.scan_findings().unwrap()[0];
        assert_eq!(issue.retest_note.as_deref(), note, "{scan:?}");
        assert_eq!(issue.retest_clean_at.is_some(), note.is_none(), "{scan:?}");
    }
    // Shown to be gone once, it stays so when a later scan is cut off.
    record(&db, &[], &[retest(&q, not())]).unwrap();
    let issue = &db.scan_findings().unwrap()[0];
    assert!(issue.retest_clean_at.is_some());
    assert_eq!(issue.retest_note, None);
}

/// Schema 22 adds only the note; going back keeps the issues.
#[test]
fn schema_22_goes_back_and_keeps_every_issue() {
    let fx = fixture();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    let q = reflected("/s?q=1", ex, "q");
    let db = fx.db();
    db.scan_upsert(std::slice::from_ref(&q)).unwrap();
    record(
        &db,
        &[],
        &[retest(
            &q,
            RetestOutcome::Not("it got no answer".to_owned()),
        )],
    )
    .unwrap();
    drop(db);
    let raw = Connection::open(&fx.path).unwrap();
    down_to(&raw, 21);
    let version: i32 = raw
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 21);
    let columns: i64 = raw
        .query_row(
            "SELECT count(*) FROM pragma_table_info('scan_issue') WHERE name = 'retest_note'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(columns, 0);
    let kept: i64 = raw
        .query_row("SELECT count(*) FROM scan_issue", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, 1);
}

/// Schema 23 adds what the tester marked and what a scan cannot show; going
/// back keeps the issues.
#[test]
fn schema_23_goes_back_and_keeps_every_issue() {
    let fx = fixture();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    let db = fx.db();
    db.scan_upsert(&[reflected("/s?q=1", ex, "q")]).unwrap();
    let id = db.scan_findings().unwrap()[0].id;
    db.scan_issue_mark_fixed(id).unwrap();
    drop(db);
    let raw = Connection::open(&fx.path).unwrap();
    down_to(&raw, 22);
    let version: i32 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 22);
    drop(raw);
    // Upgraded again, the issue is there and open.
    let again = fx.db().scan_findings().unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].id, id);
    assert_eq!((again[0].fixed_at, again[0].retest_unproven), (None, false));
}

/// RX-5: the tester's "fixed" holds until the issue is seen again in an answer
/// got since; "dismissed" holds whatever is seen.
#[test]
fn an_issue_marked_as_fixed_opens_when_it_is_seen_again() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    let q = reflected("/s?q=1", ex, "q");
    db.scan_upsert(std::slice::from_ref(&q)).unwrap();
    let issue = || db.scan_findings().unwrap().remove(0);
    let id = issue().id;

    // What the last scan could not show is no longer said once it is settled,
    // and a later scan that cannot show it either does not bring it back.
    let unproven = [retest(&q, RetestOutcome::Unproven)];
    record(&db, &[], &unproven).unwrap();
    assert!(issue().retest_unproven);
    db.scan_issue_mark_fixed(id).unwrap();
    let fixed = issue();
    assert!(fixed.fixed_at.is_some());
    assert!(!fixed.retest_unproven);
    record(&db, &[], &unproven).unwrap();
    let not = RetestOutcome::Not("it got no answer".to_owned());
    record(&db, &[], &[retest(&q, not)]).unwrap();
    assert_eq!(issue(), fixed);

    // Traffic from before it was marked, and a value that comes back held.
    let mut old = q.clone();
    old.observed_at = Some(1);
    let mut held = q.clone();
    held.severity = ScanSeverity::Info;
    db.scan_upsert(&[old, held]).unwrap();
    assert_eq!(issue().fixed_at, fixed.fixed_at);
    assert_eq!(issue().last_seen_at, fixed.last_seen_at);

    // Seen since, in new traffic or by a probe: open, as the same issue.
    for by_probe in [false, true] {
        db.scan_issue_mark_fixed(id).unwrap();
        let mut seen = q.clone();
        seen.observed_at = (!by_probe).then(|| issue().fixed_at.unwrap() + 1);
        db.scan_upsert(&[seen]).unwrap();
        let open = issue();
        assert_eq!(open.id, id);
        assert_eq!((open.fixed_at, open.dismissed_at), (None, None));
    }

    // Fixed and dismissed say different things, so the last word stands.
    db.scan_issue_set_dismissed(id, true).unwrap();
    db.scan_issue_mark_fixed(id).unwrap();
    assert!(issue().fixed_at.is_some() && issue().dismissed_at.is_none());
    db.scan_issue_set_dismissed(id, true).unwrap();
    assert!(issue().fixed_at.is_none() && issue().dismissed_at.is_some());
    // Reopening takes either back.
    db.scan_issue_mark_fixed(id).unwrap();
    db.scan_issue_set_dismissed(id, false).unwrap();
    assert!(issue().fixed_at.is_none() && issue().dismissed_at.is_none());

    assert!(matches!(
        db.scan_issue_mark_fixed(id + 100),
        Err(aegis_store::StoreError::NotFound)
    ));
}

/// What a check cannot show is said only while it is the last word: a clean
/// re-test, a scan that did not re-test, or a new sighting replaces it.
#[test]
fn what_a_scan_cannot_show_is_said_until_a_scan_shows_more() {
    use RetestOutcome::{Clean, Not, Unproven};
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    let q = reflected("/s?q=1", ex, "q");
    let state = || {
        let issue = db.scan_findings().unwrap().remove(0);
        let clean = issue.retest_clean_at.is_some();
        (issue.retest_unproven, issue.retest_note, clean)
    };
    let unanswered = || "it got no answer".to_owned();
    for (outcome, want) in [
        (Not(unanswered()), (false, Some(unanswered()), false)),
        (Clean, (false, None, true)),
    ] {
        db.scan_upsert(std::slice::from_ref(&q)).unwrap();
        assert_eq!(state(), (false, None, false));
        record(&db, &[], &[retest(&q, Unproven)]).unwrap();
        assert_eq!(state(), (true, None, false));
        record(&db, &[], &[retest(&q, outcome)]).unwrap();
        assert_eq!(state(), want);
    }
    // One request that was not re-tested at all is what is said of both.
    db.scan_upsert(std::slice::from_ref(&q)).unwrap();
    let mut both = retest(&q, Unproven);
    both.requests.push((ex + 1, Not(unanswered())));
    record(&db, &[], &[both]).unwrap();
    assert_eq!(state(), (false, Some(unanswered()), false));
}

fn place_of(f: &NewFinding) -> aegis_store::ScanPlace {
    aegis_store::ScanPlace {
        kind: f.kind.clone(),
        scheme: f.scheme,
        host: f.host.clone(),
        port: f.port,
        path: f.path.clone(),
        point: f.point.clone(),
    }
}

/// "Not found in last scan" is set only for an issue at a place the active
/// scan re-tested clean, never for one it found again in the same scan, and
/// is cleared by the next sighting. The issue and its history stay.
#[test]
fn a_clean_retest_marks_not_found_and_a_new_sighting_clears_it() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1&r=2");
    let q = reflected("/s?q=1&r=2", ex, "q");
    let r = reflected("/s?q=1&r=2", ex, "r");
    db.scan_upsert(&[q.clone(), r.clone()]).unwrap();
    let before = db.scan_findings().unwrap();
    assert!(before.iter().all(|i| i.retest_clean_at.is_none()));

    // q re-tested clean; r re-tested and found again in the same scan; a
    // place with no issue is listed too and changes nothing.
    let mut nothing_here = q.clone();
    nothing_here.path = "/elsewhere".into();
    record(
        &db,
        std::slice::from_ref(&r),
        &[
            retest(&q, RetestOutcome::Clean),
            retest(&r, RetestOutcome::Clean),
            retest(&nothing_here, RetestOutcome::Clean),
        ],
    )
    .unwrap();
    let after = db.scan_findings().unwrap();
    assert_eq!(after.len(), 2, "no issue is made for a clean place");
    let get = |v: &[aegis_model::ScanIssue], name: &str| {
        v.iter()
            .find(|i| i.point.as_ref().unwrap().name == name)
            .unwrap()
            .clone()
    };
    let q_after = get(&after, "q");
    assert!(q_after.retest_clean_at.is_some());
    assert_eq!(q_after.id, get(&before, "q").id);
    assert_eq!(q_after.occurrences, 1, "its history stays");
    assert_eq!(db.scan_occurrences(q_after.id).unwrap().len(), 1);
    assert!(get(&after, "r").retest_clean_at.is_none());

    // A passive or plain upsert of q is a sighting: the mark goes.
    db.scan_upsert(std::slice::from_ref(&q)).unwrap();
    assert!(
        get(&db.scan_findings().unwrap(), "q")
            .retest_clean_at
            .is_none()
    );
}

/// The operator can dismiss an issue and reopen it; a later sighting does
/// not undo a dismissal; reopening also clears "not found in last scan".
#[test]
fn dismissing_and_reopening_keep_the_issue() {
    let fx = fixture();
    let db = fx.db();
    let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    let q = reflected("/s?q=1", ex, "q");
    db.scan_upsert(std::slice::from_ref(&q)).unwrap();
    let id = db.scan_findings().unwrap()[0].id;

    db.scan_issue_set_dismissed(id, true).unwrap();
    let dismissed = db.scan_findings().unwrap();
    assert_eq!(dismissed.len(), 1);
    assert!(dismissed[0].dismissed_at.is_some());
    db.scan_upsert(std::slice::from_ref(&q)).unwrap();
    assert!(db.scan_findings().unwrap()[0].dismissed_at.is_some());

    record(&db, &[], &[retest(&q, RetestOutcome::Clean)]).unwrap();
    assert!(db.scan_findings().unwrap()[0].retest_clean_at.is_some());
    db.scan_issue_set_dismissed(id, false).unwrap();
    let reopened = db.scan_findings().unwrap();
    assert_eq!(reopened[0].id, id);
    assert!(reopened[0].dismissed_at.is_none());
    assert!(reopened[0].retest_clean_at.is_none());
    assert_eq!(reopened[0].occurrences, 1);

    assert!(matches!(
        db.scan_issue_set_dismissed(id + 100, true),
        Err(aegis_store::StoreError::NotFound)
    ));
}

/// Going from schema 16 back to 15 drops only the two marks.
#[test]
fn down_migration_to_15_keeps_every_issue() {
    let fx = fixture();
    {
        let db = fx.db();
        let ex = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
        let q = reflected("/s?q=1", ex, "q");
        db.scan_upsert(std::slice::from_ref(&q)).unwrap();
        let id = db.scan_findings().unwrap()[0].id;
        db.scan_issue_set_dismissed(id, true).unwrap();
    }
    let raw = Connection::open(&fx.path).unwrap();
    down_to(&raw, 15);
    let version: i32 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 15);
    let issues: i64 = raw
        .query_row("SELECT COUNT(*) FROM scan_issue", [], |r| r.get(0))
        .unwrap();
    assert_eq!(issues, 1);
    drop(raw);
    // Opening it again upgrades it; the issue is there, without the marks.
    let again = fx.db().scan_findings().unwrap();
    assert_eq!(again.len(), 1);
    assert!(again[0].dismissed_at.is_none());
}

/// Migration 18: the probe exchange behind an active finding's evidence is
/// kept on the issue and its sighting, follows the strongest sighting, and
/// when it is deleted from history the link goes and the issue says so.
#[test]
fn the_probe_exchange_is_kept_and_its_deletion_is_said() {
    let fx = fixture();
    let db = fx.db();
    let base = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
    let probe = fx.exchange("http", "127.0.0.1", 8080, "/s?q=aegz1");
    let mut f = reflected("/s?q=1", base, "q");
    f.evidence_exchange_id = Some(probe);
    db.scan_upsert(std::slice::from_ref(&f)).unwrap();
    let issue = db.scan_findings().unwrap().remove(0);
    assert_eq!(issue.exchange_id, Some(base));
    assert_eq!(issue.evidence_exchange_id, Some(probe));
    assert!(!issue.evidence_deleted);
    let occ = db.scan_occurrences(issue.id).unwrap();
    assert_eq!(occ[0].evidence_exchange_id, Some(probe));

    // Deleting the probe from history leaves no id pointing at nothing.
    let raw = Connection::open(&fx.path).unwrap();
    raw.execute("DELETE FROM exchange WHERE id = ?1", [probe])
        .unwrap();
    drop(raw);
    let gone = db.scan_findings().unwrap().remove(0);
    assert_eq!(gone.evidence_exchange_id, None);
    assert!(gone.evidence_deleted);
    assert_eq!(gone.exchange_id, Some(base), "the recorded request stays");
    let occ = db.scan_occurrences(issue.id).unwrap();
    assert_eq!(occ[0].evidence_exchange_id, None);
    assert!(occ[0].evidence_deleted);

    // A rescan's new probe takes its place, on the same issue and sighting.
    let again = fx.exchange("http", "127.0.0.1", 8080, "/s?q=aegz2");
    f.evidence_exchange_id = Some(again);
    db.scan_upsert(std::slice::from_ref(&f)).unwrap();
    let back = db.scan_findings().unwrap().remove(0);
    assert_eq!(back.id, issue.id);
    assert_eq!(back.evidence_exchange_id, Some(again));
    assert!(!back.evidence_deleted);
    assert_eq!(back.occurrences, 1);
}

/// Going from schema 18 back to 17 drops only the probe links.
#[test]
fn down_migration_to_17_keeps_every_issue() {
    let fx = fixture();
    {
        let db = fx.db();
        let base = fx.exchange("http", "127.0.0.1", 8080, "/s?q=1");
        let mut f = reflected("/s?q=1", base, "q");
        f.evidence_exchange_id = Some(base);
        db.scan_upsert(std::slice::from_ref(&f)).unwrap();
    }
    let raw = Connection::open(&fx.path).unwrap();
    down_to(&raw, 17);
    let version: i32 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 17);
    let n: i64 = raw
        .query_row("SELECT COUNT(*) FROM scan_occurrence", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
    // Deleting an exchange still works without the trigger.
    raw.execute("DELETE FROM exchange", []).unwrap();
    drop(raw);
    assert_eq!(fx.db().scan_findings().unwrap().len(), 1);
}

/// The schema as SQLite keeps it: every table, index and trigger with its SQL.
fn schema_of(conn: &Connection) -> Vec<(String, String, Option<String>)> {
    let mut stmt = conn
        .prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn down_migration_18_leaves_exactly_schema_17() {
    let dir = tempfile::tempdir().unwrap();
    // Schema 17 as the migrations build it, without 18.
    let fresh = Connection::open(dir.path().join("fresh.sqlite")).unwrap();
    for version in 1..=17 {
        fresh
            .execute_batch(&migration("", version))
            .unwrap_or_else(|e| panic!("migration {version}: {e}"));
    }
    // A project at 18, taken back down.
    let fx = fixture();
    drop(fx.db());
    let raw = Connection::open(&fx.path).unwrap();
    down_to(&raw, 17);
    assert_eq!(schema_of(&raw), schema_of(&fresh));
}
