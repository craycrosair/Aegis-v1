// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The out-of-band client's records (C4, ADR-0038).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_store::{
    MAX_OOB_DETAIL, OobCursor, OobInteraction, OobProtocol, OobSettings, OobStored, PayloadOrigin,
    Store, StoreError,
};

fn callback(server_id: i64, token: &str) -> OobInteraction {
    OobInteraction {
        id: 0,
        instance: "start-1".to_owned(),
        server_id,
        protocol: OobProtocol::Dns,
        at: 1_700_000_000_000 + server_id,
        source: "203.0.113.9".to_owned(),
        token: token.to_owned(),
        detail: format!("{token}.oob.example.net"),
        payload_id: 0,
    }
}

#[test]
fn only_this_projects_callbacks_are_kept_and_matched() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("oob").unwrap();
    let db = store.open_project(&project.id).unwrap();

    assert_eq!(db.oob_settings().unwrap(), OobSettings::default());
    let settings = OobSettings {
        enabled: true,
        poll_url: "http://127.0.0.1:8899".to_owned(),
        payload_domain: "oob.example.net".to_owned(),
    };
    db.set_oob_settings(&settings).unwrap();
    assert_eq!(db.oob_settings().unwrap(), settings);

    let payload = db
        .add_oob_payload(
            "k3j2h1",
            "oob.example.net",
            5,
            &PayloadOrigin {
                note: Some("login form"),
                ..PayloadOrigin::default()
            },
        )
        .unwrap();
    assert_eq!(
        db.oob_payload_by_token("k3j2h1").unwrap(),
        Some(payload.clone())
    );
    assert!(
        db.add_oob_payload("k3j2h1", "oob.example.net", 6, &PayloadOrigin::default())
            .is_err()
    );

    let url = &settings.poll_url;
    assert_eq!(db.oob_cursor(url).unwrap(), None);
    let cursor = OobCursor {
        instance: "start-1".to_owned(),
        last_id: 7,
    };
    db.set_oob_cursor(url, &cursor).unwrap();
    assert_eq!(db.oob_cursor(url).unwrap(), Some(cursor));

    let OobStored::Added(matched) = db
        .add_oob_interaction(url, &callback(1, "k3j2h1"), 10)
        .unwrap()
    else {
        panic!("not stored");
    };
    assert_eq!(matched.payload_id, payload.id);
    // Another engagement's callback is not kept.
    assert_eq!(
        db.add_oob_interaction(url, &callback(2, "other"), 10)
            .unwrap(),
        OobStored::NotOurs
    );
    // The same callback pulled twice is stored once; a new server start may
    // reuse the id.
    assert_eq!(
        db.add_oob_interaction(url, &callback(1, "k3j2h1"), 11)
            .unwrap(),
        OobStored::Seen
    );
    let mut restarted = callback(1, "k3j2h1");
    restarted.instance = "start-2".to_owned();
    assert!(matches!(
        db.add_oob_interaction(url, &restarted, 12).unwrap(),
        OobStored::Added(_)
    ));

    let mut long = callback(3, "k3j2h1");
    long.detail = "é".repeat(MAX_OOB_DETAIL);
    let OobStored::Added(kept) = db.add_oob_interaction(url, &long, 12).unwrap() else {
        panic!("not stored");
    };
    assert!(kept.detail.len() <= MAX_OOB_DETAIL);
    assert!(kept.detail.chars().all(|c| c == 'é'));

    let newest = db.oob_interactions(None, 2).unwrap();
    assert_eq!(
        newest.iter().map(|i| i.server_id).collect::<Vec<_>>(),
        vec![3, 1]
    );
    let older = db.oob_interactions(Some(newest[1].id), 10).unwrap();
    assert_eq!(older.len(), 1);
}

/// Re-review check C-5: a callback is kept only together with the finding it
/// raises. If raising fails, nothing is kept, so the next poll tries again.
#[test]
fn a_callback_and_its_finding_are_kept_together() {
    use aegis_model::{ScanConfidence, ScanSeverity};
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("c5").unwrap();
    let db = store.open_project(&project.id).unwrap();
    let origin = PayloadOrigin {
        exchange_id: None,
        probe: None,
        point: None,
        note: None,
    };
    db.add_oob_payload("tokc5", "oob.example.net", 1, &origin)
        .unwrap();
    let page = [callback(1, "tokc5")];

    let failed: Result<_, StoreError> = db.add_oob_page("http://127.0.0.1:8899", &page, 2, |_| {
        Err(StoreError::Database)
    });
    assert!(failed.is_err());
    assert!(db.oob_interactions(None, 10).unwrap().is_empty());
    assert!(db.scan_findings().unwrap().is_empty());

    let finding = aegis_store::NewFinding {
        kind: "ssrf-oob".to_owned(),
        severity: ScanSeverity::High,
        confidence: ScanConfidence::Tentative,
        title: "t".to_owned(),
        detail: "d".to_owned(),
        remediation: "r".to_owned(),
        scheme: None,
        host: "lab.test".to_owned(),
        port: None,
        path: "/".to_owned(),
        point: None,
        exchange_id: None,
        evidence: None,
        evidence_exchange_id: None,
        observed_at: None,
    };
    let stored = db
        .add_oob_page("http://127.0.0.1:8899", &page, 2, |_| {
            Ok::<_, StoreError>(Some(finding.clone()))
        })
        .unwrap();
    assert!(matches!(stored[0], OobStored::Added(_)));
    assert_eq!(db.oob_interactions(None, 10).unwrap().len(), 1);
    assert_eq!(db.scan_findings().unwrap().len(), 1);
}
