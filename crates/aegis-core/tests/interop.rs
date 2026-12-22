// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Integration: HAR and Burp XML into and out of a project's history, with
//! scope decided by the project's rules and nothing sent.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_core::Aegis;
use aegis_model::{ErrorCode, HistoryQuery, HistorySource, HostKind, RuleAction, ScopeRuleInput};

fn include(host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: false,
        note: None,
    }
}

const HAR: &str = r#"{"log":{"version":"1.2","creator":{"name":"test","version":"1"},"entries":[
  {"startedDateTime":"2026-12-15T10:00:00.000Z","time":12,
   "request":{"method":"POST","url":"https://lab.example/login","httpVersion":"HTTP/1.1",
     "headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],
     "postData":{"mimeType":"application/x-www-form-urlencoded","text":"user=a&pass=b"}},
   "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1",
     "headers":[{"name":"Content-Type","value":"text/html"}],
     "content":{"size":5,"mimeType":"text/html","text":"hello"}}},
  {"startedDateTime":"2026-12-15T10:00:01.000Z","time":3,
   "request":{"method":"GET","url":"https://other.example/","httpVersion":"HTTP/1.1","headers":[]},
   "response":{"status":404,"statusText":"Not Found","httpVersion":"HTTP/1.1","headers":[],
     "content":{"size":0,"mimeType":""}}},
  {"request":{"method":"GET","url":"ftp://lab.example/x","headers":[]},"response":{"status":0}}
]}}"#;

#[tokio::test]
async fn har_import_records_history_marks_scope_and_exports_again() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    let id = aegis.create_project("Import").unwrap().id;
    aegis.add_rule(&id, &include("lab.example")).unwrap();

    let report = aegis
        .history_import(&id, None, HAR.to_owned())
        .await
        .unwrap();
    assert_eq!(report.format, "HAR");
    assert_eq!(report.imported, 2);
    assert_eq!(report.in_scope, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);

    let page = aegis
        .history(&id, HistoryQuery::default(), None, 100)
        .unwrap();
    assert_eq!(page.rows.len(), 2);
    for row in &page.rows {
        assert_eq!(row.source, HistorySource::Import);
        assert_eq!(row.in_scope, row.host == "lab.example", "{row:?}");
    }
    let login = page.rows.iter().find(|r| r.path == "/login").unwrap();
    assert_eq!(login.status, Some(200));
    assert_eq!(login.method, "POST");
    let view = aegis.exchange(&id, login.id).unwrap();
    assert!(
        view.request
            .head
            .starts_with("POST /login HTTP/1.1\r\nHost: lab.example\r\n")
    );
    assert_eq!(view.request.body.as_ref().unwrap().raw, "user=a&pass=b");
    assert_eq!(
        view.response.as_ref().unwrap().body.as_ref().unwrap().raw,
        "hello"
    );

    // Out again as Burp XML, and back into a second project unchanged.
    let xml = aegis
        .history_export(&id, Some(vec![login.id]), "burp-xml".to_owned())
        .await
        .unwrap();
    assert!(xml.contains("<items"));
    let other = aegis.create_project("Round trip").unwrap().id;
    let again = aegis
        .history_import(&other, Some("burp-xml".to_owned()), xml)
        .await
        .unwrap();
    assert_eq!((again.imported, again.in_scope, again.skipped), (1, 0, 0));
    let copy = aegis
        .history(&other, HistoryQuery::default(), None, 10)
        .unwrap();
    let copied = aegis.exchange(&other, copy.rows[0].id).unwrap();
    let original = aegis.exchange(&id, login.id).unwrap();
    assert_eq!(
        format!("{:?}", copied.request),
        format!("{:?}", original.request)
    );
    assert_eq!(
        format!("{:?}", copied.response),
        format!("{:?}", original.response)
    );

    // The whole history as HAR.
    let har = aegis
        .history_export(&id, None, "har".to_owned())
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&har).unwrap();
    assert_eq!(v["log"]["entries"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn imports_refuse_what_they_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    let id = aegis.create_project("Bad").unwrap().id;
    for text in ["not a file", "{\"log\":{}}", "<issues/>"] {
        let e = aegis
            .history_import(&id, None, text.to_owned())
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidInput, "{text}: {e:?}");
    }
    // An entity declared in a DTD is never expanded.
    let bomb = "<?xml version=\"1.0\"?><!DOCTYPE items [<!ENTITY a \"aaaaaaaa\">]>\
        <items><item><comment>&a;</comment></item></items>";
    let e = aegis
        .history_import(&id, Some("burp-xml".to_owned()), bomb.to_owned())
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidInput);
    let e = aegis
        .history_export(&id, None, "pcap".to_owned())
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidInput);
}

/// Item 6: every traffic format survives its own round trip. HAR out of one
/// project and into another, then Burp XML out of that one and into a
/// third, keeps each request and response byte for byte.
#[tokio::test]
async fn har_and_burp_xml_round_trips_keep_every_exchange() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    let first = aegis.create_project("First").unwrap().id;
    aegis.add_rule(&first, &include("lab.example")).unwrap();
    aegis
        .history_import(&first, None, HAR.to_owned())
        .await
        .unwrap();

    let har = aegis
        .history_export(&first, None, "har".to_owned())
        .await
        .unwrap();
    let second = aegis.create_project("Second").unwrap().id;
    let via_har = aegis
        .history_import(&second, Some("har".to_owned()), har)
        .await
        .unwrap();
    assert_eq!((via_har.imported, via_har.skipped), (2, 0), "{via_har:?}");

    let xml = aegis
        .history_export(&second, None, "burp-xml".to_owned())
        .await
        .unwrap();
    let third = aegis.create_project("Third").unwrap().id;
    let via_xml = aegis
        .history_import(&third, Some("burp-xml".to_owned()), xml)
        .await
        .unwrap();
    assert_eq!((via_xml.imported, via_xml.skipped), (2, 0), "{via_xml:?}");

    let by_path = |id: &aegis_model::ProjectId| {
        let mut out: Vec<(String, String, String)> = aegis
            .history(id, HistoryQuery::default(), None, 10)
            .unwrap()
            .rows
            .iter()
            .map(|row| {
                let view = aegis.exchange(id, row.id).unwrap();
                (
                    format!("{} {}{}", row.method, row.host, row.path),
                    format!("{:?}", view.request),
                    format!("{:?}", view.response),
                )
            })
            .collect();
        out.sort();
        out
    };
    let original = by_path(&first);
    assert_eq!(original.len(), 2);
    assert_eq!(by_path(&second), original, "HAR round trip");
    assert_eq!(by_path(&third), original, "Burp XML round trip");
}

/// Owner test 0.12.0 F3: a CONNECT row went out as
/// `https://127.0.0.1:8000127.0.0.1:8000` and came back with another host.
#[tokio::test]
async fn a_connect_row_survives_har_and_burp_xml() {
    const TUNNEL: &str = r#"{"log":{"version":"1.2","entries":[
      {"startedDateTime":"2026-12-15T10:00:00.000Z","time":12,
       "request":{"method":"CONNECT","url":"https://127.0.0.1:8000","httpVersion":"HTTP/1.1","headers":[]},
       "response":{"status":0}}]}}"#;
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    let mut text = TUNNEL.to_owned();
    for (n, format) in ["har", "burp-xml", "har"].into_iter().enumerate() {
        let id = aegis.create_project(&format!("Tunnel {n}")).unwrap().id;
        aegis.history_import(&id, None, text).await.unwrap();
        let rows = aegis
            .history(&id, HistoryQuery::default(), None, 10)
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(
            (row.method.as_str(), row.host.as_str(), row.port),
            ("CONNECT", "127.0.0.1", 8000)
        );
        assert_eq!(row.path, "");
        let head = aegis.exchange(&id, row.id).unwrap().request.head;
        assert!(
            head.starts_with("CONNECT 127.0.0.1:8000 HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n"),
            "{head}"
        );
        text = aegis
            .history_export(&id, None, format.to_owned())
            .await
            .unwrap();
        assert!(text.contains("https://127.0.0.1:8000"), "{text}");
        assert!(!text.contains("8000127"), "{text}");
    }
}
