// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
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
