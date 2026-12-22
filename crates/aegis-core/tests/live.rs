// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! M1 through the real engine: CA lifecycle, the proxy of a project writing
//! history, history search and detail with decoding, Intercept, Repeater and
//! scope refusal, archive stopping the proxy, and projects kept apart.
//! HTTPS interception itself is covered by `aegis-proxy`'s tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aegis_ca::MemoryKeyring;
use aegis_core::Aegis;
use aegis_model::{
    AccessHeader, AccessRoleView, AccessVerdict, CaState, EnvVariable, EnvironmentView, ErrorCode,
    ExchangeAnnotation, HeldDecision, HeldDirection, Highlight, HistoryQuery, HostKind,
    IntruderAttack, IntruderConfig, IntruderGrep, MacroExtractSource, MacroExtractor, MatchRule,
    MatchTarget, ProjectId, RepeaterTabView, RepeaterVersion, RuleAction, ScanSeverity, Scheme,
    ScopeRuleInput, SessionCookie, SessionMacro, SessionMacroStep, SessionRule,
    SessionValidityCheck, TagCount, WsReplayMessage,
};
use aegis_net::{Egress, Resolver, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// "hello from gzip, needle-in-body", gzip-compressed.
const GZ: [u8; 51] = [
    31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 72, 43, 202, 207, 85, 72, 175,
    202, 44, 208, 81, 200, 75, 77, 77, 201, 73, 213, 205, 204, 211, 77, 202, 79, 169, 4, 0, 215,
    44, 221, 62, 31, 0, 0, 0,
];

#[derive(Debug)]
struct Loopback;

impl Resolver for Loopback {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async { Ok(vec![IpAddr::from([127, 0, 0, 1])]) })
    }
}

/// An HTTP/1.1 server that records each request and answers with the gzip
/// body.
struct Origin {
    port: u16,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Origin {
    fn requests(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| String::from_utf8_lossy(r).into_owned())
            .collect()
    }
}

async fn origin() -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let record = record.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                let head_end = loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&data[..head_end]).to_ascii_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse().unwrap());
                while data.len() < head_end + length {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                }
                record.lock().unwrap().push(data);
                let mut answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    GZ.len()
                )
                .into_bytes();
                answer.extend_from_slice(&GZ);
                let _ = stream.write_all(&answer).await;
            });
        }
    });
    Origin { port, seen }
}

fn lab(host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: true,
        note: None,
    }
}

fn engine(dir: &std::path::Path) -> Aegis {
    let egress = Egress::new(Arc::new(Loopback), RootCertStore::empty(), Vec::new()).unwrap();
    Aegis::open_with(
        dir,
        Arc::new(MemoryKeyring::default()),
        Ok(Arc::new(egress)),
    )
}

/// Sends one request through the proxy and returns the whole answer.
async fn through(proxy: SocketAddr, request: String) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut answer)).await;
    String::from_utf8_lossy(&answer).into_owned()
}

fn get(port: u16, path: &str) -> String {
    format!(
        "GET http://lab.test:{port}{path} HTTP/1.1\r\nHost: lab.test:{port}\r\n\
         Connection: close\r\n\r\n"
    )
}

async fn rows(aegis: &Aegis, id: &ProjectId, query: HistoryQuery) -> Vec<aegis_model::HistoryRow> {
    aegis.history(id, query, None, 100).unwrap().rows
}

/// Waits until `n` exchanges are complete.
async fn completed(aegis: &Aegis, id: &ProjectId, n: usize) -> Vec<aegis_model::HistoryRow> {
    for _ in 0..200 {
        let rows = rows(aegis, id, HistoryQuery::default()).await;
        if rows.len() >= n && rows.iter().all(|r| r.status.is_some() || r.error.is_some()) {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("history did not reach {n} complete exchanges");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_interception_ca_is_created_locked_and_unlocked() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let aegis = Aegis::open_with(
        dir.path(),
        keyring.clone(),
        Err("no network in this test".to_owned()),
    );
    assert_eq!(aegis.ca_status().unwrap().state, CaState::Missing);
    let weak = aegis.ca_create(Some("short".to_owned())).await.unwrap_err();
    assert_eq!(weak.code, ErrorCode::InvalidInput);
    let created = aegis.ca_create(None).await.unwrap();
    assert_eq!(created.state, CaState::Unlocked);
    assert!(created.root_pem.unwrap().contains("BEGIN CERTIFICATE"));
    assert_eq!(aegis.ca_lock().unwrap().state, CaState::Locked);
    assert_eq!(
        aegis.ca_unlock(None).await.unwrap().state,
        CaState::Unlocked
    );
    // The next run sees the CA, locked until it is unlocked.
    drop(aegis);
    let aegis = Aegis::open_with(
        dir.path(),
        keyring.clone(),
        Err("no network in this test".to_owned()),
    );
    assert_eq!(aegis.ca_status().unwrap().state, CaState::Locked);
    assert_eq!(
        aegis.ca_unlock(None).await.unwrap().state,
        CaState::Unlocked
    );
    // No key in the clear anywhere under the data directory.
    for entry in walk(dir.path()) {
        let bytes = std::fs::read(&entry).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("PRIVATE KEY"), "{}", entry.display());
    }
    assert_eq!(aegis.ca_delete().await.unwrap().state, CaState::Missing);
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else {
            files.push(path);
        }
    }
    files
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_history_intercept_and_repeater_work_through_the_engine() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let other = aegis.create_project("other").unwrap();

    let status = aegis.proxy_start(&id, 0).await.unwrap();
    assert!(status.running);
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    assert!(proxy.ip().is_loopback());

    // Proxied and recorded, with the body stored raw and shown decoded.
    let answer = through(proxy, get(server.port, "/a")).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let rows = completed(&aegis, &id, 1).await;
    assert_eq!(rows[0].host, "lab.test");
    assert_eq!(rows[0].path, "/a");
    assert_eq!(rows[0].status, Some(200));
    let view = aegis.exchange(&id, rows[0].id).unwrap();
    let body = view.response.unwrap().body.unwrap();
    assert_eq!(body.size, GZ.len() as u64);
    assert!(body.raw.contains("\\x8b"), "raw keeps the gzip bytes");
    assert_eq!(
        body.decoded.as_deref(),
        Some("hello from gzip, needle-in-body")
    );
    assert!(!body.binary);

    // The operator's marks: saved, returned on the row, filterable, counted,
    // and refused with a reason when over a limit.
    let marked = aegis
        .annotate(
            &id,
            rows[0].id,
            ExchangeAnnotation {
                comment: Some(" token in body ".to_owned()),
                highlight: Some(Highlight::Orange),
                tags: vec!["Leak".to_owned(), "leak".to_owned()],
            },
        )
        .unwrap();
    assert_eq!(marked.comment.as_deref(), Some("token in body"));
    assert_eq!(marked.highlight, Some(Highlight::Orange));
    assert_eq!(marked.tags, vec!["leak".to_owned()]);
    let tagged = HistoryQuery {
        tag: Some(" LEAK".to_owned()),
        ..HistoryQuery::default()
    };
    assert_eq!(rows_len(&aegis, &id, tagged.clone()).await, 1);
    assert_eq!(rows_len(&aegis, &other.id, tagged).await, 0);
    let counts = aegis.history_tags(&id).unwrap();
    assert_eq!(
        counts,
        vec![TagCount {
            tag: "leak".to_owned(),
            count: 1
        }]
    );
    assert!(aegis.history_tags(&other.id).unwrap().is_empty());
    let over = aegis
        .annotate(
            &id,
            rows[0].id,
            ExchangeAnnotation {
                comment: Some("x".repeat(4001)),
                ..ExchangeAnnotation::default()
            },
        )
        .unwrap_err();
    assert_eq!(over.code, ErrorCode::InvalidInput);
    assert!(over.message.contains("4000"), "{}", over.message);
    let missing = aegis
        .annotate(&id, 999_999, ExchangeAnnotation::default())
        .unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);
    assert_eq!(
        aegis.exchange(&id, rows[0].id).unwrap().row.tags,
        vec!["leak".to_owned()],
        "the refused save changed nothing"
    );

    // Full-text search over the decoded body, and its minimum length.
    let search = |text: &str| HistoryQuery {
        text: Some(text.to_owned()),
        ..HistoryQuery::default()
    };
    assert_eq!(rows_len(&aegis, &id, search("needle-in-body")).await, 1);
    assert_eq!(rows_len(&aegis, &id, search("absent-term")).await, 0);
    let short = aegis.history(&id, search("ab"), None, 10).unwrap_err();
    assert_eq!(short.code, ErrorCode::InvalidInput);
    let bad = aegis
        .history(&id, HistoryQuery::default(), Some("zz".to_owned()), 10)
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidInput);

    // Intercept: an edited request goes out as edited.
    aegis.intercept_set(&id, true, false).unwrap();
    let pending = tokio::spawn(through(proxy, get(server.port, "/held")));
    let held = wait_held(&aegis, &id).await;
    let detail = aegis.intercept_get(&id, held).unwrap();
    assert!(
        detail.text.starts_with("GET /held HTTP/1.1"),
        "{}",
        detail.text
    );
    let edited = detail.text.replacen("/held", "/edited", 1).replacen(
        "\r\n\r\n",
        "\r\nX-Edited: yes\r\n\r\n",
        1,
    );
    aegis
        .intercept_decide(
            &id,
            held,
            detail.item.held_at,
            HeldDecision::Edit {
                text: edited,
                update_length: false,
            },
        )
        .unwrap();
    assert!(pending.await.unwrap().starts_with("HTTP/1.1 200"));
    let sent = server.requests();
    assert!(
        sent.iter()
            .any(|r| r.starts_with("GET /edited") && r.contains("X-Edited: yes"))
    );
    assert!(!sent.iter().any(|r| r.starts_with("GET /held")));

    // A dropped request never reaches the server.
    let before = server.requests().len();
    let pending = tokio::spawn(through(proxy, get(server.port, "/dropped")));
    let held = wait_held(&aegis, &id).await;
    let since = aegis.intercept_get(&id, held).unwrap().item.held_at;
    // A decision made on another message, held before under this number.
    let stale = aegis
        .intercept_decide(&id, held, since - 1, HeldDecision::Forward)
        .unwrap_err();
    assert_eq!(stale.code, ErrorCode::NotFound);
    aegis
        .intercept_decide(&id, held, since, HeldDecision::Drop)
        .unwrap();
    assert!(pending.await.unwrap().starts_with("HTTP/1.1 502"));
    assert_eq!(server.requests().len(), before);
    let gone = aegis
        .intercept_decide(&id, held, since, HeldDecision::Forward)
        .unwrap_err();
    assert_eq!(gone.code, ErrorCode::NotFound);
    aegis.intercept_set(&id, false, false).unwrap();
    // The setting is saved with the project.
    assert!(!aegis.proxy_status(&id).unwrap().intercept_requests);

    // Repeater from history, saved as a tab, sent and recorded.
    let first = rows.last().unwrap().id;
    let tab = aegis.repeater_from_exchange(&id, first).unwrap();
    assert!(tab.id > 0);
    assert!(tab.request.starts_with("GET /a HTTP/1.1"));
    // Two servers on one host are told apart in the tab's title.
    assert_eq!(tab.title, format!("GET {}:{}/a", tab.host, server.port));
    let saved = aegis.organizer_add(&id, first, None).await.unwrap();
    assert_eq!(saved.port, Some(server.port));
    assert_eq!(
        aegis.organizer_items(&id).await.unwrap()[0].port,
        Some(server.port)
    );
    let before = server.requests().len();
    let result = aegis.repeater_send(&id, tab.clone()).await.unwrap();
    assert_eq!(result.tab_id, tab.id);
    assert_eq!(result.response.unwrap().status, 200);
    assert_eq!(server.requests().len(), before + 1);
    let tabs = aegis.repeater_tabs(&id).unwrap();
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0].last_exchange, Some(result.exchange_id));
    let repeated = aegis.exchange(&id, result.exchange_id).unwrap();
    assert_eq!(repeated.row.source, aegis_model::HistorySource::Repeater);

    // Out of scope: refused before any packet, and not recorded.
    let count = aegis
        .history(&id, HistoryQuery::default(), None, 500)
        .unwrap()
        .rows
        .len();
    let mut outside = tab.clone();
    outside.id = 0;
    outside.host = "elsewhere.test".to_owned();
    outside.request = format!(
        "GET / HTTP/1.1\r\nHost: elsewhere.test:{}\r\n\r\n",
        server.port
    );
    let before = server.requests().len();
    let refused = aegis.repeater_send(&id, outside).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::OutOfScope);
    assert_eq!(server.requests().len(), before);
    assert_eq!(
        aegis
            .history(&id, HistoryQuery::default(), None, 500)
            .unwrap()
            .rows
            .len(),
        count
    );

    // Projects do not mix.
    assert_eq!(
        rows_len(&aegis, &other.id, HistoryQuery::default()).await,
        0
    );
    assert!(!aegis.proxy_status(&other.id).unwrap().running);

    // Starting another project's proxy stops this one.
    let switched = aegis.proxy_start(&other.id, 0).await.unwrap();
    assert!(switched.running);
    assert!(!aegis.proxy_status(&id).unwrap().running);
    aegis.proxy_stop(&other.id).await.unwrap();

    // Archiving stops a running proxy.
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    aegis.set_archived(&id, true).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(proxy).await.is_err(), "listener closed");
}

async fn rows_len(aegis: &Aegis, id: &ProjectId, query: HistoryQuery) -> usize {
    rows(aegis, id, query).await.len()
}

async fn wait_held(aegis: &Aegis, id: &ProjectId) -> u64 {
    for _ in 0..400 {
        if let Some(item) = aegis.intercept_list(id).unwrap().first() {
            return item.id;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("nothing was held");
}

fn variable(name: &str, value: &str, secret: bool) -> EnvVariable {
    EnvVariable {
        name: name.to_owned(),
        value: value.to_owned(),
        secret,
    }
}

/// E-11: the answer of a slow send notes its exchange on the tab and leaves
/// what was typed meanwhile, and a tab closed meanwhile stays closed.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_saved_during_a_send_stays() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (arrived, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
    let answer = Arc::new(tokio::sync::Semaphore::new(0));
    let gate = answer.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (arrived, gate) = (arrived.clone(), gate.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                arrived.send(()).unwrap();
                gate.acquire().await.unwrap().forget();
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                    )
                    .await;
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let id = aegis.create_project("Lab").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let text = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n");
    let tab = aegis
        .repeater_save(
            &id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: "slow".to_owned(),
                scheme: Scheme::Http,
                host: "lab.test".to_owned(),
                port,
                version: RepeaterVersion::Http1,
                request: text("/old"),
                update_length: true,
                last_exchange: None,
            },
        )
        .unwrap();
    let send = || {
        let (aegis, id, tab) = (aegis.clone(), id.clone(), tab.clone());
        tokio::spawn(async move { aegis.repeater_send(&id, tab).await })
    };

    let sent = send();
    arrivals.recv().await.unwrap();
    let mut edited = tab.clone();
    edited.request = text("/edited");
    aegis.repeater_save(&id, edited.clone()).unwrap();
    answer.add_permits(1);
    let result = sent.await.unwrap().unwrap();
    let saved = aegis.repeater_tabs(&id).unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].request, edited.request);
    assert_eq!(saved[0].last_exchange, Some(result.exchange_id));

    let sent = send();
    arrivals.recv().await.unwrap();
    aegis.repeater_delete(&id, tab.id).unwrap();
    answer.add_permits(1);
    let result = sent.await.unwrap().unwrap();
    assert_eq!(result.response.unwrap().status, 200);
    assert!(aegis.repeater_tabs(&id).unwrap().is_empty());
}

#[tokio::test]
async fn repeater_writes_the_active_environment_into_what_it_sends() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let id = aegis.create_project("env").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let saved = aegis
        .environment_save(
            &id,
            EnvironmentView {
                id: 0,
                name: "Lab".to_owned(),
                variables: vec![
                    variable("target", "lab.test", false),
                    variable("token", "Bearer s3cret", true),
                ],
            },
        )
        .unwrap();
    let env_id = saved.environments[0].id;
    assert_eq!(saved.active, None);
    let other = aegis
        .environment_save(
            &id,
            EnvironmentView {
                id: 0,
                name: "Elsewhere".to_owned(),
                variables: vec![variable("target", "elsewhere.test", false)],
            },
        )
        .unwrap();
    let elsewhere = other
        .environments
        .iter()
        .find(|e| e.name == "Elsewhere")
        .unwrap()
        .id;
    let duplicate = aegis
        .environment_save(
            &id,
            EnvironmentView {
                id: 0,
                name: "Lab".to_owned(),
                variables: vec![],
            },
        )
        .unwrap_err();
    assert_eq!(duplicate.code, ErrorCode::InvalidInput);
    assert!(duplicate.message.contains("already has that name"));
    let bad = aegis
        .environment_save(
            &id,
            EnvironmentView {
                id: 0,
                name: "Bad".to_owned(),
                variables: vec![variable("no spaces", "", false)],
            },
        )
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidInput);

    let tab = RepeaterTabView {
        id: 0,
        position: 0,
        title: "env".to_owned(),
        scheme: Scheme::Http,
        host: "{{target}}".to_owned(),
        port: server.port,
        version: RepeaterVersion::Http1,
        request:
            "POST /api/{{missing}} HTTP/1.1\r\nHost: {{target}}\r\nAuthorization: {{token}}\r\n\
                  Content-Length: 0\r\n\r\n{\"q\":\"{{7*7}}\"}"
                .to_owned(),
        update_length: true,
        last_exchange: None,
    };

    // With no environment active, markers are left as written. A host that
    // is still a marker is not a host, so nothing is sent.
    let before = server.requests().len();
    let refused = aegis.repeater_send(&id, tab.clone()).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidInput);
    assert_eq!(server.requests().len(), before);

    aegis.environment_set_active(&id, Some(env_id)).unwrap();
    let result = aegis.repeater_send(&id, tab.clone()).await.unwrap();
    assert_eq!(result.response.unwrap().status, 200);
    assert_eq!(result.variables_used, ["target", "token"]);
    assert_eq!(result.variables_unset, ["missing"]);
    let sent = server.requests().last().unwrap().clone();
    assert!(
        sent.starts_with("POST /api/{{missing}} HTTP/1.1\r\n"),
        "{sent}"
    );
    assert!(sent.contains("Host: lab.test\r\n"), "{sent}");
    assert!(sent.contains("Authorization: Bearer s3cret\r\n"), "{sent}");
    assert!(sent.contains("Content-Length: 15\r\n"), "{sent}");
    assert!(sent.ends_with("{\"q\":\"{{7*7}}\"}"), "{sent}");
    // The saved tab keeps its markers.
    let tabs = aegis.repeater_tabs(&id).unwrap();
    assert_eq!(tabs[0].host, "{{target}}");
    assert!(tabs[0].request.contains("Authorization: {{token}}"));
    // History holds what was really sent.
    let recorded = aegis.exchange(&id, result.exchange_id).unwrap();
    assert_eq!(recorded.row.host, "lab.test");

    // Switching environment changes the target, and the scope still decides.
    aegis.environment_set_active(&id, Some(elsewhere)).unwrap();
    let before = server.requests().len();
    let refused = aegis.repeater_send(&id, tabs[0].clone()).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::OutOfScope);
    assert_eq!(server.requests().len(), before);

    // Deleting the active environment leaves none active.
    let left = aegis.environment_delete(&id, elsewhere).unwrap();
    assert_eq!(left.active, None);
    assert_eq!(left.environments.len(), 1);
    let missing = aegis
        .environment_set_active(&id, Some(elsewhere))
        .unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn an_imported_api_opens_in_repeater_and_sends_through_the_scope() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let id = aegis.create_project("import").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let spec = r#"{
      "openapi": "3.0.3",
      "info": {"title": "Lab API"},
      "servers": [{"url": "https://elsewhere.test"}],
      "components": {"securitySchemes": {"key": {"type": "apiKey", "in": "header", "name": "X-Key"}}},
      "security": [{"key": []}],
      "paths": {"/items/{id}": {"get": {"operationId": "getItem",
        "parameters": [{"name": "id", "in": "path", "required": true, "example": 7},
                       {"name": "verbose", "in": "query", "schema": {"type": "boolean", "default": true}}]}}}
    }"#;

    // As written, the server is outside the scope, and that is said up front.
    let outside = aegis.import_parse(&id, spec, None).unwrap();
    assert_eq!(outside.format, "OpenAPI 3.0.3");
    assert_eq!(outside.requests.len(), 1);
    assert_eq!(outside.requests[0].in_scope, Some(false));

    // A base URL points the same requests at the lab.
    let base = format!("http://lab.test:{}/v2", server.port);
    let preview = aegis.import_parse(&id, spec, Some(&base)).unwrap();
    let imported = &preview.requests[0];
    assert_eq!(imported.in_scope, Some(true));
    assert_eq!(
        imported.request,
        format!(
            "GET /v2/items/7?verbose=true HTTP/1.1\r\nHost: lab.test:{}\r\nX-Key: {{{{key}}}}\r\n\
             Accept: */*\r\n\r\n",
            server.port
        )
    );

    let tab = aegis
        .repeater_save(
            &id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: imported.name.clone(),
                scheme: imported.scheme,
                host: imported.host.clone(),
                port: imported.port,
                version: RepeaterVersion::Http1,
                request: imported.request.clone(),
                update_length: true,
                last_exchange: None,
            },
        )
        .unwrap();
    let saved = aegis
        .environment_save(
            &id,
            EnvironmentView {
                id: 0,
                name: "Keys".to_owned(),
                variables: vec![variable("key", "k-123", true)],
            },
        )
        .unwrap();
    aegis
        .environment_set_active(&id, Some(saved.environments[0].id))
        .unwrap();
    let result = aegis.repeater_send(&id, tab).await.unwrap();
    assert_eq!(result.response.unwrap().status, 200);
    let sent = server.requests().last().unwrap().clone();
    assert!(
        sent.starts_with("GET /v2/items/7?verbose=true HTTP/1.1\r\n"),
        "{sent}"
    );
    assert!(sent.contains("X-Key: k-123\r\n"), "{sent}");

    // Junk is refused as bad input, and nothing is sent or saved.
    let bad = aegis.import_parse(&id, "{\"x\":1}", None).unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidInput);
    assert_eq!(aegis.repeater_tabs(&id).unwrap().len(), 1);
}

/// A server that checks a session cookie: `/safe` needs the admin session,
/// `/leaky` gives admin data to any session, and no session gets 401.
async fn session_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                while !data.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&data).to_ascii_lowercase();
                let session = head
                    .lines()
                    .find_map(|l| l.strip_prefix("cookie:"))
                    .map(|v| v.trim().to_owned());
                let path = head.split(' ').nth(1).unwrap_or("/").to_owned();
                let (status, body) = match (session.as_deref(), path.as_str()) {
                    (None, _) => ("401 Unauthorized", "log in"),
                    (Some("s=admin"), _) | (Some(_), "/leaky") => ("200 OK", "admin data: 42"),
                    (Some(_), _) => ("403 Forbidden", "not yours"),
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn access_testing_replays_history_as_each_role() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = session_server().await;
    let id = aegis.create_project("access").unwrap().id;
    aegis.add_rule(&id, &lab("app.test")).unwrap();

    // The admin's own requests, as they would be in history.
    let mut originals = Vec::new();
    for path in ["/safe", "/leaky"] {
        let sent = aegis
            .repeater_send(
                &id,
                RepeaterTabView {
                    id: 0,
                    position: 0,
                    title: path.to_owned(),
                    scheme: Scheme::Http,
                    host: "app.test".to_owned(),
                    port,
                    version: RepeaterVersion::Http1,
                    request: format!(
                        "GET {path} HTTP/1.1\r\nHost: app.test\r\nCookie: s=admin\r\n\r\n"
                    ),
                    update_length: true,
                    last_exchange: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(sent.response.unwrap().status, 200);
        originals.push(sent.exchange_id);
    }

    let header = |name: &str, value: &str| AccessHeader {
        name: name.to_owned(),
        value: value.to_owned(),
    };
    aegis
        .access_role_save(
            &id,
            AccessRoleView {
                id: 0,
                name: "user".to_owned(),
                headers: vec![header("Cookie", "s=user")],
            },
        )
        .unwrap();
    let roles = aegis
        .access_role_save(
            &id,
            AccessRoleView {
                id: 0,
                name: "anonymous".to_owned(),
                headers: vec![header("cookie", "")],
            },
        )
        .unwrap();
    assert_eq!(roles.len(), 2);
    let anonymous = roles.iter().find(|r| r.name == "anonymous").unwrap().id;
    let user = roles.iter().find(|r| r.name == "user").unwrap().id;
    let bad = aegis
        .access_role_save(
            &id,
            AccessRoleView {
                id: 0,
                name: "smuggler".to_owned(),
                headers: vec![header("X", "a\r\nInjected: 1")],
            },
        )
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidInput);

    let report = aegis
        .access_run(&id, &originals, &[user, anonymous])
        .await
        .unwrap();
    let verdicts: Vec<Vec<AccessVerdict>> = report
        .rows
        .iter()
        .map(|r| r.cells.iter().map(|c| c.verdict).collect())
        .collect();
    assert_eq!(
        verdicts,
        vec![
            vec![AccessVerdict::Enforced, AccessVerdict::Enforced],
            vec![AccessVerdict::Same, AccessVerdict::Enforced],
        ]
    );
    assert_eq!(report.rows[1].status, Some(200));
    assert_eq!(report.rows[1].body_size, Some(14));
    assert_eq!(report.rows[0].cells[0].status, Some(403));
    assert_eq!(report.rows[0].cells[1].status, Some(401));

    // Each replay is in history, named for its role.
    let replay = report.rows[1].cells[0].exchange_id.unwrap();
    let recorded = aegis.exchange(&id, replay).unwrap();
    assert!(
        recorded
            .row
            .note
            .as_deref()
            .unwrap_or_default()
            .contains("Access test as \"user\""),
        "{:?}",
        recorded.row.note
    );

    // Limits and unknown roles are refused before anything is sent.
    let none = aegis.access_run(&id, &[], &[user]).await.unwrap_err();
    assert_eq!(none.code, ErrorCode::InvalidInput);
    let many: Vec<i64> = (1..=26).collect();
    let too_many = aegis.access_run(&id, &many, &[user]).await.unwrap_err();
    assert_eq!(too_many.code, ErrorCode::LimitExceeded);
    let unknown = aegis.access_run(&id, &originals, &[999]).await.unwrap_err();
    assert_eq!(unknown.code, ErrorCode::NotFound);

    // Roles change headers, never the target: once the scope no longer
    // covers the host, the row says so and nothing is sent.
    let rules = aegis.project_detail(&id).unwrap().rules;
    aegis.remove_rule(&id, rules[0].id).unwrap();
    let refused = aegis
        .access_run(&id, &originals[..1], &[user])
        .await
        .unwrap();
    assert!(refused.rows[0].cells.is_empty());
    assert!(
        refused.rows[0]
            .problem
            .as_deref()
            .unwrap_or_default()
            .contains("out of scope"),
        "{:?}",
        refused.rows[0].problem
    );
}

fn match_rule(target: MatchTarget, regex: bool, pattern: &str, replacement: &str) -> MatchRule {
    MatchRule {
        enabled: true,
        target,
        regex,
        pattern: pattern.to_owned(),
        replacement: replacement.to_owned(),
        comment: String::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn match_and_replace_rules_are_saved_checked_and_applied_to_the_running_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let project = aegis.create_project("rules").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    // A wrong rule is refused with its position, and nothing is saved.
    let bad = aegis
        .match_rules_set(
            &id,
            vec![
                match_rule(MatchTarget::RequestHead, false, "", "X-Added: 1"),
                match_rule(MatchTarget::RequestBody, true, "(", "x"),
            ],
        )
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidInput);
    assert!(bad.message.contains("rule 2"), "{}", bad.message);
    assert!(aegis.match_rules(&id).unwrap().is_empty());

    // The preview needs no project and sends nothing.
    let preview = aegis
        .match_rules_test(
            &[match_rule(
                MatchTarget::ResponseBody,
                false,
                "needle",
                "thread",
            )],
            HeldDirection::Response,
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nneedle",
        )
        .unwrap();
    assert_eq!(
        preview.changed.as_deref(),
        Some("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nthread")
    );
    let untouched = aegis
        .match_rules_test(
            &[match_rule(MatchTarget::RequestBody, false, "zzz", "y")],
            HeldDirection::Request,
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        )
        .unwrap();
    assert_eq!(untouched.changed, None);

    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();

    // Saved while the proxy runs: applied to the next request at once.
    let rules = vec![match_rule(
        MatchTarget::RequestHead,
        false,
        "",
        "X-Aegis-Rule: added",
    )];
    assert_eq!(aegis.match_rules_set(&id, rules.clone()).unwrap(), rules);
    assert_eq!(aegis.match_rules(&id).unwrap(), rules);
    let answer = through(proxy, get(server.port, "/ruled")).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    completed(&aegis, &id, 1).await;
    assert!(
        server
            .requests()
            .iter()
            .any(|r| r.contains("/ruled") && r.contains("X-Aegis-Rule: added")),
        "{:?}",
        server.requests()
    );

    // Loaded again when the proxy starts.
    aegis.proxy_stop(&id).await.unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let answer = through(proxy, get(server.port, "/again")).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    completed(&aegis, &id, 2).await;
    assert!(
        server
            .requests()
            .iter()
            .any(|r| r.contains("/again") && r.contains("X-Aegis-Rule: added"))
    );
    aegis.proxy_stop(&id).await.unwrap();
}

#[tokio::test]
async fn intruder_fires_each_payload_through_the_scope_gate_and_greps_the_decoded_body() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let cfg = IntruderConfig {
        scheme: Scheme::Http,
        host: "lab.test".to_string(),
        port: server.port,
        http2: false,
        template: "GET /find?q=\u{a7}term\u{a7} HTTP/1.1\r\nHost: lab.test\r\n\r\n".to_string(),
        attack: IntruderAttack::Sniper,
        sets: vec![aegis_model::PayloadSet {
            source: aegis_model::PayloadSource::List {
                items: vec!["alpha".to_string(), "beta".to_string()],
            },
            rules: Vec::new(),
            url_encode: false,
        }],
        grep: IntruderGrep {
            matches: vec!["needle".to_string()],
            match_case: false,
            extracts: Vec::new(),
            reflected: false,
        },
        update_length: true,
    };

    let before = server.requests().len();
    let preview = aegis.intruder_preview(&cfg).unwrap();
    assert_eq!(preview.total, 2);
    assert_eq!(preview.positions, 1);
    assert!(preview.rows.is_empty());
    assert_eq!(server.requests().len(), before);

    let report = aegis.intruder_run(&id, cfg).await.unwrap();
    assert_eq!(report.total, 2);
    assert_eq!(report.rows.len(), 2);
    for row in &report.rows {
        assert_eq!(row.status, Some(200), "row {}: {:?}", row.index, row.error);
        assert_eq!(
            row.matches,
            vec![true],
            "the gzip body must be decoded before grep"
        );
        assert!(row.exchange_id.is_some());
    }
    assert_eq!(report.rows[0].payloads, vec!["alpha".to_string()]);
    assert_eq!(report.rows[1].payloads, vec!["beta".to_string()]);

    let sent = server.requests();
    assert_eq!(sent.len(), before + 2);
    assert!(sent.iter().any(|r| r.contains("/find?q=alpha")));
    assert!(sent.iter().any(|r| r.contains("/find?q=beta")));

    let logged = completed(&aegis, &id, 2).await;
    assert_eq!(logged.len(), 2);
}

#[tokio::test]
async fn intruder_refuses_a_target_outside_scope() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let cfg = IntruderConfig {
        scheme: Scheme::Http,
        host: "elsewhere.test".to_string(),
        port: server.port,
        http2: false,
        template: "GET /\u{a7}x\u{a7} HTTP/1.1\r\nHost: elsewhere.test\r\n\r\n".to_string(),
        attack: IntruderAttack::Sniper,
        sets: vec![aegis_model::PayloadSet {
            source: aegis_model::PayloadSource::List {
                items: vec!["a".to_string()],
            },
            rules: Vec::new(),
            url_encode: false,
        }],
        grep: IntruderGrep {
            matches: Vec::new(),
            match_case: false,
            extracts: Vec::new(),
            reflected: false,
        },
        update_length: true,
    };
    let before = server.requests().len();
    let report = aegis.intruder_run(&id, cfg).await.unwrap();
    assert_eq!(report.rows.len(), 1);
    assert!(
        report.rows[0].error.is_some(),
        "out-of-scope must fail, not send"
    );
    assert!(report.rows[0].exchange_id.is_none());
    assert_eq!(server.requests().len(), before);
}

/// A one-shot HTTP/1.1 server that answers with the given head and body, so a
/// scan test can see a response with chosen headers.
async fn html_origin(response: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(response).await;
            });
        }
    });
    port
}

/// An origin that reflects the `q` query value into an HTML body after
/// percent-decoding it, like a vulnerable search page.
async fn reflect_origin() -> u16 {
    fn percent_decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            {
                out.push(b);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let target = line.split(' ').nth(1).unwrap_or("");
                let q = target
                    .split_once('?')
                    .and_then(|(_, qs)| qs.split('&').find_map(|p| p.strip_prefix("q=")))
                    .map(percent_decode)
                    .unwrap_or_default();
                let body = format!("<html><body>You searched for {q}</body></html>");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// An origin that reflects the `name` form-body value into an HTML body after
/// percent-decoding it, like a vulnerable POST handler.
async fn reflect_body_origin() -> u16 {
    fn percent_decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            {
                out.push(b);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body_in = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let name = body_in
                    .split('&')
                    .find_map(|p| p.strip_prefix("name="))
                    .map(percent_decode)
                    .unwrap_or_default();
                let body = format!("<html><body>Hello {name}</body></html>");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn active_scan_probes_a_selected_post_but_not_a_broad_scan() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = reflect_body_origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let body = "name=hello";
    let request = format!(
        "POST http://lab.test:{port}/login HTTP/1.1\r\nHost: lab.test:{port}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let answer = through(proxy, request).await;
    assert!(answer.contains("Hello hello"), "{answer}");
    let history = completed(&aegis, &id, 1).await;
    let exchange_id = history[0].id;

    // A broad scan leaves the POST alone, so it finds nothing.
    let broad = aegis
        .scan_active(&id, None, None, None)
        .await
        .unwrap()
        .findings;
    assert!(
        broad.iter().all(|f| f.kind != "reflected-input"),
        "broad scan should not probe the POST, got {broad:?}"
    );

    // Naming the exchange probes it at its own method and finds the reflection.
    let found = aegis
        .scan_active(&id, Some(vec![exchange_id]), None, None)
        .await
        .unwrap();
    assert_eq!(found.exchanges, 1);
    assert!(found.answered > 0, "{found:?}");
    assert_eq!(found.failed, 0, "{found:?}");
    let found = found.findings;
    let reflected = found.iter().find(|f| f.kind == "reflected-input");
    assert!(
        reflected.is_some(),
        "expected reflected-input from the selected POST, got {found:?}"
    );
    assert_eq!(reflected.unwrap().host, "lab.test");

    // Once the scope no longer covers the host, every probe is refused and
    // the report says so instead of finishing quietly.
    let rules = aegis.project_detail(&id).unwrap().rules;
    aegis.remove_rule(&id, rules[0].id).unwrap();
    let refused = aegis
        .scan_active(&id, Some(vec![exchange_id]), None, None)
        .await
        .unwrap();
    assert_eq!(refused.answered, 0, "{refused:?}");
    assert!(refused.refused > 0, "{refused:?}");
    assert!(
        refused.errors[0].reason.starts_with("refused by scope"),
        "{refused:?}"
    );
}

/// An origin that echoes, into HTML, a cookie, a header, a JSON value and the
/// second path segment, each percent- or JSON-decoded like a careless app.
async fn echo_inputs_origin() -> u16 {
    fn percent_decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            {
                out.push(b);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (head, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
                let target = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split(' ')
                    .nth(1)
                    .unwrap_or("");
                let segment = target
                    .split('/')
                    .nth(2)
                    .map(percent_decode)
                    .unwrap_or_default();
                let header = |name: &str| {
                    head.lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case(name)
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default()
                };
                let cookie = header("cookie")
                    .split(';')
                    .find_map(|p| p.trim().strip_prefix("sid=").map(percent_decode))
                    .unwrap_or_default();
                let name = header("x-name");
                let json = serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .and_then(|v| v["q"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                let page = format!("<html><body>{segment}|{cookie}|{name}|{json}</body></html>");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// C2: the operator chooses where payloads go. Every chosen input is probed
/// and its finding names the input; inputs not chosen are left alone, and no
/// probe changes where the request goes.
#[tokio::test]
async fn active_scan_probes_the_insertion_points_chosen() {
    use aegis_model::{ScanInsertionPoints, ScanPointKind};
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = echo_inputs_origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let body = "{\"q\":\"hi\"}";
    let request = format!(
        "POST http://lab.test:{port}/item/one HTTP/1.1\r\nHost: lab.test:{port}\r\n\
         Cookie: sid=abc\r\nX-Name: amy\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let answer = through(proxy, request).await;
    assert!(answer.contains("one|abc|amy|hi"), "{answer}");
    let exchange_id = completed(&aegis, &id, 1).await[0].id;

    // The default: parameters and JSON values only.
    let first = aegis
        .scan_active(&id, Some(vec![exchange_id]), None, None)
        .await
        .unwrap();
    let kinds = |r: &aegis_model::ActiveScanReport| {
        let mut k: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.kind == "reflected-input")
            .filter_map(|f| f.point.as_ref().map(|p| (p.kind, p.name.clone())))
            .collect();
        k.sort_by_key(|(kind, name)| (format!("{kind:?}"), name.clone()));
        k
    };
    assert_eq!(
        kinds(&first),
        [(ScanPointKind::Json, "$.q".to_owned())],
        "{first:?}"
    );

    let every = ScanInsertionPoints {
        params: true,
        json: true,
        xml: true,
        cookies: true,
        headers: true,
        path_segments: true,
    };
    let all = aegis
        .scan_active(&id, Some(vec![exchange_id]), Some(every), None)
        .await
        .unwrap();
    assert_eq!(all.failed, 0, "{all:?}");
    assert_eq!(
        kinds(&all),
        [
            (ScanPointKind::Cookie, "sid".to_owned()),
            (ScanPointKind::Header, "X-Name".to_owned()),
            (ScanPointKind::Json, "$.q".to_owned()),
            (ScanPointKind::PathSegment, "2".to_owned()),
        ],
        "{all:?}"
    );
    // Every probe went to the in-scope host it was recorded against.
    let rows = rows(&aegis, &id, HistoryQuery::default()).await;
    assert!(rows.len() > 1);
    assert!(
        rows.iter().all(|r| r.host == "lab.test" && r.port == port),
        "{rows:?}"
    );
}

/// A lab origin that reads one value from whichever body it is sent (an XML
/// `<name>` element, a multipart `title` field or a JSON `n` value) and puts
/// it in the page unescaped.
async fn echo_bodies_origin() -> u16 {
    fn xml_text(body: &str) -> Option<String> {
        let start = body.find("<name>")? + "<name>".len();
        let end = body[start..].find("</name>")? + start;
        Some(
            body[start..end]
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&amp;", "&"),
        )
    }
    fn multipart_title(body: &str) -> Option<String> {
        let at = body.find("name=\"title\"\r\n\r\n")? + "name=\"title\"\r\n\r\n".len();
        let end = body[at..].find("\r\n--")? + at;
        Some(body[at..end].to_owned())
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (_, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
                let value = xml_text(body)
                    .or_else(|| multipart_title(body))
                    .or_else(|| {
                        serde_json::from_str::<serde_json::Value>(body).ok().map(
                            |v| match &v["n"] {
                                serde_json::Value::String(s) => s.clone(),
                                other => other.to_string(),
                            },
                        )
                    })
                    .unwrap_or_default();
                let page = format!("<html><body>{value}</body></html>");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// C2: XML values, multipart fields and JSON numbers are insertion points,
/// and the light tier sends fewer probes than the thorough one, all to the
/// recorded in-scope host.
#[tokio::test]
async fn active_scan_reaches_xml_multipart_and_json_numbers_at_each_tier() {
    use aegis_model::{ScanPointKind, ScanTier};
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = echo_bodies_origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let post = |path: &str, kind: &str, body: &str| {
        format!(
            "POST http://lab.test:{port}{path} HTTP/1.1\r\nHost: lab.test:{port}\r\n\
             Content-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let multipart =
        "--B1\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--B1--\r\n";
    for (path, kind, body, shows) in [
        (
            "/xml",
            "application/xml",
            "<order><name>amy</name></order>",
            "amy",
        ),
        ("/form", "multipart/form-data; boundary=B1", multipart, "hi"),
        ("/json", "application/json", "{\"n\":7}", "7"),
    ] {
        let answer = through(proxy, post(path, kind, body)).await;
        assert!(
            answer.contains(&format!("<body>{shows}</body>")),
            "{answer}"
        );
    }
    let ids: Vec<i64> = completed(&aegis, &id, 3)
        .await
        .iter()
        .map(|r| r.id)
        .collect();

    let light = aegis
        .scan_active(&id, Some(ids.clone()), None, Some(ScanTier::Light))
        .await
        .unwrap();
    assert_eq!(light.failed, 0, "{light:?}");
    let mut found: Vec<_> = light
        .findings
        .iter()
        .filter(|f| f.kind == "reflected-input")
        .filter_map(|f| {
            f.point
                .as_ref()
                .map(|p| (p.kind, p.name.clone(), f.path.clone()))
        })
        .collect();
    found.sort_by_key(|(kind, name, _)| (format!("{kind:?}"), name.clone()));
    assert_eq!(
        found,
        [
            (ScanPointKind::Json, "$.n".to_owned(), "/json".to_owned()),
            (ScanPointKind::Param, "title".to_owned(), "/form".to_owned()),
            (
                ScanPointKind::Xml,
                "/order/name".to_owned(),
                "/xml".to_owned()
            ),
        ],
        "{light:?}"
    );

    let thorough = aegis
        .scan_active(&id, Some(ids), None, Some(ScanTier::Thorough))
        .await
        .unwrap();
    assert_eq!(thorough.failed, 0, "{thorough:?}");
    assert!(
        thorough.answered > light.answered,
        "light {} thorough {}",
        light.answered,
        thorough.answered
    );
    // Every probe went to the in-scope host it was recorded against.
    let rows = rows(&aegis, &id, HistoryQuery::default()).await;
    assert!(
        rows.iter().all(|r| r.host == "lab.test" && r.port == port),
        "{rows:?}"
    );
}

#[tokio::test]
async fn active_scan_finds_reflected_input_through_the_scope_gate() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = reflect_origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let answer = through(proxy, get(port, "/search?q=hello")).await;
    assert!(answer.contains("You searched for hello"), "{answer}");
    completed(&aegis, &id, 1).await;

    let found = aegis
        .scan_active(&id, None, None, None)
        .await
        .unwrap()
        .findings;
    let reflected = found.iter().find(|f| f.kind == "reflected-input");
    assert!(
        reflected.is_some(),
        "expected reflected-input, got {found:?}"
    );
    let reflected = reflected.unwrap();
    assert_eq!(reflected.host, "lab.test");
    assert!(reflected.exchange_id.is_some());

    // A second active scan does not duplicate the finding.
    let again = aegis
        .scan_active(&id, None, None, None)
        .await
        .unwrap()
        .findings;
    assert_eq!(
        again.iter().filter(|f| f.kind == "reflected-input").count(),
        1
    );

    aegis.scan_clear(&id).await.unwrap();
    assert!(aegis.scan_findings(&id).await.unwrap().is_empty());
}

/// The owner's 0.11.0 run found one vulnerable parameter five times and one
/// missing header eleven times. Scanning the same parameter under several
/// query strings, twice, gives one issue per root cause with every sighting.
#[tokio::test]
async fn one_vulnerable_parameter_is_one_issue_across_query_strings_and_rescans() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = reflect_origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    for i in 0..5 {
        let answer = through(proxy, get(port, &format!("/search?q=hello{i}"))).await;
        assert!(
            answer.contains(&format!("You searched for hello{i}")),
            "{answer}"
        );
    }
    completed(&aegis, &id, 5).await;

    let first = aegis
        .scan_active(&id, None, None, None)
        .await
        .unwrap()
        .findings;
    let xss: Vec<_> = first
        .iter()
        .filter(|f| f.kind == "reflected-input")
        .collect();
    assert_eq!(xss.len(), 1, "{first:#?}");
    let xss = xss[0];
    assert_eq!(xss.path, "/search");
    assert_eq!(xss.port, Some(port));
    assert_eq!(xss.point.as_ref().unwrap().name, "q");
    assert_eq!(xss.occurrences, 5);
    let occurrences = aegis.scan_occurrences(&id, xss.id).await.unwrap();
    assert_eq!(occurrences.len(), 5);
    assert!(occurrences.iter().all(|o| o.exchange_id.is_some()));

    let passive = aegis.scan_passive(&id, None).await.unwrap();
    let framing: Vec<_> = passive
        .iter()
        .filter(|f| f.kind == "clickjacking")
        .collect();
    assert_eq!(framing.len(), 1, "{passive:#?}");
    assert_eq!(
        framing[0].path, "",
        "missing framing protection is origin-wide"
    );

    // A rescan keeps the same issue and the same occurrences.
    let again = aegis
        .scan_active(&id, None, None, None)
        .await
        .unwrap()
        .findings;
    let xss_again: Vec<_> = again
        .iter()
        .filter(|f| f.kind == "reflected-input")
        .collect();
    assert_eq!(xss_again.len(), 1);
    assert_eq!(xss_again[0].id, xss.id);
    assert_eq!(xss_again[0].occurrences, 5);
}

/// A lab origin that reflects only the parameter `which` names unencoded, and
/// every value as it was sent, percent-encoded: switching it between scans stands for the owner fixing one input and
/// another one breaking. With `which` set to "drop" it reflects nothing and
/// closes the connection, unanswered, on a request carrying an encoded `<`;
/// set to a status code such as "403", it answers every request with that
/// status and a "Request blocked" page, as a WAF, rate limit or outage would.
async fn switchable_reflect_origin(which: Arc<Mutex<&'static str>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let which = which.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split(' ')
                    .nth(1)
                    .unwrap_or("");
                let mode = *which.lock().unwrap();
                if mode == "drop" && target.contains("%3C") {
                    return;
                }
                if let Ok(code) = mode.parse::<u16>() {
                    let body = "<html><body>Request blocked</body></html>";
                    let resp = format!(
                        "HTTP/1.1 {code} Blocked\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let name = format!("{mode}=");
                let value = target
                    .split_once('?')
                    .and_then(|(_, qs)| qs.split('&').find_map(|p| p.strip_prefix(name.as_str())))
                    .unwrap_or("")
                    .replace("%3C", "<")
                    .replace("%3E", ">")
                    .replace("%22", "\"")
                    .replace("%27", "'")
                    .replace("%20", " ");
                let sent: Vec<&str> = target
                    .split_once('?')
                    .map_or("", |(_, query)| query)
                    .split('&')
                    .filter_map(|p| Some(p.split_once('=')?.1))
                    .collect();
                let sent = sent.join(" ");
                let body = format!("<html><body>Result {value} for {sent}</body></html>");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// Issue identity across rescans when the target changes: the input that
/// still reflects keeps its issue, a newly broken input is a new issue and is
/// never merged into the old one, and an input that no longer reflects is not
/// sighted again: its issue stays, marked "not found in last scan" by the
/// active scan that re-tested it clean, never by a passive scan, and the mark
/// goes when it is found again.
#[tokio::test]
async fn rescans_keep_each_issue_and_never_merge_a_changed_input_into_it() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let which = Arc::new(Mutex::new("q"));
    let port = switchable_reflect_origin(which.clone()).await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let answer = through(proxy, get(port, "/find?q=one&r=two")).await;
    assert!(answer.contains("Result one"), "{answer}");
    completed(&aegis, &id, 1).await;
    let reflected = |all: &[aegis_model::ScanIssue]| -> Vec<(String, i64, i64, u32)> {
        let mut v: Vec<_> = all
            .iter()
            .filter(|f| f.kind == "reflected-input" && f.severity != ScanSeverity::Info)
            .map(|f| {
                (
                    f.point.as_ref().unwrap().name.clone(),
                    f.id,
                    f.last_seen_at,
                    f.occurrences,
                )
            })
            .collect();
        v.sort();
        v
    };

    let first = aegis.scan_active(&id, None, None, None).await.unwrap();
    let first = reflected(&first.findings);
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0].0, "q");

    // The same target scanned again: the same issue, the same occurrence.
    let second = aegis.scan_active(&id, None, None, None).await.unwrap();
    let second = reflected(&second.findings);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].1, first[0].1, "a rescan keeps the issue's id");
    assert_eq!(second[0].3, 1);
    assert!(second[0].2 >= first[0].2);

    // The owner fixes q and r breaks. The rescan finds r as its own issue.
    *which.lock().unwrap() = "r";
    tokio::time::sleep(Duration::from_millis(5)).await;
    let third = aegis.scan_active(&id, None, None, None).await.unwrap();
    let third = reflected(&third.findings);
    assert_eq!(third.len(), 2, "{third:?}");
    let q = third.iter().find(|i| i.0 == "q").unwrap();
    let r = third.iter().find(|i| i.0 == "r").unwrap();
    assert_eq!(q.1, first[0].1, "the fixed input keeps its issue");
    assert_eq!(q.2, second[0].2, "and is not sighted again");
    assert_eq!(q.3, 1);
    assert_ne!(r.1, q.1, "a newly broken input is a new issue");
    assert!(r.2 > q.2);
    assert_eq!(r.3, 1);
    let marks = |all: &[aegis_model::ScanIssue]| -> Vec<(String, bool)> {
        let mut v: Vec<_> = all
            .iter()
            .filter(|f| f.kind == "reflected-input" && f.severity != ScanSeverity::Info)
            .map(|f| {
                (
                    f.point.as_ref().unwrap().name.clone(),
                    f.retest_clean_at.is_some(),
                )
            })
            .collect();
        v.sort();
        v
    };
    let now = aegis.scan_findings(&id).await.unwrap();
    assert_eq!(
        marks(&now),
        [("q".to_owned(), true), ("r".to_owned(), false)],
        "only the re-tested clean place is marked"
    );
    // A passive scan proves nothing about a fix and changes no mark.
    aegis.scan_passive(&id, None).await.unwrap();
    assert_eq!(marks(&aegis.scan_findings(&id).await.unwrap()), marks(&now));

    // q breaks again: the next active scan finds it and the mark goes.
    *which.lock().unwrap() = "q";
    let back = aegis.scan_active(&id, None, None, None).await.unwrap();
    assert_eq!(
        marks(&back.findings),
        [("q".to_owned(), false), ("r".to_owned(), true)]
    );

    // Dismissing and reopening go through the engine and keep the issue.
    let q_id = back
        .findings
        .iter()
        .find(|f| f.point.as_ref().is_some_and(|p| p.name == "q"))
        .unwrap()
        .id;
    aegis.scan_issue_dismiss(&id, q_id, true).await.unwrap();
    let dismissed = aegis.scan_findings(&id).await.unwrap();
    let q_now = dismissed.iter().find(|f| f.id == q_id).unwrap();
    assert!(q_now.dismissed_at.is_some());
    aegis.scan_issue_dismiss(&id, q_id, false).await.unwrap();
    let reopened = aegis.scan_findings(&id).await.unwrap();
    assert!(
        reopened
            .iter()
            .find(|f| f.id == q_id)
            .unwrap()
            .dismissed_at
            .is_none()
    );
}

/// Review S-1: a WAF block, a rate limit or an outage answering every probe
/// is not a clean re-test. The issue stays unmarked and the scan log says why.
#[tokio::test]
async fn a_block_rate_limit_or_outage_is_not_a_clean_retest() {
    for status in ["403", "429", "503"] {
        let dir = tempfile::tempdir().unwrap();
        let aegis = engine(dir.path());
        let which = Arc::new(Mutex::new("q"));
        let port = switchable_reflect_origin(which.clone()).await;
        let project = aegis.create_project("lab").unwrap();
        let id = project.id.clone();
        aegis.add_rule(&id, &lab("lab.test")).unwrap();
        let proxy_status = aegis.proxy_start(&id, 0).await.unwrap();
        let proxy: SocketAddr = proxy_status.address.unwrap().parse().unwrap();
        through(proxy, get(port, "/find?q=one")).await;
        completed(&aegis, &id, 1).await;
        let first = aegis.scan_active(&id, None, None, None).await.unwrap();
        let issue = first
            .findings
            .iter()
            .find(|f| f.kind == "reflected-input")
            .unwrap()
            .id;

        *which.lock().unwrap() = status;
        let again = aegis.scan_active(&id, None, None, None).await.unwrap();
        assert_eq!(again.failed, 0, "{status}: {again:?}");
        assert!(again.answered >= 6, "{status}: {again:?}");
        let now = again.findings.iter().find(|f| f.id == issue).unwrap();
        assert!(
            now.retest_clean_at.is_none(),
            "{status}: a blocked answer is not a clean re-test"
        );
        assert!(
            again.errors.iter().any(|e| e.reason
                == format!(
                    "not counted as a re-test: answered {status} where the recorded request got 200"
                )),
            "{status}: {:?}",
            again.errors
        );
        aegis.proxy_stop(&id).await.unwrap();
    }
}

/// An active finding keeps the probe exchange whose answer showed it: the
/// exact request sent and the response, readable from history. A rescan
/// points at its own new probe, on the same issue and sighting.
#[tokio::test]
async fn an_active_finding_keeps_the_probe_that_showed_it() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let which = Arc::new(Mutex::new("q"));
    let port = switchable_reflect_origin(which).await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    through(proxy, get(port, "/find?q=one")).await;
    let base = completed(&aegis, &id, 1).await[0].id;
    let first = aegis.scan_active(&id, None, None, None).await.unwrap();
    let issue = first
        .findings
        .iter()
        .find(|f| f.kind == "reflected-input")
        .unwrap()
        .clone();
    assert_eq!(issue.exchange_id, Some(base));
    let probe = issue.evidence_exchange_id.expect("the probe is kept");
    assert_ne!(probe, base);
    assert!(!issue.evidence_deleted);
    // The probe's own request carried the payload, and its answer shows it
    // unencoded; the recorded request did neither.
    let view = aegis.exchange(&id, probe).unwrap();
    assert!(
        view.request.head.contains("%22%27%3C%3E"),
        "{}",
        view.request.head
    );
    let body = view.response.unwrap().body.unwrap().raw;
    assert!(body.contains("\"'<>"), "{body}");
    let recorded = aegis.exchange(&id, base).unwrap();
    assert!(!recorded.request.head.contains("%3C"));
    let occ = aegis.scan_occurrences(&id, issue.id).await.unwrap();
    assert_eq!(occ[0].evidence_exchange_id, Some(probe));

    let again = aegis.scan_active(&id, None, None, None).await.unwrap();
    let issue2 = again.findings.iter().find(|f| f.id == issue.id).unwrap();
    let probe2 = issue2.evidence_exchange_id.unwrap();
    assert!(probe2 > probe, "the newest probe is kept");
    assert_eq!(issue2.occurrences, 1);
    assert!(
        aegis.exchange(&id, probe).is_ok(),
        "the older probe stays in history"
    );
}

/// Review P-1: a password in a recorded URL is hidden in every report and
/// in the issue detail; the recorded exchange keeps it for the tester.
#[tokio::test]
async fn reports_hide_a_password_from_a_recorded_url() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let which = Arc::new(Mutex::new("user"));
    let port = switchable_reflect_origin(which).await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    through(proxy, get(port, "/login?user=a&password=Hunter2SecretXyz")).await;
    completed(&aegis, &id, 1).await;
    let found = aegis.scan_passive(&id, None).await.unwrap();
    let issue = found.iter().find(|f| f.kind == "password-in-url").unwrap();
    let secret = "Hunter2SecretXyz";
    for format in ["html", "xml", "burp-issues"] {
        let text = aegis
            .scan_report(&id, "lab".into(), format.into(), true)
            .await
            .unwrap();
        assert!(!text.contains(secret), "{format}: {text}");
        assert!(text.contains("password=[hidden]"), "{format}: {text}");
        if format == "burp-issues" {
            // The exported request is base64: decode it to look.
            use base64::Engine as _;
            let start = text.find("base64=\"true\"><![CDATA[").unwrap() + 23;
            let end = start + text[start..].find("]]>").unwrap();
            let request = base64::engine::general_purpose::STANDARD
                .decode(&text[start..end])
                .unwrap();
            let request = String::from_utf8_lossy(&request);
            assert!(
                request.starts_with("GET /login?user=a&password=[hidden] "),
                "{request}"
            );
            assert!(!request.contains(secret));
        }
    }
    let occurrences = aegis.scan_occurrences(&id, issue.id).await.unwrap();
    assert!(occurrences.iter().all(|o| !o.target.contains(secret)));
    assert!(occurrences[0].target.ends_with("password=[hidden]"));
    // History still holds the real request for the tester.
    let rows = rows(&aegis, &id, HistoryQuery::default()).await;
    assert!(rows.iter().any(|r| r.path.contains(secret)));
}

/// The Burp issues export leaves dismissed issues out unless asked, and keeps
/// a "not found in last scan" issue with its state as the first line of its
/// detail, since Burp's format has no field for either.
#[tokio::test]
async fn the_burp_export_leaves_dismissed_issues_out_and_states_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let which = Arc::new(Mutex::new("q"));
    let port = switchable_reflect_origin(which.clone()).await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    through(proxy, get(port, "/find?q=one&r=two")).await;
    completed(&aegis, &id, 1).await;
    aegis.scan_active(&id, None, None, None).await.unwrap();
    *which.lock().unwrap() = "r";
    let found = aegis.scan_active(&id, None, None, None).await.unwrap();
    let id_of = |name: &str| {
        found
            .findings
            .iter()
            .find(|f| f.kind == "reflected-input" && f.point.as_ref().unwrap().name == name)
            .unwrap()
            .id
    };
    let (q, r) = (id_of("q"), id_of("r"));
    aegis.scan_issue_dismiss(&id, r, true).await.unwrap();
    let serial = |xml: &str, n: i64| xml.contains(&format!("<serialNumber>{n}</serialNumber>"));

    let default = aegis
        .scan_report(&id, "lab".into(), "burp-issues".into(), false)
        .await
        .unwrap();
    assert!(serial(&default, q), "{default}");
    assert!(!serial(&default, r), "a dismissed issue is left out");
    assert!(
        default.contains("<issueDetail><![CDATA[Not found in last scan ("),
        "the state is the first line of the detail: {default}"
    );

    let all = aegis
        .scan_report(&id, "lab".into(), "burp-issues".into(), true)
        .await
        .unwrap();
    assert!(serial(&all, q) && serial(&all, r), "{all}");
    assert!(all.contains("<issueDetail><![CDATA[Dismissed by the tester "));
    // The HTML and XML reports list a dismissed issue, marked as such.
    let html = aegis
        .scan_report(&id, "lab".into(), "html".into(), false)
        .await
        .unwrap();
    assert!(html.contains("Dismissed by the tester"));
}

/// "Not found in last scan" needs every probe of the check at that place
/// answered: a re-test whose reflection probe got no answer leaves the issue
/// unmarked, while the checks that were fully answered still count.
#[tokio::test]
async fn an_unanswered_probe_leaves_an_issue_unmarked() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let which = Arc::new(Mutex::new("q"));
    let port = switchable_reflect_origin(which.clone()).await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    through(proxy, get(port, "/find?q=one")).await;
    completed(&aegis, &id, 1).await;
    let first = aegis.scan_active(&id, None, None, None).await.unwrap();
    let issue = first
        .findings
        .iter()
        .find(|f| f.kind == "reflected-input")
        .unwrap()
        .clone();

    *which.lock().unwrap() = "drop";
    let second = aegis.scan_active(&id, None, None, None).await.unwrap();
    assert!(second.failed >= 1, "{second:?}");
    assert!(second.answered >= 1, "{second:?}");
    let now = second.findings.iter().find(|f| f.id == issue.id).unwrap();
    assert!(
        now.retest_clean_at.is_none(),
        "an unanswered probe is not a clean re-test"
    );
}

/// An origin that answers slowly, so a scan is still running when it is
/// stopped.
async fn slow_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(150)).await;
                let body = "<html><body>ok</body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn stopping_an_active_scan_sends_nothing_more_and_says_it_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = slow_origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    // Four parameters: about two dozen probes at 150 ms each.
    through(proxy, get(port, "/p?a=1&b=2&c=3&d=4")).await;
    completed(&aegis, &id, 1).await;

    let scanner = aegis.clone();
    let scan_id = id.clone();
    let run = tokio::spawn(async move { scanner.scan_active(&scan_id, None, None, None).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    aegis.scan_cancel(&id);
    let report = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("the scan stops promptly")
        .unwrap()
        .unwrap();
    assert!(report.cancelled, "{report:?}");
    assert!(!report.truncated);
    assert!(report.answered < 20, "{report:?}");
    let sent = report.answered + report.failed;

    // Nothing more reaches the target after the scan said it stopped.
    let before = rows_len(&aegis, &id, HistoryQuery::default()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = rows_len(&aegis, &id, HistoryQuery::default()).await;
    assert_eq!(before, after);
    assert!(
        before <= 1 + sent as usize + 1,
        "{before} rows for {sent} probes"
    );

    // Cancelling with no scan running is harmless, and a new scan runs to the end.
    aegis.scan_cancel(&id);
    let full = aegis.scan_active(&id, None, None, None).await.unwrap();
    assert!(!full.cancelled);
}

#[tokio::test]
async fn a_paused_active_scan_sends_nothing_until_resumed_and_can_be_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = slow_origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    through(proxy, get(port, "/p?a=1&b=2")).await;
    completed(&aegis, &id, 1).await;

    // No scan running: nothing to pause, no progress.
    assert!(!aegis.scan_pause(&id, true));
    assert!(aegis.scan_progress(&id).is_none());

    let scanner = aegis.clone();
    let scan_id = id.clone();
    let run = tokio::spawn(async move { scanner.scan_active(&scan_id, None, None, None).await });
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(aegis.scan_pause(&id, true));
    // The probe in flight finishes; then nothing more is sent.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let held = rows_len(&aegis, &id, HistoryQuery::default()).await;
    let before = aegis
        .scan_progress(&id)
        .expect("a running scan has progress");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(rows_len(&aegis, &id, HistoryQuery::default()).await, held);
    assert!(!run.is_finished());
    // Progress is the engine's own count: paused, nothing more sent.
    let p = aegis.scan_progress(&id).unwrap();
    assert!(p.paused);
    assert_eq!((p.requests, p.request), (1, 1));
    assert_eq!(p.target, format!("GET http://lab.test:{port}/p?a=1&b=2"));
    assert!(p.sent >= 1);
    assert_eq!(p.sent, before.sent, "nothing is sent while paused");
    assert!(p.answered + p.failed + p.refused <= p.sent);

    // Resumed, it sends again and runs to the end.
    assert!(aegis.scan_pause(&id, false));
    let report = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("a resumed scan finishes")
        .unwrap()
        .unwrap();
    assert!(!report.cancelled, "{report:?}");
    assert!(rows_len(&aegis, &id, HistoryQuery::default()).await > held);
    assert!(!aegis.scan_pause(&id, true), "the finished scan is gone");
    assert!(aegis.scan_progress(&id).is_none(), "and so is its progress");

    // Stopped while paused, it ends at once.
    let scanner = aegis.clone();
    let scan_id = id.clone();
    let run = tokio::spawn(async move { scanner.scan_active(&scan_id, None, None, None).await });
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(aegis.scan_pause(&id, true));
    tokio::time::sleep(Duration::from_millis(300)).await;
    aegis.scan_cancel(&id);
    let report = tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .expect("a paused scan stops at once")
        .unwrap()
        .unwrap();
    assert!(report.cancelled, "{report:?}");
}

#[tokio::test]
async fn passive_scan_reports_the_issues_a_response_reveals() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = html_origin(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
          Server: nginx/1.25.3\r\nSet-Cookie: sid=abc; Path=/\r\n\
          Connection: close\r\n\r\n<html><body>hi</body></html>",
    )
    .await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let answer = through(proxy, get(port, "/page")).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    completed(&aegis, &id, 1).await;

    // Nothing recorded until a scan runs.
    assert!(aegis.scan_findings(&id).await.unwrap().is_empty());

    let found = aegis.scan_passive(&id, None).await.unwrap();
    let kinds: Vec<&str> = found.iter().map(|f| f.kind.as_str()).collect();
    assert!(kinds.contains(&"content-type-options-missing"), "{kinds:?}");
    assert!(kinds.contains(&"csp-missing"), "{kinds:?}");
    assert!(kinds.contains(&"clickjacking"), "{kinds:?}");
    assert!(kinds.contains(&"cookie-no-httponly"), "{kinds:?}");
    assert!(kinds.contains(&"version-disclosure"), "{kinds:?}");
    // The target is plain HTTP, so HTTPS-only checks stay quiet.
    assert!(!kinds.contains(&"hsts-missing"), "{kinds:?}");
    assert!(!kinds.contains(&"cookie-no-secure"), "{kinds:?}");

    // Every finding points at the exchange and carries the host and path.
    assert!(
        found
            .iter()
            .all(|f| f.exchange_id.is_some() && f.host == "lab.test")
    );

    // Scanning again does not pile up duplicates.
    let again = aegis.scan_passive(&id, None).await.unwrap();
    assert_eq!(again.len(), found.len());

    aegis.scan_clear(&id).await.unwrap();
    assert!(aegis.scan_findings(&id).await.unwrap().is_empty());
}

/// An origin whose root page links to `/next`, so a crawl following links
/// discovers a page the operator never browsed.
async fn linked_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let path = line.split(' ').nth(1).unwrap_or("");
                let body = if path == "/" || path.is_empty() {
                    "<html><body><a href=\"/next\">next</a> <a href=\"/next\">dup</a></body></html>"
                        .to_string()
                } else {
                    format!("<html><body>page {path}</body></html>")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn crawl_follows_links_and_records_new_pages_through_the_scope_gate() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = linked_origin().await;
    let project = aegis.create_project("lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    // Browse only the root page; the crawl must discover /next on its own.
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let answer = through(proxy, get(port, "/")).await;
    assert!(answer.contains("next"), "{answer}");
    completed(&aegis, &id, 1).await;

    let report = aegis.crawl_run(&id, Vec::new(), 50, 3).await.unwrap();
    // The root is re-fetched and /next is discovered and fetched.
    assert!(report.pages_fetched >= 2, "pages: {}", report.pages_fetched);
    assert!(report.links_found >= 1, "links: {}", report.links_found);

    // /next is now in history, marked as crawler traffic.
    let paths: Vec<String> = rows(&aegis, &id, HistoryQuery::default())
        .await
        .into_iter()
        .map(|r| r.path)
        .collect();
    assert!(paths.iter().any(|p| p == "/next"), "paths: {paths:?}");

    // A crawl cannot be steered out of scope: an off-scope seed is refused and
    // nothing out of scope is fetched.
    let before = rows(&aegis, &id, HistoryQuery::default()).await.len();
    let off = aegis
        .crawl_run(&id, vec!["http://evil.test/".to_string()], 10, 2)
        .await
        .unwrap();
    assert_eq!(off.pages_fetched, 0, "off-scope seed should be refused");
    let after = rows(&aegis, &id, HistoryQuery::default()).await.len();
    assert_eq!(before, after, "no out-of-scope page should be recorded");
}

/// A small site: its root links to a search page that reflects `q` without
/// escaping it, so only a crawl that follows the link reaches the weakness.
async fn linked_reflect_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let target = line.split(' ').nth(1).unwrap_or("");
                let body = if let Some(qs) = target.strip_prefix("/search?") {
                    let q = qs
                        .split('&')
                        .find_map(|p| p.strip_prefix("q="))
                        .unwrap_or("")
                        .replace("%22", "\"")
                        .replace("%27", "'")
                        .replace("%3C", "<")
                        .replace("%3E", ">");
                    format!("<html><body>You searched for {q}</body></html>")
                } else {
                    "<html><body><a href=\"/search?q=hello\">search</a></body></html>".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// "Scan this host": a crawl from the host's root, then an active scan of
/// exactly what the crawl recorded, finds a weakness nobody browsed to.
#[tokio::test(flavor = "multi_thread")]
async fn scanning_a_host_crawls_it_then_audits_what_the_crawl_found() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = linked_reflect_origin().await;
    let id = aegis.create_project("host-scan").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let mut settings = aegis.project_detail(&id).unwrap().settings;
    settings.rate_per_sec = 100.0;
    aegis.set_settings(&id, settings).unwrap();

    let crawl = aegis
        .crawl_run(&id, vec![format!("http://lab.test:{port}/")], 50, 3)
        .await
        .unwrap();
    assert_eq!(crawl.pages_fetched, 2, "{crawl:?}");
    assert_eq!(crawl.exchange_ids.len(), 2);
    // The ids are the crawl's own exchanges, in the order fetched.
    let all = rows(&aegis, &id, HistoryQuery::default()).await;
    let path_of = |ex: i64| all.iter().find(|r| r.id == ex).unwrap().path.clone();
    assert_eq!(path_of(crawl.exchange_ids[0]), "/");
    assert_eq!(path_of(crawl.exchange_ids[1]), "/search?q=hello");

    let active = aegis
        .scan_active(&id, Some(crawl.exchange_ids.clone()), None, None)
        .await
        .unwrap();
    assert_eq!(active.exchanges, 2);
    assert_eq!(active.refused, 0);
    let found = active
        .findings
        .iter()
        .find(|f| f.kind == "reflected-input" && f.path == "/search")
        .unwrap_or_else(|| panic!("{:?}", active.findings));
    assert_eq!(found.host, "lab.test");
    assert_eq!(found.exchange_id, Some(crawl.exchange_ids[1]));
}

/// A site whose root links to a page that answers only after a long wait,
/// so a crawl can be watched while it waits.
async fn slow_linked_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split(' ')
                    .nth(1)
                    .unwrap_or("");
                let body = if target == "/slow" {
                    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                    "<html><body>late</body></html>".to_string()
                } else {
                    "<html><body><a href=\"/slow\">slow</a></body></html>".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// A running crawl says how far it has got, can be stopped mid-fetch, and
/// leaves no progress behind once it ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_crawl_shows_its_progress_and_stops_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = slow_linked_origin().await;
    let id = aegis.create_project("crawl-progress").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    assert_eq!(aegis.crawl_progress(&id), None);

    let runner = aegis.clone();
    let crawl_id = id.clone();
    let crawl = tokio::spawn(async move {
        runner
            .crawl_run(&crawl_id, vec![format!("http://lab.test:{port}/")], 20, 3)
            .await
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let seen = loop {
        if let Some(p) = aegis.crawl_progress(&id)
            && p.pages_fetched == 1
            && p.current.ends_with("/slow")
        {
            break p;
        }
        assert!(std::time::Instant::now() < deadline, "no progress seen");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(seen.max_pages, 20);
    assert_eq!(seen.links_found, 1);
    assert_eq!(seen.failed, 0);
    assert_eq!(seen.current, format!("http://lab.test:{port}/slow"));

    aegis.crawl_cancel(&id);
    let report = tokio::time::timeout(std::time::Duration::from_secs(10), crawl)
        .await
        .expect("the crawl stopped")
        .unwrap()
        .unwrap();
    // The stop came while /slow waited 20 s: the crawl ended well before
    // that. The cut-off fetch is recorded like any other, as the history
    // shows it.
    assert!(report.pages_fetched <= 2, "{report:?}");
    assert_eq!(report.exchange_ids.len(), report.pages_fetched as usize);
    assert_eq!(aegis.crawl_progress(&id), None);
}

async fn session_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split(' ').nth(1).unwrap_or("");
                let resp = if path == "/login" && first_line.starts_with("GET ") {
                    let body = r#"<form><input type="hidden" name="csrf" value="csrf-77"></form>"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: pre=ready; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if path == "/login" && first_line.starts_with("POST ") {
                    if req.contains("csrf=csrf-77") && req.contains("pre=ready") {
                        let body = "logged in";
                        format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=fresh-99; Path=/; HttpOnly\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbadcsrf".to_owned()
                    }
                } else if path == "/secret" {
                    if req.contains("sid=fresh-99") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ngranted"
                            .to_owned()
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nexpired".to_owned()
                    }
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn session_rule_refreshes_expired_cookie_with_csrf_macro_and_retries() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = session_origin().await;
    let project = aegis.create_project("session-lab").unwrap();
    let id = project.id.clone();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    // Seed an expired/stale cookie.
    aegis
        .session_cookie_save(
            &id,
            SessionCookie {
                id: 0,
                domain: "lab.test".to_owned(),
                path: "/".to_owned(),
                name: "sid".to_owned(),
                value: "stale".to_owned(),
                secure: false,
                http_only: true,
                expires_at: None,
                updated_at: 0,
            },
        )
        .unwrap();

    let macros = aegis
        .session_macro_save(
            &id,
            SessionMacro {
                id: 0,
                name: "CSRF Login".to_owned(),
                steps: vec![
                    SessionMacroStep {
                        scheme: Scheme::Http,
                        host: "lab.test".to_owned(),
                        port,
                        protocol: RepeaterVersion::Http1,
                        request: format!("GET /login HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n"),
                        extractors: vec![MacroExtractor {
                            name: "csrf".to_owned(),
                            source: MacroExtractSource::InputField,
                            pattern: "csrf".to_owned(),
                        }],
                    },
                    SessionMacroStep {
                        scheme: Scheme::Http,
                        host: "lab.test".to_owned(),
                        port,
                        protocol: RepeaterVersion::Http1,
                        request: format!(
                            "POST /login HTTP/1.1\r\nHost: lab.test:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ncsrf={{{{macro.csrf}}}}"
                        ),
                        extractors: vec![],
                    },
                ],
            },
        )
        .unwrap();
    let macro_id = macros[0].id;

    aegis
        .session_rule_save(
            &id,
            SessionRule {
                id: 0,
                enabled: true,
                name: "Auto login".to_owned(),
                position: 0,
                host_pattern: "lab.test".to_owned(),
                apply_repeater: true,
                apply_scanner: true,
                apply_intruder: false,
                apply_crawler: false,
                use_cookie_jar: true,
                macro_id: Some(macro_id),
                refresh_before_send: false,
                validity: Some(SessionValidityCheck {
                    status_codes: vec![401],
                    redirect_contains: None,
                    body_contains: Some("expired".to_owned()),
                }),
            },
        )
        .unwrap();

    // Send /secret via Repeater: first try gets 401, triggers macro, gets fresh-99, retries -> 200 OK.
    let res = aegis
        .repeater_send(
            &id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: "secret".to_owned(),
                scheme: Scheme::Http,
                host: "lab.test".to_owned(),
                port,
                version: RepeaterVersion::Http1,
                request: format!("GET /secret HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n"),
                update_length: true,
                last_exchange: None,
            },
        )
        .await
        .unwrap();
    let resp = res.response.expect("response after refresh");
    assert_eq!(resp.status, 200);
    assert!(resp.text.ends_with("granted"), "{}", resp.text);

    // Cookie jar now holds fresh-99.
    let cookies = aegis.session_cookies(&id).unwrap();
    assert!(
        cookies
            .iter()
            .any(|c| c.name == "sid" && c.value == "fresh-99")
    );

    // Out-of-scope macro step is refused by scope.
    let bad_macros = aegis
        .session_macro_save(
            &id,
            SessionMacro {
                id: 0,
                name: "Out of scope".to_owned(),
                steps: vec![SessionMacroStep {
                    scheme: Scheme::Http,
                    host: "evil.test".to_owned(),
                    port,
                    protocol: RepeaterVersion::Http1,
                    request: "GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n".to_owned(),
                    extractors: vec![],
                }],
            },
        )
        .unwrap();
    let bad_id = bad_macros
        .iter()
        .find(|m| m.name == "Out of scope")
        .unwrap()
        .id;
    let report = aegis.session_macro_run(&id, bad_id).await.unwrap();
    assert!(!report.succeeded);
    assert!(report.steps[0].error.as_deref().unwrap().contains("scope"));

    // Invalid regex in extractor is rejected when saving a macro.
    let bad_re = aegis
        .session_macro_save(
            &id,
            SessionMacro {
                id: 0,
                name: "Bad regex".to_owned(),
                steps: vec![SessionMacroStep {
                    scheme: Scheme::Http,
                    host: "lab.test".to_owned(),
                    port,
                    protocol: RepeaterVersion::Http1,
                    request: format!("GET /login HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n"),
                    extractors: vec![MacroExtractor {
                        name: "tok".to_owned(),
                        source: MacroExtractSource::BodyRegex,
                        pattern: "(unclosed".to_owned(),
                    }],
                }],
            },
        )
        .unwrap_err();
    assert_eq!(bad_re.code, ErrorCode::InvalidInput);
}

#[tokio::test(flavor = "multi_thread")]
async fn session_failed_refresh_before_send_blocks_stale_request_and_enforces_limits() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let project = aegis.create_project("fail-closed").unwrap();
    let id = project.id.clone();
    let other = aegis.create_project("isolated").unwrap();
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    aegis.add_rule(&other.id, &lab("lab.test")).unwrap();

    // Seed a stale cookie in Project A only.
    aegis
        .session_cookie_save(
            &id,
            SessionCookie {
                id: 0,
                domain: "lab.test".to_owned(),
                path: "/".to_owned(),
                name: "sid".to_owned(),
                value: "stale-secret-value".to_owned(),
                secure: false,
                http_only: true,
                expires_at: None,
                updated_at: 0,
            },
        )
        .unwrap();

    // Macro whose step 1 tries to extract a nonexistent CSRF field, so it fails.
    let macros = aegis
        .session_macro_save(
            &id,
            SessionMacro {
                id: 0,
                name: "Broken refresh".to_owned(),
                steps: vec![
                    SessionMacroStep {
                        scheme: Scheme::Http,
                        host: "lab.test".to_owned(),
                        port: server.port,
                        protocol: RepeaterVersion::Http1,
                        request: format!(
                            "GET /login HTTP/1.1\r\nHost: lab.test:{}\r\n\r\n",
                            server.port
                        ),
                        extractors: vec![MacroExtractor {
                            name: "csrf".to_owned(),
                            source: MacroExtractSource::InputField,
                            pattern: "missing_csrf".to_owned(),
                        }],
                    },
                    SessionMacroStep {
                        scheme: Scheme::Http,
                        host: "lab.test".to_owned(),
                        port: server.port,
                        protocol: RepeaterVersion::Http1,
                        request: format!(
                            "POST /login HTTP/1.1\r\nHost: lab.test:{}\r\n\r\ncsrf={{{{macro.csrf}}}}",
                            server.port
                        ),
                        extractors: vec![],
                    },
                ],
            },
        )
        .unwrap();
    let broken_id = macros[0].id;

    // Require refresh-before-send.
    aegis
        .session_rule_save(
            &id,
            SessionRule {
                id: 0,
                enabled: true,
                name: "Require fresh".to_owned(),
                position: 0,
                host_pattern: "lab.test".to_owned(),
                apply_repeater: true,
                apply_scanner: false,
                apply_intruder: false,
                apply_crawler: false,
                use_cookie_jar: true,
                macro_id: Some(broken_id),
                refresh_before_send: true,
                validity: None,
            },
        )
        .unwrap();

    let before = server.requests().len();
    let err = aegis
        .repeater_send(
            &id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: "protected".to_owned(),
                scheme: Scheme::Http,
                host: "lab.test".to_owned(),
                port: server.port,
                version: RepeaterVersion::Http1,
                request: format!(
                    "GET /protected HTTP/1.1\r\nHost: lab.test:{}\r\n\r\n",
                    server.port
                ),
                update_length: true,
                last_exchange: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    // Step 1 ran (/login), step 2 did NOT run, and /protected was NEVER sent with stale credentials.
    let sent = server.requests();
    assert_eq!(sent.len(), before + 1);
    assert!(sent[before].starts_with("GET /login "));
    assert!(!sent.iter().any(|r| r.starts_with("GET /protected ")));

    // Project B must not receive Project A's cookies or rules.
    let other_before = server.requests().len();
    let res_b = aegis
        .repeater_send(
            &other.id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: "other".to_owned(),
                scheme: Scheme::Http,
                host: "lab.test".to_owned(),
                port: server.port,
                version: RepeaterVersion::Http1,
                request: format!(
                    "GET /isolated HTTP/1.1\r\nHost: lab.test:{}\r\n\r\n",
                    server.port
                ),
                update_length: true,
                last_exchange: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(res_b.response.unwrap().status, 200);
    let sent_b = &server.requests()[other_before..];
    assert_eq!(sent_b.len(), 1);
    assert!(!sent_b[0].contains("stale-secret-value"));

    // Session cookie/macro/extracted secret values never appear in Debug formatting.
    let dbg_cookies = format!("{:?}", aegis.session_cookies(&id).unwrap());
    assert!(!dbg_cookies.contains("stale-secret-value"));
    let dbg_macros = format!("{:?}", aegis.session_macros(&id).unwrap());
    assert!(!dbg_macros.contains("{{macro.csrf}}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn session_macro_run_supports_cancellation_and_validity_caps_retries() {
    // Slow server to test macro cancellation and always-401 server to test max retry cap.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let hits_srv = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let hits_srv = hits_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("").to_owned();
                hits_srv.lock().unwrap().push(first.clone());
                if first.contains("/slow") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                } else if first.contains("/always-401") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\n\r\nexpired")
                        .await;
                } else {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=r1; Path=/\r\nContent-Length: 2\r\n\r\nok",
                        )
                        .await;
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let id = aegis.create_project("cancel-retry").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let macros = aegis
        .session_macro_save(
            &id,
            SessionMacro {
                id: 0,
                name: "Slow".to_owned(),
                steps: vec![SessionMacroStep {
                    scheme: Scheme::Http,
                    host: "lab.test".to_owned(),
                    port,
                    protocol: RepeaterVersion::Http1,
                    request: format!("GET /slow HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n"),
                    extractors: vec![],
                }],
            },
        )
        .unwrap();
    let slow_id = macros[0].id;
    let aegis_clone = aegis.clone();
    let id_clone = id.clone();
    let handle =
        tokio::spawn(async move { aegis_clone.session_macro_run(&id_clone, slow_id).await });
    tokio::time::sleep(Duration::from_millis(80)).await;
    aegis.session_macro_cancel(&id);
    let report = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("macro run did not cancel promptly")
        .unwrap()
        .unwrap();
    assert!(!report.succeeded);

    // Fast refresh macro + rule matching always-401: must retry at most once (2 /always-401 hits).
    let fast_macros = aegis
        .session_macro_save(
            &id,
            SessionMacro {
                id: 0,
                name: "Fast".to_owned(),
                steps: vec![SessionMacroStep {
                    scheme: Scheme::Http,
                    host: "lab.test".to_owned(),
                    port,
                    protocol: RepeaterVersion::Http1,
                    request: format!("GET /ok HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n"),
                    extractors: vec![],
                }],
            },
        )
        .unwrap();
    let fast_id = fast_macros.iter().find(|m| m.name == "Fast").unwrap().id;
    aegis
        .session_rule_save(
            &id,
            SessionRule {
                id: 0,
                enabled: true,
                name: "Retry once".to_owned(),
                position: 0,
                host_pattern: "lab.test".to_owned(),
                apply_repeater: true,
                apply_scanner: false,
                apply_intruder: false,
                apply_crawler: false,
                use_cookie_jar: true,
                macro_id: Some(fast_id),
                refresh_before_send: false,
                validity: Some(SessionValidityCheck {
                    status_codes: vec![401],
                    redirect_contains: None,
                    body_contains: None,
                }),
            },
        )
        .unwrap();
    hits.lock().unwrap().clear();
    let res = aegis
        .repeater_send(
            &id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: "401".to_owned(),
                scheme: Scheme::Http,
                host: "lab.test".to_owned(),
                port,
                version: RepeaterVersion::Http1,
                request: format!("GET /always-401 HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n"),
                update_length: true,
                last_exchange: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(res.response.unwrap().status, 401);
    let recorded_hits = hits.lock().unwrap().clone();
    assert_eq!(
        recorded_hits
            .iter()
            .filter(|h| h.contains("/always-401"))
            .count(),
        2
    );
    assert_eq!(
        recorded_hits.iter().filter(|h| h.contains("/ok")).count(),
        1
    );
}

/// A login origin that counts logins. Each login sets a session cookie that
/// lives for `max_age` seconds; `/secret` answers 200 only with that cookie.
async fn counting_login_origin(logins: Arc<std::sync::atomic::AtomicUsize>, max_age: u32) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let logins = logins.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let resp = if first.starts_with("POST /login ") {
                    let n = logins.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    // Slow enough that concurrent requests arrive mid-login.
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=s{n}; Path=/; Max-Age={max_age}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                } else if first.starts_with("GET /secret ") && req.contains("sid=s") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ngranted"
                        .to_owned()
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nexpired"
                        .to_owned()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_before_send_logs_in_once_and_again_only_when_the_session_lapses() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let logins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = counting_login_origin(logins.clone(), 2).await;
    let id = aegis.create_project("refresh-once").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let mut settings = aegis.project_detail(&id).unwrap().settings;
    settings.rate_per_sec = 100.0;
    aegis.set_settings(&id, settings).unwrap();
    let macros = aegis
        .session_macro_save(
            &id,
            SessionMacro {
                id: 0,
                name: "Login".to_owned(),
                steps: vec![SessionMacroStep {
                    scheme: Scheme::Http,
                    host: "lab.test".to_owned(),
                    port,
                    protocol: RepeaterVersion::Http1,
                    request: format!(
                        "POST /login HTTP/1.1\r\nHost: lab.test:{port}\r\nContent-Length: 0\r\n\r\n"
                    ),
                    extractors: vec![],
                }],
            },
        )
        .unwrap();
    aegis
        .session_rule_save(
            &id,
            SessionRule {
                id: 0,
                enabled: true,
                name: "Login first".to_owned(),
                position: 0,
                host_pattern: "lab.test".to_owned(),
                apply_repeater: true,
                apply_scanner: false,
                apply_intruder: false,
                apply_crawler: false,
                use_cookie_jar: true,
                macro_id: Some(macros[0].id),
                refresh_before_send: true,
                validity: None,
            },
        )
        .unwrap();
    let tab = RepeaterTabView {
        id: 0,
        position: 0,
        title: "secret".to_owned(),
        scheme: Scheme::Http,
        host: "lab.test".to_owned(),
        port,
        version: RepeaterVersion::Http1,
        request: format!("GET /secret HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n"),
        update_length: true,
        last_exchange: None,
    };
    let send_all = |n: usize| {
        let tasks: Vec<_> = (0..n)
            .map(|_| {
                let (aegis, id, tab) = (aegis.clone(), id.clone(), tab.clone());
                tokio::spawn(async move { aegis.repeater_send(&id, tab).await.unwrap() })
            })
            .collect();
        async move {
            for t in tasks {
                let res = t.await.unwrap();
                let resp = res.response.expect("a response");
                assert_eq!(resp.status, 200, "{}", resp.text);
            }
        }
    };

    // Six requests at once: one login, the rest wait for it and reuse it.
    send_all(6).await;
    assert_eq!(logins.load(std::sync::atomic::Ordering::SeqCst), 1);
    // While the cookie lives, no further login.
    send_all(3).await;
    assert_eq!(logins.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Once it expires from the jar, the next requests log in once more.
    tokio::time::sleep(Duration::from_millis(2300)).await;
    send_all(4).await;
    assert_eq!(logins.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_validity_failures_share_one_login() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let logins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = counting_login_origin(logins.clone(), 2).await;
    let id = aegis.create_project("validity-once").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let mut settings = aegis.project_detail(&id).unwrap().settings;
    settings.rate_per_sec = 100.0;
    aegis.set_settings(&id, settings).unwrap();
    let macros = aegis
        .session_macro_save(
            &id,
            SessionMacro {
                id: 0,
                name: "Login".to_owned(),
                steps: vec![SessionMacroStep {
                    scheme: Scheme::Http,
                    host: "lab.test".to_owned(),
                    port,
                    protocol: RepeaterVersion::Http1,
                    request: format!(
                        "POST /login HTTP/1.1\r\nHost: lab.test:{port}\r\nContent-Length: 0\r\n\r\n"
                    ),
                    extractors: vec![],
                }],
            },
        )
        .unwrap();
    aegis
        .session_rule_save(
            &id,
            SessionRule {
                id: 0,
                enabled: true,
                name: "Login first".to_owned(),
                position: 0,
                host_pattern: "lab.test".to_owned(),
                apply_repeater: true,
                apply_scanner: false,
                apply_intruder: false,
                apply_crawler: false,
                use_cookie_jar: true,
                macro_id: Some(macros[0].id),
                refresh_before_send: false,
                validity: Some(SessionValidityCheck {
                    status_codes: vec![401],
                    redirect_contains: None,
                    body_contains: None,
                }),
            },
        )
        .unwrap();
    let tab = RepeaterTabView {
        id: 0,
        position: 0,
        title: "secret".to_owned(),
        scheme: Scheme::Http,
        host: "lab.test".to_owned(),
        port,
        version: RepeaterVersion::Http1,
        request: format!("GET /secret HTTP/1.1\r\nHost: lab.test:{port}\r\n\r\n"),
        update_length: true,
        last_exchange: None,
    };
    let send_all = |n: usize| {
        let tasks: Vec<_> = (0..n)
            .map(|_| {
                let (aegis, id, tab) = (aegis.clone(), id.clone(), tab.clone());
                tokio::spawn(async move { aegis.repeater_send(&id, tab).await.unwrap() })
            })
            .collect();
        async move {
            for t in tasks {
                let res = t.await.unwrap();
                let resp = res.response.expect("a response");
                assert_eq!(resp.status, 200, "{}", resp.text);
            }
        }
    };

    // Six requests at once, none logged in: each is refused, one login runs,
    // and every request is retried with it.
    send_all(6).await;
    assert_eq!(logins.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A WebSocket server: answers every handshake with 101, then echoes each
/// text message as "echo:<text>" and answers a close with a close.
async fn ws_echo_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;
                let mut reader = aegis_http::WsReader::new(
                    aegis_http::WsSide::Client,
                    aegis_http::Deflate::default(),
                    1 << 20,
                    1 << 20,
                );
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    for m in reader.feed(&buf[..n]) {
                        let (kind, payload) = match m.kind {
                            aegis_http::WsKind::Text => {
                                let mut p = b"echo:".to_vec();
                                p.extend_from_slice(&m.data);
                                (aegis_http::WsKind::Text, p)
                            }
                            aegis_http::WsKind::Close => (aegis_http::WsKind::Close, m.data),
                            _ => continue,
                        };
                        let _ = stream
                            .write_all(&aegis_http::encode_frame(kind, &payload, None))
                            .await;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_websocket_handshake_is_replayed_and_its_messages_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = ws_echo_origin().await;
    let id = aegis.create_project("ws-replay").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    // The handshake reaches history the way any request does; Repeater is
    // the shortest way to put one there.
    let handshake = format!(
        "GET /socket HTTP/1.1\r\nHost: lab.test:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let sent = aegis
        .repeater_send(
            &id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: "ws".to_owned(),
                scheme: Scheme::Http,
                host: "lab.test".to_owned(),
                port,
                version: RepeaterVersion::Http1,
                request: handshake,
                update_length: false,
                last_exchange: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(sent.response.unwrap().status, 101);

    let replay = aegis.ws_replay_open(&id, sent.exchange_id).await.unwrap();
    assert!(replay.open, "{replay:?}");
    assert_eq!(replay.status, Some(101));
    assert_eq!(replay.source_exchange, sent.exchange_id);
    assert_ne!(replay.exchange_id, sent.exchange_id);

    aegis
        .ws_replay_send(
            &id,
            replay.replay,
            WsReplayMessage {
                binary: false,
                data: "ping?".to_owned(),
            },
        )
        .await
        .unwrap();
    let bad = aegis
        .ws_replay_send(
            &id,
            replay.replay,
            WsReplayMessage {
                binary: true,
                data: "not base64!".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad.code, aegis_model::ErrorCode::InvalidInput);

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let page = loop {
        let page = aegis
            .ws_messages(&id, replay.exchange_id, None, 50)
            .await
            .unwrap();
        if page
            .messages
            .iter()
            .any(|m| m.text.as_deref() == Some("echo:ping?"))
        {
            break page;
        }
        assert!(std::time::Instant::now() < deadline, "{page:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(page.messages[0].from_client);
    assert_eq!(page.messages[0].text.as_deref(), Some("ping?"));

    let closed = aegis.ws_replay_close(&id, replay.replay).await.unwrap();
    assert!(!closed.open);
    assert_eq!(closed.ended.as_deref(), Some("closed by you"));
    let gone = aegis.ws_replay_status(&id, replay.replay).unwrap_err();
    assert_eq!(gone.code, aegis_model::ErrorCode::NotFound);

    // A replay belongs to its project.
    let other = aegis.create_project("other").unwrap().id;
    let again = aegis.ws_replay_open(&id, sent.exchange_id).await.unwrap();
    assert_eq!(
        aegis
            .ws_replay_status(&other, again.replay)
            .unwrap_err()
            .code,
        aegis_model::ErrorCode::NotFound
    );
    // At most four open at once per project.
    for _ in 0..3 {
        aegis.ws_replay_open(&id, sent.exchange_id).await.unwrap();
    }
    assert_eq!(
        aegis
            .ws_replay_open(&id, sent.exchange_id)
            .await
            .unwrap_err()
            .code,
        aegis_model::ErrorCode::LimitExceeded
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_replay_outside_scope_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let port = ws_echo_origin().await;
    let id = aegis.create_project("ws-scope").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let sent = aegis
        .repeater_send(
            &id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: "ws".to_owned(),
                scheme: Scheme::Http,
                host: "lab.test".to_owned(),
                port,
                version: RepeaterVersion::Http1,
                request: format!(
                    "GET /socket HTTP/1.1\r\nHost: lab.test:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                ),
                update_length: false,
                last_exchange: None,
            },
        )
        .await
        .unwrap();
    let rules = aegis.project_detail(&id).unwrap().rules;
    aegis.remove_rule(&id, rules[0].id).unwrap();
    let before = rows_len(&aegis, &id, HistoryQuery::default()).await;
    let refused = aegis
        .ws_replay_open(&id, sent.exchange_id)
        .await
        .unwrap_err();
    assert_eq!(refused.code, aegis_model::ErrorCode::OutOfScope);
    assert_eq!(rows_len(&aegis, &id, HistoryQuery::default()).await, before);
}

#[tokio::test(flavor = "multi_thread")]
async fn holding_websocket_messages_is_saved_with_the_project_apart_from_http() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let id = aegis.create_project("ws-hold").unwrap().id;
    assert!(!aegis.proxy_status(&id).unwrap().intercept_websockets);
    let status = aegis.intercept_set_websockets(&id, true).unwrap();
    assert!(status.intercept_websockets);
    assert!(!status.intercept_requests);
    // Changing HTTP interception keeps the WebSocket setting, and back.
    let status = aegis.intercept_set(&id, true, false).unwrap();
    assert!(status.intercept_websockets && status.intercept_requests);
    let status = aegis.intercept_set_websockets(&id, false).unwrap();
    assert!(!status.intercept_websockets && status.intercept_requests);
    drop(aegis);
    let reopened = engine(dir.path());
    let status = reopened.proxy_status(&id).unwrap();
    assert!(!status.intercept_websockets && status.intercept_requests);
}

/// HMAC-SHA256, as `aegis-oob` computes it.
fn hmac_hex(key: &str, message: &[u8]) -> String {
    use hmac::{KeyInit, Mac};
    let mut mac = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(message);
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A poll secret of the length Aegis and aegis-oob require.
const SECRET: &str = "s3cret-s3cret-s3cret-s3cret-s3cret";

/// A stand-in for an aegis-oob poll API (ADR-0037): the challenge-response
/// (`/challenge`, then `/interactions` with `x-aegis-auth`), one page of the
/// callbacks after `after` with the page's MAC on the first line. Counts
/// connections and keeps every request head it saw; the instance and the
/// held callbacks can be changed to act out a restart or a rollover.
#[derive(Default)]
struct FakeOob {
    instance: Mutex<String>,
    callbacks: Mutex<Vec<serde_json::Value>>,
    connections: std::sync::atomic::AtomicUsize,
    challenges: Mutex<Vec<(String, String)>>,
    heads: Mutex<Vec<String>>,
    /// When set, pages are signed with this key instead of the secret.
    page_key: Mutex<Option<String>>,
}

impl FakeOob {
    fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A callback received now.
    fn push(&self, id: u64, token: &str, protocol: &str, detail: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        self.push_at(id, token, protocol, detail, now + id);
    }

    fn push_at(&self, id: u64, token: &str, protocol: &str, detail: &str, at: u64) {
        self.callbacks.lock().unwrap().push(serde_json::json!({
            "id": id, "protocol": protocol, "at_unix_ms": at,
            "source": "198.51.100.7", "token": token, "detail": detail
        }));
    }

    fn page(&self, query: &str) -> String {
        let field = |name: &str| -> u64 {
            query
                .split('&')
                .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        let (after, limit) = (field("after"), field("limit").max(1));
        let held = self.callbacks.lock().unwrap().clone();
        let newer: Vec<_> = held
            .iter()
            .filter(|c| c["id"].as_u64().unwrap() > after)
            .cloned()
            .collect();
        // Like aegis-oob, a page also stops before 192 KiB of callbacks,
        // measured as sent.
        let mut bytes = 0;
        let page: Vec<_> = newer
            .iter()
            .take(limit as usize)
            .take_while(|c| {
                bytes += c.to_string().len() + 1;
                bytes <= 192 * 1024
            })
            .cloned()
            .collect();
        serde_json::json!({
            "instance": *self.instance.lock().unwrap(),
            "oldest": held.iter().map(|c| c["id"].as_u64().unwrap()).min().unwrap_or(0),
            "more": newer.len() > page.len(),
            "interactions": page,
        })
        .to_string()
    }

    fn reply(&self, secret: &str, head: &str) -> (&'static str, String) {
        let target = head.split_whitespace().nth(1).unwrap_or("").to_owned();
        if let Some(client) = target.strip_prefix("/challenge?client=") {
            let server = format!("{:032x}", self.challenges.lock().unwrap().len() + 1);
            self.challenges
                .lock()
                .unwrap()
                .push((server.clone(), client.to_owned()));
            let proof = hmac_hex(
                secret,
                format!("aegis-oob/1 server\n{client}\n{server}").as_bytes(),
            );
            return (
                "200 OK",
                serde_json::json!({"server": server, "proof": proof}).to_string(),
            );
        }
        let Some(query) = target.strip_prefix("/interactions?") else {
            return ("404 Not Found", String::new());
        };
        let auth = head.lines().find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("x-aegis-auth: ")
                .map(str::to_owned)
        });
        let Some((server, answer)) = auth.as_deref().and_then(|a| a.split_once(' ')) else {
            return ("401 Unauthorized", String::new());
        };
        let mut open = self.challenges.lock().unwrap();
        let Some(at) = open.iter().position(|(s, _)| s == server) else {
            return ("401 Unauthorized", String::new());
        };
        let (server, client) = open.remove(at);
        drop(open);
        let expected = hmac_hex(
            secret,
            format!("aegis-oob/1 client\n{client}\n{server}\n{target}").as_bytes(),
        );
        if answer != expected {
            return ("401 Unauthorized", String::new());
        }
        let body = self.page(query);
        let key = self
            .page_key
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| secret.to_owned());
        let mac = hmac_hex(
            &key,
            format!("aegis-oob/1 page\n{server}\n{body}").as_bytes(),
        );
        ("200 OK", format!("{mac}\n{body}"))
    }
}

async fn poll_api(secret: &'static str, oob: Arc<FakeOob>) -> u16 {
    *oob.instance.lock().unwrap() = "first".to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            oob.connections
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let oob = oob.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                oob.heads.lock().unwrap().push(head.clone());
                let (status, body) = oob.reply(secret, &head);
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn oob_input(
    enabled: bool,
    url: &str,
    domain: &str,
    secret: Option<&str>,
) -> aegis_model::OobSettingsInput {
    aegis_model::OobSettingsInput {
        enabled,
        poll_url: url.to_owned(),
        payload_domain: domain.to_owned(),
        secret: secret.map(str::to_owned),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_out_of_band_client_keeps_its_rules_hands_out_payloads_and_matches_callbacks() {
    use aegis_model::OobProtocol;
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let id = aegis.create_project("oob").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let input = oob_input;
    let poll_url = format!("http://callback.test:{port}");

    // Off by default, and nothing is handed out or polled while off.
    let start = aegis.oob_settings(&id).await.unwrap();
    assert!(!start.enabled && !start.secret_set && start.poll_url.is_empty());
    assert!(start.secret_problem.is_none());
    assert_eq!(
        aegis.oob_payload_new(&id, None).await.unwrap_err().code,
        ErrorCode::InvalidInput
    );

    // Rule 3: the poll address must not be a target.
    let refused = aegis
        .oob_settings_set(
            &id,
            input(false, &format!("http://lab.test:{port}"), "", None),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::OutOfScope);
    // The poll address is on this machine, so the secret never crosses a
    // network in clear (review F-7).
    assert_eq!(
        aegis
            .oob_settings_set(&id, input(false, "http://192.0.2.10:8899", "", None))
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    // Rule 4: not a public suffix, not in scope.
    for domain in ["co.uk", "lab.test", "127.0.0.1", "nodot"] {
        assert!(
            aegis
                .oob_settings_set(&id, input(false, &poll_url, domain, None))
                .await
                .is_err(),
            "{domain}"
        );
    }
    let mut wildcard = lab("oob.example.net");
    wildcard.host_kind = HostKind::Subdomains;
    aegis.add_rule(&id, &wildcard).unwrap();
    assert_eq!(
        aegis
            .oob_settings_set(&id, input(false, &poll_url, "oob.example.net", None))
            .await
            .unwrap_err()
            .code,
        ErrorCode::OutOfScope
    );
    // Turning on needs the secret, which must be printable text.
    assert!(
        aegis
            .oob_settings_set(&id, input(true, &poll_url, "cb.example.org", None))
            .await
            .is_err()
    );
    assert_eq!(
        aegis
            .oob_settings_set(
                &id,
                input(true, &poll_url, "cb.example.org", Some("a\r\nb"))
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    let on = aegis
        .oob_settings_set(
            &id,
            input(
                true,
                &format!("{poll_url}/"),
                "CB.Example.org.",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    assert!(on.enabled && on.secret_set);
    assert_eq!(on.poll_url, poll_url);
    assert_eq!(on.payload_domain, "cb.example.org");

    let payload = aegis
        .oob_payload_new(&id, Some("blind SSRF in /fetch".to_owned()))
        .await
        .unwrap();
    assert_eq!(payload.host, format!("{}.cb.example.org", payload.token));
    assert_eq!(payload.note.as_deref(), Some("blind SSRF in /fetch"));

    oob.push(1, &payload.token, "dns", &payload.host);
    oob.push(2, "zzzzzzzzzzzzzzzzzzzz", "http", "GET / HTTP/1.1");
    oob.push(3, &payload.token, "http", "GET /x HTTP/1.1");
    let first = aegis.oob_poll(&id).await.unwrap();
    // Only this project's callbacks are kept (review F-4); the other one is
    // counted, not stored.
    assert_eq!(first.added.len(), 2);
    assert_eq!(first.ignored, 1);
    assert!(first.warnings.is_empty(), "{:?}", first.warnings);
    // Newest first.
    assert_eq!(first.added[0].protocol, OobProtocol::Http);
    assert_eq!(first.added[1].protocol, OobProtocol::Dns);
    assert!(
        first
            .added
            .iter()
            .all(|a| a.payload.as_ref().unwrap().id == payload.id)
    );
    // The next poll asks only for newer callbacks.
    let again = aegis.oob_poll(&id).await.unwrap();
    assert!(again.added.is_empty() && again.ignored == 0);
    let stored = aegis.oob_interactions(&id, None, 50).await.unwrap();
    assert_eq!(stored.len(), 2);

    // E-17: the target put a label of its own in front of the payload host.
    // An aegis-oob from before 0.12.1 sends that as part of the token.
    let named = format!("www-data.{}", payload.host);
    oob.push(4, &format!("www-data.{}", payload.token), "dns", &named);
    let prefixed = aegis.oob_poll(&id).await.unwrap();
    assert_eq!((prefixed.added.len(), prefixed.ignored), (1, 0));
    assert_eq!(prefixed.added[0].detail, named);
    assert_eq!(prefixed.added[0].payload.as_ref().unwrap().id, payload.id);

    // A wrong secret is reported as such.
    aegis
        .oob_settings_set(
            &id,
            input(
                true,
                &poll_url,
                "cb.example.org",
                Some("wrong-secret-wrong-secret-wrong-xx"),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        aegis.oob_poll(&id).await.unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // An empty secret forgets it, and polling then says what is missing.
    let forgot = aegis
        .oob_settings_set(&id, input(false, &poll_url, "cb.example.org", Some("")))
        .await
        .unwrap();
    assert!(!forgot.secret_set);

    // Rule 3 again before each poll: once the poll host is in scope, nothing
    // is sent.
    aegis
        .oob_settings_set(&id, input(true, &poll_url, "cb.example.org", Some(SECRET)))
        .await
        .unwrap();
    let before = oob.connections();
    aegis.add_rule(&id, &lab("callback.test")).unwrap();
    assert_eq!(
        aegis.oob_poll(&id).await.unwrap_err().code,
        ErrorCode::OutOfScope
    );
    assert_eq!(oob.connections(), before);
}

/// Review F-7: deleting a project removes its callback server secret.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_project_removes_its_callback_secret_from_the_keyring() {
    use aegis_ca::Keyring;
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let egress = Egress::new(Arc::new(Loopback), RootCertStore::empty(), Vec::new()).unwrap();
    let aegis = Aegis::open_with(dir.path(), keyring.clone(), Ok(Arc::new(egress)));
    let id = aegis.create_project("f7").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(false, "http://127.0.0.1:8899", "", Some(SECRET)),
        )
        .await
        .unwrap();
    let key = format!("oob-{}", id.as_str());
    assert!(keyring.fetch(&key).await.is_ok());
    aegis.set_archived(&id, true).unwrap();
    aegis.delete_project(&id, "f7").unwrap();
    for _ in 0..50 {
        if keyring.fetch(&key).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the secret stayed in the keyring");
}

/// Re-review RR-2: the secret never crosses the connection. A program on
/// the poll port that is not the callback server (here an in-scope lab app
/// on this machine) gets one nonce request and nothing else, and the real
/// server never sees the secret either.
#[tokio::test(flavor = "multi_thread")]
async fn the_poll_secret_never_crosses_the_connection_even_to_the_wrong_program() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let lab_app = recording_origin(seen.clone()).await;
    let id = aegis.create_project("rr2").unwrap().id;
    aegis.add_rule(&id, &lab("juice.test")).unwrap();
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                &format!("http://127.0.0.1:{lab_app}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    assert!(aegis.oob_poll(&id).await.is_err());
    let lines = seen.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("GET /challenge?client="), "{lines:?}");

    // Against the real server: the secret is in no request either.
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let ok = aegis.create_project("rr2-ok").unwrap().id;
    aegis
        .oob_settings_set(
            &ok,
            oob_input(
                true,
                &format!("http://callback.test:{port}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    aegis.oob_poll(&ok).await.unwrap();
    let heads = oob.heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 2);
    assert!(heads.iter().all(|h| !h.contains("s3cret")), "{heads:?}");
}

/// A resolver whose answer for `rebind.test` moves off this machine after
/// its first lookup, as a rebinding DNS server would.
#[derive(Debug, Default)]
struct Rebinding(std::sync::atomic::AtomicUsize);

impl Resolver for Rebinding {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let first = host == "rebind.test"
                && self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            Ok(vec![
                if host == "remote.test" || (host == "rebind.test" && !first) {
                    IpAddr::from([10, 1, 2, 3])
                } else {
                    IpAddr::from([127, 0, 0, 1])
                },
            ])
        })
    }
}

/// Re-review RR-3: a poll name that resolves off this machine is refused
/// when it is saved (fifth amendment, check P-2) and, if its answer moves off
/// this machine later (rebinding), on the address that would be dialled.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_name_resolving_off_this_machine_is_refused_before_it_is_dialled() {
    let dir = tempfile::tempdir().unwrap();
    let egress = Egress::new(
        Arc::new(Rebinding::default()),
        RootCertStore::empty(),
        Vec::new(),
    )
    .unwrap();
    let aegis = Aegis::open_with(
        dir.path(),
        Arc::new(MemoryKeyring::default()),
        Ok(Arc::new(egress)),
    );
    let id = aegis.create_project("rr3").unwrap().id;
    let at_save = aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                "http://remote.test:8899",
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(at_save.code, ErrorCode::OutOfScope);
    assert!(
        at_save.message.contains("not on this machine"),
        "{}",
        at_save.message
    );

    // Loopback when saved, off this machine when polled.
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                "http://rebind.test:8899",
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    let refused = aegis.oob_poll(&id).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::OutOfScope);
    assert!(
        refused.message.contains("not on this machine"),
        "{}",
        refused.message
    );
}

/// Re-review RR-6: when the project keeps as many callbacks as it may, new
/// ones wait on the server (the poll position does not move past them), and
/// Clear callbacks makes room so they are read.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_project_skips_no_callbacks_and_clearing_makes_room() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let open = |keyring: Arc<MemoryKeyring>| {
        let egress = Egress::new(Arc::new(Loopback), RootCertStore::empty(), Vec::new()).unwrap();
        Aegis::open_with(dir.path(), keyring, Ok(Arc::new(egress)))
    };
    let aegis = open(keyring.clone());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let id = aegis.create_project("full").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                &format!("http://callback.test:{port}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    let payload = aegis.oob_payload_new(&id, None).await.unwrap();
    // Fill the project to its cap through the store, while the engine is
    // closed (one process per data folder).
    drop(aegis);
    {
        let store = aegis_store::Store::open(dir.path()).unwrap();
        let db = store.open_project(&id).unwrap();
        let batch: Vec<aegis_store::OobInteraction> = (0..10_000)
            .map(|n| aegis_store::OobInteraction {
                id: 0,
                instance: "elsewhere".to_owned(),
                server_id: n,
                protocol: aegis_store::OobProtocol::Dns,
                at: 0,
                source: "s".to_owned(),
                token: payload.token.clone(),
                detail: String::new(),
                payload_id: 0,
            })
            .collect();
        for round in 0..10 {
            let shifted: Vec<_> = batch
                .iter()
                .map(|i| aegis_store::OobInteraction {
                    server_id: i.server_id + round * 10_000,
                    ..i.clone()
                })
                .collect();
            db.add_oob_interactions("elsewhere", &shifted, 0).unwrap();
        }
    }
    let aegis = open(keyring);
    oob.push(1, &payload.token, "dns", &payload.host);
    oob.push(2, &payload.token, "http", "GET / HTTP/1.1");
    for _ in 0..2 {
        let full = aegis.oob_poll(&id).await.unwrap();
        assert!(full.added.is_empty());
        assert!(
            full.warnings.iter().any(|w| w.contains("Clear callbacks")),
            "{:?}",
            full.warnings
        );
    }
    assert_eq!(aegis.oob_clear(&id).await.unwrap(), 100_000);
    // Both are still read: none was skipped while the project was full.
    let after = aegis.oob_poll(&id).await.unwrap();
    assert_eq!(after.added.len(), 2, "{:?}", after.warnings);
}

/// Re-review RR-7: callbacks the server dropped before this project first
/// polled are reported too.
#[tokio::test(flavor = "multi_thread")]
async fn callbacks_dropped_before_the_first_poll_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let id = aegis.create_project("first").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                &format!("http://callback.test:{port}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    let payload = aegis.oob_payload_new(&id, None).await.unwrap();
    oob.push(6, &payload.token, "dns", &payload.host);
    let first = aegis.oob_poll(&id).await.unwrap();
    assert_eq!(first.added.len(), 1);
    assert!(
        first
            .warnings
            .iter()
            .any(|w| w.contains("dropped 5") && w.contains("first")),
        "{:?}",
        first.warnings
    );
}

/// Re-review check C-1: the client's own checks. A server that cannot prove
/// the secret gets nothing after the nonce request, and a page signed with
/// another key is not read.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_server_proof_or_a_wrongly_signed_page_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());

    // A server that knows another secret: its proof is well formed but wrong.
    let impostor = Arc::new(FakeOob::default());
    let port = poll_api("another-secret-another-secret-xx", impostor.clone()).await;
    let id = aegis.create_project("c1-proof").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                &format!("http://callback.test:{port}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    let refused = aegis.oob_poll(&id).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    assert_eq!(impostor.connections(), 1);
    assert!(impostor.heads.lock().unwrap()[0].starts_with("GET /challenge?client="));

    // A server whose pages are signed with another key: nothing is kept.
    let forger = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, forger.clone()).await;
    *forger.page_key.lock().unwrap() = Some("not-the-secret-not-the-secret-xx".to_owned());
    let id = aegis.create_project("c1-page").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                &format!("http://callback.test:{port}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    let payload = aegis.oob_payload_new(&id, None).await.unwrap();
    forger.push(1, &payload.token, "http", "GET / HTTP/1.1");
    let refused = aegis.oob_poll(&id).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    assert!(refused.message.contains("signature"), "{}", refused.message);
    assert!(
        aegis
            .oob_interactions(&id, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Review R1 as amended on 21 December 2026 (F-05): a poll address is
/// refused when an include rule covers its host on its port, whatever scheme
/// or path that rule is limited to; a rule with no port covers every port. A
/// rule for another port of the same host does not make the poll a target.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_host_covered_on_its_port_is_refused_whatever_scheme_or_path() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let poll_url = format!("http://callback.test:{port}");
    let refused = [
        lab("callback.test"),
        ScopeRuleInput {
            port: Some(port),
            ..lab("callback.test")
        },
        ScopeRuleInput {
            port: Some(port),
            scheme: Some(Scheme::Https),
            ..lab("callback.test")
        },
        ScopeRuleInput {
            port: Some(port),
            path_prefix: Some("/app/".to_owned()),
            ..lab("callback.test")
        },
    ];
    for (n, rule) in refused.iter().enumerate() {
        let id = aegis.create_project(&format!("r1-{n}")).unwrap().id;
        aegis.add_rule(&id, rule).unwrap();
        assert_eq!(
            aegis
                .oob_settings_set(
                    &id,
                    oob_input(true, &poll_url, "cb.example.org", Some(SECRET))
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::OutOfScope,
            "variant {n}"
        );
    }
    // Another port of the same host is not the poll's: saved and polled.
    let other = if port == 9999 { 9998 } else { 9999 };
    let id = aegis.create_project("r1-other-port").unwrap().id;
    aegis
        .add_rule(
            &id,
            &ScopeRuleInput {
                port: Some(other),
                ..lab("callback.test")
            },
        )
        .unwrap();
    aegis
        .oob_settings_set(
            &id,
            oob_input(true, &poll_url, "cb.example.org", Some(SECRET)),
        )
        .await
        .unwrap();
    aegis.oob_poll(&id).await.unwrap();
    assert!(oob.connections() > 0);

    // Added on the poll's port after the settings were saved: refused before
    // anything is sent.
    let before = oob.connections();
    let id = aegis.create_project("r1-late").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(true, &poll_url, "cb.example.org", Some(SECRET)),
        )
        .await
        .unwrap();
    let mut rule = lab("callback.test");
    rule.port = Some(port);
    aegis.add_rule(&id, &rule).unwrap();
    assert_eq!(
        aegis.oob_poll(&id).await.unwrap_err().code,
        ErrorCode::OutOfScope
    );
    assert_eq!(oob.connections(), before);
}

/// F-05, the owner's 0.11.0 setup: a lab on 127.0.0.1:8000 in scope and
/// aegis-oob's poll API on another port of 127.0.0.1. The address is taken
/// as aegis-oob prints it (host:port) or as a URL, and polling works; the lab's
/// own port, written either way or reached through a name, is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_lab_on_loopback_and_aegis_oob_on_another_loopback_port_work_together() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let lab_port = if port == 8000 { 8001 } else { 8000 };
    let id = aegis.create_project("owner-lab").unwrap().id;
    let mut lab_rule = lab("127.0.0.1");
    lab_rule.port = Some(lab_port);
    aegis.add_rule(&id, &lab_rule).unwrap();

    for written in [
        format!("127.0.0.1:{port}"),
        format!("http://127.0.0.1:{port}/"),
    ] {
        let saved = aegis
            .oob_settings_set(
                &id,
                oob_input(true, &written, "cb.example.org", Some(SECRET)),
            )
            .await
            .unwrap();
        assert_eq!(
            saved.poll_url,
            format!("http://127.0.0.1:{port}"),
            "{written}"
        );
        aegis.oob_poll(&id).await.unwrap();
    }
    assert!(oob.connections() > 0);

    // The lab's own port is a target in every form.
    for written in [
        format!("127.0.0.1:{lab_port}"),
        format!("http://127.0.0.1:{lab_port}"),
        format!("https://127.0.0.1:{lab_port}"),
    ] {
        assert_eq!(
            aegis
                .oob_settings_set(
                    &id,
                    oob_input(true, &written, "cb.example.org", Some(SECRET)),
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::OutOfScope,
            "{written}"
        );
    }
    // On the lab's port, every loopback address, localhost, and a name that
    // resolves to loopback are refused when saved (fifth amendment, checks
    // P-1 and P-2): nothing is sent.
    let before = oob.connections();
    for written in [
        format!("127.0.0.2:{lab_port}"),
        format!("[::1]:{lab_port}"),
        format!("localhost:{lab_port}"),
        format!("callback.test:{lab_port}"),
    ] {
        let refused = aegis
            .oob_settings_set(
                &id,
                oob_input(true, &written, "cb.example.org", Some(SECRET)),
            )
            .await
            .unwrap_err();
        assert_eq!(
            refused.code,
            ErrorCode::OutOfScope,
            "{written}: {}",
            refused.message
        );
    }
    assert_eq!(oob.connections(), before);
}

/// Review R2: a poll name that resolves into an in-scope range is refused on
/// the address actually dialled, with nothing sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_name_resolving_into_an_in_scope_range_is_refused_before_it_is_dialled() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let id = aegis.create_project("r2").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                &format!("http://callback.test:{port}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    let mut range = lab("127.0.0.0/24");
    range.host_kind = HostKind::Cidr;
    aegis.add_rule(&id, &range).unwrap();
    let refused = aegis.oob_poll(&id).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::OutOfScope);
    assert!(refused.message.contains("scope"), "{}", refused.message);
    assert_eq!(oob.connections(), 0);
    // Written as the address itself, it is refused when saved.
    assert_eq!(
        aegis
            .oob_settings_set(
                &id,
                oob_input(
                    true,
                    &format!("http://127.0.0.1:{port}"),
                    "cb.example.org",
                    Some(SECRET)
                ),
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::OutOfScope
    );
}

/// Review R3: a Subdomains rule limited to a port still covers every name
/// below the domain, so the domain cannot carry payloads.
#[tokio::test(flavor = "multi_thread")]
async fn a_payload_domain_under_a_port_limited_subdomains_rule_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let id = aegis.create_project("r3").unwrap().id;
    let mut rule = lab("example.org");
    rule.host_kind = HostKind::Subdomains;
    rule.port = Some(8443);
    aegis.add_rule(&id, &rule).unwrap();
    for domain in ["example.org", "cb.example.org"] {
        assert_eq!(
            aegis
                .oob_settings_set(&id, oob_input(false, "http://127.0.0.1:8899", domain, None))
                .await
                .unwrap_err()
                .code,
            ErrorCode::OutOfScope,
            "{domain}"
        );
    }
}

/// Review R4: a flood of large callbacks cannot wedge polling. The server
/// pages its answers and the client reads page after page, so a real
/// callback behind 40 large ones of 8 KiB is still stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_large_callbacks_does_not_stop_a_real_one_being_stored() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let id = aegis.create_project("r4").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                &format!("http://callback.test:{port}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    let payload = aegis.oob_payload_new(&id, None).await.unwrap();
    let junk = "A".repeat(8 * 1024);
    for n in 1..=40 {
        oob.push(n, "zzzzzzzzzzzzzzzzzzzz", "http", &junk);
    }
    oob.push(41, &payload.token, "http", "GET / HTTP/1.1");
    // 41 callbacks of 8 KiB are more than one answer may carry (256 KiB),
    // so they come in pages and the client reads on until the last.
    let pulled = aegis.oob_poll(&id).await.unwrap();
    assert_eq!(pulled.added.len(), 1);
    assert_eq!(pulled.ignored, 40);
    assert_eq!(
        aegis.oob_interactions(&id, None, 50).await.unwrap().len(),
        1
    );
}

/// Review F-3: a restarted server (new instance) or callbacks dropped before
/// they were read are told to the operator, and polling starts over.
#[tokio::test(flavor = "multi_thread")]
async fn callbacks_lost_to_a_restart_or_a_full_server_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let id = aegis.create_project("f3").unwrap().id;
    aegis
        .oob_settings_set(
            &id,
            oob_input(
                true,
                &format!("http://callback.test:{port}"),
                "cb.example.org",
                Some(SECRET),
            ),
        )
        .await
        .unwrap();
    let payload = aegis.oob_payload_new(&id, None).await.unwrap();
    for n in 1..=5 {
        oob.push(n, &payload.token, "dns", &payload.host);
    }
    assert_eq!(aegis.oob_poll(&id).await.unwrap().added.len(), 5);

    // The server restarts: ids begin again at 1.
    *oob.instance.lock().unwrap() = "second".to_owned();
    oob.callbacks.lock().unwrap().clear();
    oob.push(1, &payload.token, "http", "GET /after-restart HTTP/1.1");
    let after_restart = aegis.oob_poll(&id).await.unwrap();
    assert_eq!(after_restart.added.len(), 1);
    assert!(
        after_restart
            .warnings
            .iter()
            .any(|w| w.contains("started again")),
        "{:?}",
        after_restart.warnings
    );

    // The server dropped ids 2 to 9 before they were read.
    oob.callbacks.lock().unwrap().clear();
    oob.push(10, &payload.token, "dns", &payload.host);
    let gap = aegis.oob_poll(&id).await.unwrap();
    assert_eq!(gap.added.len(), 1);
    assert!(
        gap.warnings.iter().any(|w| w.contains('8')),
        "{:?}",
        gap.warnings
    );
    assert_eq!(
        aegis.oob_interactions(&id, None, 50).await.unwrap().len(),
        7
    );
}

/// Review F-4: two projects polling one server each keep only their own.
#[tokio::test(flavor = "multi_thread")]
async fn two_projects_on_one_callback_server_keep_only_their_own_callbacks() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api(SECRET, oob.clone()).await;
    let url = format!("http://callback.test:{port}");
    let a = aegis.create_project("a").unwrap().id;
    let b = aegis.create_project("b").unwrap().id;
    for id in [&a, &b] {
        aegis
            .oob_settings_set(id, oob_input(true, &url, "cb.example.org", Some(SECRET)))
            .await
            .unwrap();
    }
    let pa = aegis.oob_payload_new(&a, None).await.unwrap();
    let pb = aegis.oob_payload_new(&b, None).await.unwrap();
    oob.push(1, &pa.token, "http", "GET /a HTTP/1.1");
    oob.push(2, &pb.token, "http", "GET /b HTTP/1.1");
    let got_a = aegis.oob_poll(&a).await.unwrap();
    let got_b = aegis.oob_poll(&b).await.unwrap();
    assert_eq!((got_a.added.len(), got_a.ignored), (1, 1));
    assert_eq!((got_b.added.len(), got_b.ignored), (1, 1));
    assert_eq!(got_a.added[0].detail, "GET /a HTTP/1.1");
    assert_eq!(got_b.added[0].detail, "GET /b HTTP/1.1");
}

/// A target that answers 200 and keeps each request line it saw.
async fn recording_origin(seen: Arc<Mutex<Vec<String>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen.lock()
                    .unwrap()
                    .push(head.lines().next().unwrap_or("").to_owned());
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn an_active_scan_plants_collaborator_payloads_and_a_callback_becomes_a_finding() {
    use aegis_model::{OobSettingsInput, ScanConfidence};
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let target = recording_origin(seen.clone()).await;
    let oob = Arc::new(FakeOob::default());
    let poll = poll_api(SECRET, oob.clone()).await;
    let id = aegis.create_project("oob-scan").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let mut settings = aegis.project_detail(&id).unwrap().settings;
    settings.rate_per_sec = 100.0;
    aegis.set_settings(&id, settings).unwrap();

    let base = aegis
        .repeater_send(
            &id,
            RepeaterTabView {
                id: 0,
                position: 0,
                title: "fetch".to_owned(),
                scheme: Scheme::Http,
                host: "lab.test".to_owned(),
                port: target,
                version: RepeaterVersion::Http1,
                request: format!("GET /fetch?url=x HTTP/1.1\r\nHost: lab.test:{target}\r\n\r\n"),
                update_length: true,
                last_exchange: None,
            },
        )
        .await
        .unwrap();

    // Off: a scan plants nothing.
    let off = aegis
        .scan_active(&id, Some(vec![base.exchange_id]), None, None)
        .await
        .unwrap();
    assert_eq!(off.oob_planted, 0);
    // The scan setup says so, with the engine's reason.
    let state = aegis.scan_oob_state(&id);
    assert!(!state.on);
    assert_eq!(state.payload_domain, None);
    assert!(
        state
            .reason
            .as_deref()
            .unwrap()
            .contains("off for this project"),
        "{state:?}"
    );

    aegis
        .oob_settings_set(
            &id,
            OobSettingsInput {
                enabled: true,
                poll_url: format!("http://callback.test:{poll}"),
                payload_domain: "cb.example.org".to_owned(),
                secret: Some(SECRET.to_owned()),
            },
        )
        .await
        .unwrap();
    let state = aegis.scan_oob_state(&id);
    assert!(state.on, "{state:?}");
    assert_eq!(state.payload_domain.as_deref(), Some("cb.example.org"));
    assert_eq!(state.reason, None);
    seen.lock().unwrap().clear();
    let on = aegis
        .scan_active(&id, Some(vec![base.exchange_id]), None, None)
        .await
        .unwrap();
    // One parameter, two out-of-band checks.
    assert_eq!(on.oob_planted, 2);
    let lines = seen.lock().unwrap().clone();
    let line_with = |needle: &str| -> String {
        lines
            .iter()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("{lines:?}"))
            .clone()
    };
    let ssrf_line = line_with("url=http%3A%2F%2F");
    let end = ssrf_line.find(".cb.example.org").unwrap();
    let ssrf = ssrf_line[end - 20..end].to_owned();
    // The command payload never carries its host literally: a shell joins
    // the token's two halves (re-review RR-4).
    let cmdi_line = line_with("url=%24%28nslookup%20");
    let rest = cmdi_line.split("nslookup%20").nth(1).unwrap();
    let (front, rest) = rest.split_once("%24%28echo%20").unwrap();
    let back = rest.split("%29").next().unwrap();
    let cmdi = format!("{front}{back}");
    assert_eq!(cmdi.len(), 20);
    assert!(!cmdi_line.contains(&cmdi));
    assert_ne!(ssrf, cmdi);

    // A DNS lookup alone for the SSRF host is only Tentative: a filter that
    // resolves names it sees can make one.
    oob.push(1, &ssrf, "dns", "lookup");
    aegis.oob_poll(&id).await.unwrap();
    let findings = aegis.scan_findings(&id).await.unwrap();
    let finding = findings.iter().find(|f| f.kind == "ssrf-oob").unwrap();
    assert_eq!(finding.confidence, ScanConfidence::Tentative);
    assert!(
        finding.detail.contains("Only a DNS lookup"),
        "{}",
        finding.detail
    );

    // A request to the host is Certain, and a later lookup does not lower it.
    oob.push(2, &ssrf, "http", "GET / HTTP/1.1\r\nX: \u{202e}gnp.exe");
    oob.push(3, &ssrf, "dns", "lookup");
    let pulled = aegis.oob_poll(&id).await.unwrap();
    assert_eq!(pulled.added.len(), 2);
    let findings = aegis.scan_findings(&id).await.unwrap();
    let finding = findings.iter().find(|f| f.kind == "ssrf-oob").unwrap();
    assert_eq!(finding.confidence, ScanConfidence::Certain);
    // Hidden characters in what the callback carried are shown as escapes
    // (re-review RR-5).
    let evidence = finding.evidence.as_deref().unwrap();
    assert!(evidence.contains("\\u{202E}gnp.exe"), "{evidence}");
    assert!(!evidence.contains('\u{202e}'));
    assert_eq!(finding.host, "lab.test");
    assert_eq!(finding.exchange_id, Some(base.exchange_id));
    assert!(finding.detail.contains("`url`"), "{}", finding.detail);
    assert!(!findings.iter().any(|f| f.kind == "command-injection-oob"));

    // The joined name, which only a shell makes, is Firm command injection.
    oob.push(4, &cmdi, "dns", "lookup");
    aegis.oob_poll(&id).await.unwrap();
    let findings = aegis.scan_findings(&id).await.unwrap();
    let cmd = findings
        .iter()
        .find(|f| f.kind == "command-injection-oob")
        .unwrap();
    assert_eq!(cmd.confidence, ScanConfidence::Firm);
}

/// ADR-0041: a project exported to an encrypted archive comes back as a new
/// project with its data; a wrong passphrase or a damaged file creates
/// nothing. Rule 6 (review A-1): what would change where traffic goes or what
/// it carries comes back turned off, and the import lists it.
#[tokio::test(flavor = "multi_thread")]
async fn a_project_round_trips_through_an_encrypted_archive_and_bad_ones_fail_closed() {
    use aegis_ca::Zeroizing;
    use aegis_model::{
        UpstreamCredentialChange, UpstreamHostMatch, UpstreamKind, UpstreamProxyInput,
        UpstreamRuleInput,
    };
    let dir = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let id = aegis.create_project("acme").unwrap().id;
    aegis.add_rule(&id, &lab("app.acme.test")).unwrap();
    aegis
        .match_rules_set(
            &id,
            vec![match_rule(
                MatchTarget::RequestHead,
                false,
                "",
                "X-Added: 1",
            )],
        )
        .unwrap();
    let upstream = aegis
        .save_upstream_proxy(
            &id,
            None,
            UpstreamProxyInput {
                name: "jump host".to_owned(),
                kind: UpstreamKind::Socks5,
                host: "192.0.2.7".to_owned(),
                port: 1080,
                allow_cleartext_credentials: false,
            },
            UpstreamCredentialChange::Set {
                user: "alice".to_owned(),
                password: "s3cret".to_owned(),
            },
        )
        .await
        .unwrap();
    aegis
        .set_upstream_rules(
            &id,
            vec![UpstreamRuleInput {
                host_match: UpstreamHostMatch::Any,
                host: String::new(),
                port: None,
                upstream: Some(upstream.id),
                enabled: true,
            }],
        )
        .unwrap();
    let pass = || Zeroizing::new("correct horse battery".to_owned());
    let file = out.path().join("acme.aegis-project");

    assert_eq!(
        aegis
            .project_export(&id, file.clone(), Zeroizing::new("short".to_owned()))
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    aegis
        .project_export(&id, file.clone(), pass())
        .await
        .unwrap();
    let bytes = std::fs::read(&file).unwrap();
    assert!(bytes.starts_with(b"AEGISAR1"));
    // Sealed: the scope rule's host is not readable in the file.
    assert!(!bytes.windows(13).any(|w| w == b"app.acme.test"));
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Nothing but the archive is left beside it.
    assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 1);

    let before = aegis.projects().unwrap().len();
    let wrong = aegis
        .project_import(
            file.clone(),
            Zeroizing::new("wrong horse battery".to_owned()),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong.code, ErrorCode::InvalidInput);
    assert!(wrong.message.contains("passphrase"), "{}", wrong.message);
    let mut damaged = bytes.clone();
    let at = damaged.len() - 30;
    damaged[at] ^= 0x40;
    let damaged_file = out.path().join("damaged.aegis-project");
    std::fs::write(&damaged_file, &damaged).unwrap();
    assert!(aegis.project_import(damaged_file, pass()).await.is_err());
    assert_eq!(aegis.projects().unwrap().len(), before);

    let imported = aegis.project_import(file, pass()).await.unwrap();
    let new_id = imported.project.id.clone();
    assert_ne!(new_id, id);
    assert_eq!(imported.project.name, "acme (2)");
    let detail = aegis.project_detail(&new_id).unwrap();
    assert_eq!(detail.rules.len(), 1);
    assert_eq!(detail.rules[0].rule.host, "app.acme.test");
    assert_eq!(aegis.projects().unwrap().len(), before + 1);

    // Scope arrives as it was; the rest arrives off, and the import says so.
    assert_eq!(imported.scope, detail.rules);
    assert_eq!(imported.match_rules.len(), 1);
    assert!(!imported.match_rules[0].enabled);
    assert_eq!(aegis.match_rules(&new_id).unwrap(), imported.match_rules);
    let settings = aegis.upstream_settings(&new_id).unwrap();
    assert_eq!(imported.upstream, settings);
    assert_eq!(settings.proxies[0].proxy.host, "192.0.2.7");
    assert!(!settings.proxies[0].has_credentials);
    assert!(!settings.rules[0].enabled);
    assert!(imported.session_rules.is_empty());
    assert_eq!(imported.collaborator, None);
    // The exporting project keeps its own settings on.
    assert!(aegis.match_rules(&id).unwrap()[0].enabled);
    assert!(aegis.upstream_settings(&id).unwrap().rules[0].enabled);
}

/// Item 6: a proxy port already taken by another program is refused with a
/// sentence that says what to do, the project's proxy stays off, and a free
/// port then works.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_port_already_taken_is_named_and_another_one_works() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let id = aegis.create_project("busy").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = taken.local_addr().unwrap().port();

    let refused = aegis.proxy_start(&id, port).await.unwrap_err();
    assert_eq!(refused.code, aegis_model::ErrorCode::InvalidInput);
    assert!(
        refused
            .message
            .contains(&format!("port {port} is already used by another program")),
        "{}",
        refused.message
    );
    assert!(!refused.message.contains("os error"), "{}", refused.message);
    assert!(!aegis.proxy_status(&id).unwrap().running);

    let status = aegis.proxy_start(&id, 0).await.unwrap();
    assert!(status.running);
    drop(taken);
}

/// Item 6: the Site Map is built from what the proxy really recorded: one
/// entry per method and path, queries counted, the newest status kept.
#[tokio::test(flavor = "multi_thread")]
async fn the_site_map_is_built_from_captured_traffic() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let id = aegis.create_project("map").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let proxy: SocketAddr = aegis
        .proxy_start(&id, 0)
        .await
        .unwrap()
        .address
        .unwrap()
        .parse()
        .unwrap();
    for path in ["/a", "/a?x=1", "/a?x=2", "/b"] {
        let answer = through(proxy, get(server.port, path)).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
    let rows = completed(&aegis, &id, 4).await;
    let newest_a = rows
        .iter()
        .filter(|r| r.path.starts_with("/a"))
        .map(|r| r.id)
        .max()
        .unwrap();

    let map = aegis.site_map(&id).unwrap();
    assert!(!map.truncated);
    let a = map
        .entries
        .iter()
        .find(|e| e.path == "/a")
        .expect("no entry for /a");
    assert_eq!((a.host.as_str(), a.port), ("lab.test", server.port));
    assert_eq!(a.method, "GET");
    assert_eq!(a.count, 3);
    assert_eq!(a.with_query, 2);
    assert_eq!(a.latest_id, newest_a);
    assert_eq!(a.latest_status, Some(200));
    assert!(a.in_scope);
    let b = map.entries.iter().find(|e| e.path == "/b").unwrap();
    assert_eq!((b.count, b.with_query), (1, 0));
    assert_eq!(map.entries.len(), 2, "{:?}", map.entries);
}

/// Item 6 and F-15: HTTP history lists proxied traffic, Logger lists every
/// source; each page's total counts exactly what that view lists.
#[tokio::test(flavor = "multi_thread")]
async fn history_counts_proxied_traffic_and_logger_counts_every_tool() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let server = origin().await;
    let id = aegis.create_project("logger").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let proxy: SocketAddr = aegis
        .proxy_start(&id, 0)
        .await
        .unwrap()
        .address
        .unwrap()
        .parse()
        .unwrap();
    for path in ["/one", "/two"] {
        through(proxy, get(server.port, path)).await;
    }
    let rows = completed(&aegis, &id, 2).await;
    let tab = aegis.repeater_from_exchange(&id, rows[0].id).unwrap();
    let sent = aegis.repeater_send(&id, tab).await.unwrap();
    assert_eq!(sent.response.unwrap().status, 200);

    let proxied = aegis
        .history(
            &id,
            HistoryQuery {
                source: Some(aegis_model::HistorySource::Proxy),
                ..HistoryQuery::default()
            },
            None,
            100,
        )
        .unwrap();
    assert_eq!(proxied.rows.len(), 2);
    assert_eq!(proxied.total, Some(2));
    let everything = aegis
        .history(&id, HistoryQuery::default(), None, 100)
        .unwrap();
    assert_eq!(everything.rows.len(), 3);
    assert_eq!(everything.total, Some(3));
    assert!(
        everything
            .rows
            .iter()
            .any(|r| r.source == aegis_model::HistorySource::Repeater)
    );
    // A later page carries no total of its own.
    let first = aegis
        .history(&id, HistoryQuery::default(), None, 2)
        .unwrap();
    assert_eq!(first.total, Some(3));
    let cursor = first.next.expect("a second page");
    let second = aegis
        .history(&id, HistoryQuery::default(), Some(cursor), 2)
        .unwrap();
    assert_eq!(second.total, None);
    assert_eq!(second.rows.len(), 1);
}

/// A SOCKS5 proxy on loopback that requires `user` and `password` and relays
/// to the address it is asked for. Returns its port and the targets it saw.
async fn socks5_upstream(
    user: &'static str,
    password: &'static str,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let record = record.clone();
            tokio::spawn(async move {
                let mut head = [0_u8; 2];
                client.read_exact(&mut head).await.unwrap();
                let mut methods = vec![0_u8; usize::from(head[1])];
                client.read_exact(&mut methods).await.unwrap();
                if !methods.contains(&2) {
                    client.write_all(&[5, 0xFF]).await.unwrap();
                    return;
                }
                client.write_all(&[5, 2]).await.unwrap();
                let mut ver_len = [0_u8; 2];
                client.read_exact(&mut ver_len).await.unwrap();
                let mut u = vec![0_u8; usize::from(ver_len[1])];
                client.read_exact(&mut u).await.unwrap();
                let mut plen = [0_u8; 1];
                client.read_exact(&mut plen).await.unwrap();
                let mut p = vec![0_u8; usize::from(plen[0])];
                client.read_exact(&mut p).await.unwrap();
                let good = u == user.as_bytes() && p == password.as_bytes();
                client.write_all(&[1, u8::from(!good)]).await.unwrap();
                if !good {
                    return;
                }
                let mut request = [0_u8; 10];
                client.read_exact(&mut request).await.unwrap();
                let target = SocketAddr::from((
                    [request[4], request[5], request[6], request[7]],
                    u16::from_be_bytes([request[8], request[9]]),
                ));
                record.lock().unwrap().push(target.to_string());
                let mut upstream = TcpStream::connect(target).await.unwrap();
                client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (port, seen)
}

/// ADR-0044 through the engine: settings saved with the password in the
/// keyring only, rules applied to Repeater, the upstream recorded in
/// history, and a change taking effect for the next send.
#[tokio::test]
async fn repeater_goes_through_the_projects_upstream_proxy() {
    use aegis_model::{
        UpstreamCredentialChange, UpstreamHostMatch, UpstreamKind, UpstreamProxyInput,
        UpstreamRuleInput,
    };

    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let egress = Egress::new(Arc::new(Loopback), RootCertStore::empty(), Vec::new()).unwrap();
    let aegis = Aegis::open_with(dir.path(), keyring.clone(), Ok(Arc::new(egress)));
    let server = origin().await;
    let (proxy_port, seen) = socks5_upstream("alice", "s3cret").await;
    let id = aegis.create_project("upstream").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();

    let proxy = UpstreamProxyInput {
        name: "jump host".to_owned(),
        kind: UpstreamKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: proxy_port,
        allow_cleartext_credentials: false,
    };
    let saved = aegis
        .save_upstream_proxy(
            &id,
            None,
            proxy.clone(),
            UpstreamCredentialChange::Set {
                user: "alice".to_owned(),
                password: "s3cret".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(saved.has_credentials);
    let every_host = vec![UpstreamRuleInput {
        host_match: UpstreamHostMatch::Any,
        host: String::new(),
        port: None,
        upstream: Some(saved.id),
        enabled: true,
    }];
    aegis.set_upstream_rules(&id, every_host).unwrap();

    // Nothing of the password is in the project database.
    let database = std::fs::read(
        dir.path()
            .join("projects")
            .join(id.as_str())
            .join("project.db"),
    )
    .unwrap();
    assert!(!database.windows(6).any(|w| w == b"s3cret"));

    let tab = RepeaterTabView {
        id: 0,
        position: 0,
        title: "via".to_owned(),
        scheme: Scheme::Http,
        host: "lab.test".to_owned(),
        port: server.port,
        version: RepeaterVersion::Http1,
        request: format!(
            "GET /via HTTP/1.1\r\nHost: lab.test:{}\r\n\r\n",
            server.port
        ),
        update_length: true,
        last_exchange: None,
    };
    let result = aegis.repeater_send(&id, tab.clone()).await.unwrap();
    assert_eq!(result.response.unwrap().status, 200);
    assert_eq!(
        seen.lock().unwrap().clone(),
        vec![format!("127.0.0.1:{}", server.port)]
    );
    let row = aegis.exchange(&id, result.exchange_id).unwrap().row;
    assert_eq!(row.upstream.as_deref(), Some("jump host"));

    // A proxy a rule uses cannot be deleted.
    let refused = aegis
        .delete_upstream_proxy(&id, saved.id)
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidInput);

    // A direct rule first: the next send goes direct, at once.
    let mut rules = vec![UpstreamRuleInput {
        host_match: UpstreamHostMatch::Exact,
        host: "lab.test".to_owned(),
        port: None,
        upstream: None,
        enabled: true,
    }];
    rules.extend(aegis.upstream_settings(&id).unwrap().rules);
    aegis.set_upstream_rules(&id, rules).unwrap();
    let direct = aegis.repeater_send(&id, tab.clone()).await.unwrap();
    assert_eq!(
        aegis
            .exchange(&id, direct.exchange_id)
            .unwrap()
            .row
            .upstream,
        None
    );
    assert_eq!(seen.lock().unwrap().len(), 1);

    // A wrong password is refused by the upstream and said plainly.
    aegis
        .set_upstream_rules(
            &id,
            aegis.upstream_settings(&id).unwrap().rules[1..].to_vec(),
        )
        .unwrap();
    aegis
        .save_upstream_proxy(
            &id,
            Some(saved.id),
            proxy.clone(),
            UpstreamCredentialChange::Set {
                user: "alice".to_owned(),
                password: "wrong".to_owned(),
            },
        )
        .await
        .unwrap();
    let wrong = aegis.repeater_send(&id, tab.clone()).await.unwrap();
    let error = aegis
        .exchange(&id, wrong.exchange_id)
        .unwrap()
        .row
        .error
        .unwrap();
    assert!(
        error.contains("refused the user name and password"),
        "{error}"
    );

    // Clearing the password leaves an upstream that asks for one.
    aegis
        .save_upstream_proxy(&id, Some(saved.id), proxy, UpstreamCredentialChange::Clear)
        .await
        .unwrap();
    assert!(!aegis.upstream_settings(&id).unwrap().proxies[0].has_credentials);
    let none = aegis.repeater_send(&id, tab).await.unwrap();
    let error = aegis
        .exchange(&id, none.exchange_id)
        .unwrap()
        .row
        .error
        .unwrap();
    assert!(
        error.contains("asks for a user name and password"),
        "{error}"
    );
}

/// An HTTP/1.1 server that answers every request at once with a page that
/// echoes the query, and records when each request arrived.
async fn timed_origin() -> (u16, Arc<Mutex<Vec<std::time::Instant>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let times = Arc::new(Mutex::new(Vec::new()));
    let record = times.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let record = record.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                while !data.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                }
                record.lock().unwrap().push(std::time::Instant::now());
                let line = String::from_utf8_lossy(&data);
                let target = line.split(' ').nth(1).unwrap_or("/").to_owned();
                let body = format!("<html><body>{target}</body></html>");
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    (port, times)
}

/// The smallest gap between consecutive arrivals.
fn smallest_gap(times: &[std::time::Instant]) -> Duration {
    let mut sorted = times.to_vec();
    sorted.sort();
    sorted
        .windows(2)
        .map(|w| w[1] - w[0])
        .min()
        .unwrap_or(Duration::MAX)
}

/// The project's per-host rate holds for every request Aegis sends itself
/// (Intruder, the active scanner), and not for the operator's browser
/// through the proxy.
#[tokio::test]
async fn intruder_and_the_active_scanner_keep_to_the_projects_rate() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let (port, times) = timed_origin().await;
    let id = aegis.create_project("paced").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let rate = 10.0;
    aegis
        .set_settings(
            &id,
            aegis_model::ProjectSettings {
                rate_per_sec: rate,
                max_redirects: 5,
                timeout_secs: 120,
            },
        )
        .unwrap();
    // Arrival times jitter by the connection set-up; the limiter spaces
    // starts by exactly 100 ms.
    let floor = Duration::from_millis(80);

    // Browser traffic through the proxy is not throttled.
    let status = aegis.proxy_start(&id, 0).await.unwrap();
    let proxy: SocketAddr = status.address.unwrap().parse().unwrap();
    let started = std::time::Instant::now();
    for i in 0..5 {
        let answer = through(proxy, get(port, &format!("/page?q=v{i}"))).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "browser traffic was throttled: {:?}",
        started.elapsed()
    );
    let history = completed(&aegis, &id, 5).await;
    aegis.proxy_stop(&id).await.unwrap();

    // Intruder: eight payloads, spaced at the rate.
    times.lock().unwrap().clear();
    let cfg = IntruderConfig {
        scheme: Scheme::Http,
        host: "lab.test".to_string(),
        port,
        http2: false,
        template: "GET /find?q=\u{a7}term\u{a7} HTTP/1.1\r\nHost: lab.test\r\n\r\n".to_string(),
        attack: IntruderAttack::Sniper,
        sets: vec![aegis_model::PayloadSet {
            source: aegis_model::PayloadSource::List {
                items: (0..8).map(|i| format!("p{i}")).collect(),
            },
            rules: Vec::new(),
            url_encode: false,
        }],
        grep: IntruderGrep {
            matches: Vec::new(),
            match_case: false,
            extracts: Vec::new(),
            reflected: false,
        },
        update_length: true,
    };
    let report = aegis.intruder_run(&id, cfg).await.unwrap();
    assert_eq!(report.rows.len(), 8);
    assert!(
        report.rows.iter().all(|r| r.status == Some(200)),
        "{report:?}"
    );
    let intruder = times.lock().unwrap().clone();
    assert_eq!(intruder.len(), 8);
    assert!(
        smallest_gap(&intruder) >= floor,
        "{:?}",
        smallest_gap(&intruder)
    );

    // The active scanner on one recorded request: every probe spaced too.
    times.lock().unwrap().clear();
    let scanned = aegis
        .scan_active(&id, Some(vec![history[0].id]), None, None)
        .await
        .unwrap();
    assert!(scanned.answered >= 3, "{scanned:?}");
    let probes = times.lock().unwrap().clone();
    assert!(probes.len() >= 3, "{}", probes.len());
    assert!(
        smallest_gap(&probes) >= floor,
        "{:?}",
        smallest_gap(&probes)
    );
}

/// An HTTP/1.1 server that answers by path: `/start` redirects to `/next`
/// and sets a cookie, `/away` redirects to another host, `/loop` redirects
/// to itself, anything else is 200. Records each request head.
async fn redirecting_origin() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let record = record.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                while !data.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&data).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("/").to_owned();
                record.lock().unwrap().push(head);
                let answer = match target.as_str() {
                    "/start" => "HTTP/1.1 302 Found\r\nLocation: /next\r\n\
                                 Set-Cookie: session=abc; Path=/\r\nContent-Length: 0\r\n\
                                 Connection: close\r\n\r\n"
                        .to_owned(),
                    "/away" => "HTTP/1.1 302 Found\r\nLocation: http://elsewhere.test/\r\n\
                                Content-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned(),
                    "/loop" => "HTTP/1.1 307 Temporary Redirect\r\nLocation: /loop\r\n\
                                Content-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned(),
                    _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .to_owned(),
                };
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

/// Repeater follows redirects: by hand one hop per press, or on its own as
/// the project allows (never by default, same host, in scope), every hop a
/// recorded send checked against the scope, at most `max_redirects` of them,
/// and cookies the redirect sets sent on only when ticked.
#[tokio::test]
async fn repeater_follows_redirects_by_hand_or_as_the_project_allows() {
    use aegis_model::{RedirectFollow, RepeaterSettings};

    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let (port, seen) = redirecting_origin().await;
    let id = aegis.create_project("redirects").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    let tab = |path: &str| RepeaterTabView {
        id: 0,
        position: 0,
        title: "t".to_owned(),
        scheme: Scheme::Http,
        host: "lab.test".to_owned(),
        port,
        version: RepeaterVersion::Http1,
        request: format!(
            "GET {path} HTTP/1.1\r\nHost: lab.test:{port}\r\nConnection: close\r\n\r\n"
        ),
        update_length: false,
        last_exchange: None,
    };
    let count = |seen: &Arc<Mutex<Vec<String>>>| seen.lock().unwrap().len();

    // Never, the default: the redirect is offered, nothing more is sent.
    assert_eq!(
        aegis.repeater_settings(&id).unwrap(),
        RepeaterSettings::default()
    );
    let result = aegis.repeater_send(&id, tab("/start")).await.unwrap();
    assert!(result.hops.is_empty());
    assert_eq!(result.follow_note, None);
    let redirect = result.redirect.unwrap();
    assert_eq!(redirect.url, format!("http://lab.test:{port}/next"));
    assert_eq!(redirect.from_exchange, result.exchange_id);
    assert!(redirect.same_host && redirect.in_scope);
    assert_eq!(count(&seen), 1);

    // Followed by hand: one hop, recorded with a note, no cookie unticked.
    let followed = aegis
        .repeater_follow(&id, result.exchange_id)
        .await
        .unwrap();
    assert_eq!(followed.hop.response.as_ref().unwrap().status, 200);
    assert!(followed.redirect.is_none());
    assert_eq!(count(&seen), 2);
    assert!(!seen.lock().unwrap()[1].contains("session=abc"));
    let row = aegis.exchange(&id, followed.hop.exchange_id).unwrap().row;
    assert_eq!(row.source, aegis_model::HistorySource::Repeater);
    assert_eq!(
        row.note.as_deref(),
        Some(
            format!(
                "Followed the 302 redirect from exchange {}",
                result.exchange_id
            )
            .as_str()
        )
    );
    // A 200 has nothing to follow.
    let nothing = aegis
        .repeater_follow(&id, followed.hop.exchange_id)
        .await
        .unwrap_err();
    assert_eq!(nothing.code, ErrorCode::InvalidInput);

    // Same host, cookies ticked: followed on its own with the cookie.
    aegis
        .set_repeater_settings(
            &id,
            RepeaterSettings {
                follow: RedirectFollow::SameHost,
                cookies: true,
            },
        )
        .unwrap();
    let result = aegis.repeater_send(&id, tab("/start")).await.unwrap();
    assert_eq!(result.hops.len(), 1);
    assert!(result.hops[0].request.contains("Cookie: session=abc"));
    assert!(
        seen.lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("Cookie: session=abc")
    );
    assert!(result.redirect.is_none());

    // Leaving the host is not followed on its own, and is out of scope, so a
    // press is refused before any packet and nothing is recorded.
    let before = count(&seen);
    let result = aegis.repeater_send(&id, tab("/away")).await.unwrap();
    assert!(result.hops.is_empty());
    assert!(result.follow_note.unwrap().contains("leaves the host"));
    let away = result.redirect.unwrap();
    assert!(!away.same_host && !away.in_scope);
    let rows = aegis
        .history(&id, HistoryQuery::default(), None, 500)
        .unwrap()
        .rows
        .len();
    let refused = aegis
        .repeater_follow(&id, result.exchange_id)
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::OutOfScope);
    assert_eq!(count(&seen), before + 1);
    assert_eq!(
        aegis
            .history(&id, HistoryQuery::default(), None, 500)
            .unwrap()
            .rows
            .len(),
        rows
    );

    // In scope: the same out-of-scope redirect still stops, with the reason.
    aegis
        .set_repeater_settings(
            &id,
            RepeaterSettings {
                follow: RedirectFollow::InScope,
                cookies: false,
            },
        )
        .unwrap();
    let result = aegis.repeater_send(&id, tab("/away")).await.unwrap();
    assert!(result.follow_note.unwrap().contains("scope does not allow"));

    // A loop stops at the project's limit (5 by default). Each hop waits its
    // turn at the project's rate (10 a second by default), like any send.
    let before = count(&seen);
    let started = std::time::Instant::now();
    let result = aegis.repeater_send(&id, tab("/loop")).await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(450),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(result.hops.len(), 5);
    assert!(
        result
            .follow_note
            .unwrap()
            .contains("Stopped after 5 redirects")
    );
    assert!(result.redirect.is_some());
    assert_eq!(count(&seen), before + 6);
}
