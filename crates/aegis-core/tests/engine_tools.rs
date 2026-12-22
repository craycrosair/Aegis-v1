// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The tools that send on their own (Scanner, Intruder, crawler, Sequencer)
//! against loopback servers that behave the way real ones do. Everything goes
//! through the real engine and egress layer; everything binds 127.0.0.1.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aegis_ca::{CertificateAuthority, LeafName, MemoryKeyring};
use aegis_core::Aegis;
use aegis_model::{
    HistoryQuery, HistoryRow, HostKind, IntruderAttack, IntruderConfig, IntruderGrep, PayloadSet,
    PayloadSource, ProjectId, RepeaterTabView, RepeaterVersion, RuleAction, ScanConfidence,
    ScanIssue, ScanSeverity, ScanTier, Scheme, ScopeRuleInput,
};
use aegis_net::{Egress, Resolver, RootCertStore};
use bytes::Bytes;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HOST: &str = "lab.test";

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

/// An engine with one project whose scope is the lab host.
struct Lab {
    _dir: tempfile::TempDir,
    aegis: Aegis,
    id: ProjectId,
}

fn lab_trusting(roots: RootCertStore) -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let egress = Egress::new(Arc::new(Loopback), roots, Vec::new()).unwrap();
    let aegis = Aegis::open_with(
        dir.path(),
        Arc::new(MemoryKeyring::default()),
        Ok(Arc::new(egress)),
    );
    let id = aegis.create_project("lab").unwrap().id;
    let rule = ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: HOST.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: true,
        note: None,
    };
    aegis.add_rule(&id, &rule).unwrap();
    let mut settings = aegis.project_detail(&id).unwrap().settings;
    settings.rate_per_sec = 100.0;
    aegis.set_settings(&id, settings).unwrap();
    Lab {
        _dir: dir,
        aegis,
        id,
    }
}

fn lab() -> Lab {
    lab_trusting(RootCertStore::empty())
}

impl Lab {
    /// Sends `request` from Repeater and returns its history row.
    async fn send(&self, scheme: Scheme, port: u16, http2: bool, request: &str) -> HistoryRow {
        let tab = RepeaterTabView {
            id: 0,
            position: 0,
            title: "seed".to_owned(),
            scheme,
            host: HOST.to_owned(),
            port,
            version: if http2 {
                RepeaterVersion::Http2
            } else {
                RepeaterVersion::Http1
            },
            request: request.to_owned(),
            update_length: true,
            last_exchange: None,
        };
        self.aegis.repeater_send(&self.id, tab).await.unwrap();
        self.rows().swap_remove(0)
    }

    /// History, newest first.
    fn rows(&self) -> Vec<HistoryRow> {
        self.aegis
            .history(&self.id, HistoryQuery::default(), None, 500)
            .unwrap()
            .rows
    }

    /// Sends `request` through the project's proxy, as a client does.
    async fn browse(&self, request: &str) {
        let status = self.aegis.proxy_start(&self.id, 0).await.unwrap();
        let address: SocketAddr = status.address.unwrap().parse().unwrap();
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200"));
    }
}

/// What a loopback server was sent.
type Seen = Arc<Mutex<Vec<String>>>;

/// An HTTP/1.1 server that answers each request with what `answer` makes of
/// it, then closes.
async fn origin<F>(answer: F) -> (u16, Seen)
where
    F: Fn(&str) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let (record, answer) = (seen.clone(), Arc::new(answer));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (record, answer) = (record.clone(), answer.clone());
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 16 * 1024];
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if whole(&data) {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&data).into_owned();
                record.lock().unwrap().push(request.clone());
                let _ = stream.write_all(&answer(&request)).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, seen)
}

/// Whether `data` holds a whole HTTP/1.1 request.
fn whole(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data).to_ascii_lowercase();
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    if head.contains("transfer-encoding: chunked") {
        return body.ends_with("0\r\n\r\n");
    }
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    body.len() >= length
}

fn html(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The decoded value of a query parameter in a request target.
fn param(target: &str, name: &str) -> String {
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let raw = query
        .split('&')
        .find_map(|p| p.split_once('=').filter(|(n, _)| *n == name))
        .map_or("", |(_, v)| v)
        .as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let hex = raw
            .get(i + 1..i + 3)
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match (raw[i], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The target of an HTTP/1.1 request.
fn target(request: &str) -> &str {
    request.split(' ').nth(1).unwrap_or_default()
}

fn encoded(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn found<'a>(issues: &'a [ScanIssue], kind: &str) -> Option<&'a ScanIssue> {
    issues.iter().find(|i| i.kind == kind)
}

/// An HTTPS server that speaks only HTTP/2 and puts `q` into its page as it
/// came. Returns its port and the CA that vouches for it.
async fn vulnerable_h2_origin() -> (u16, RootCertStore) {
    let (ca, _) = CertificateAuthority::generate("Origin test CA").unwrap();
    let leaf = ca.leaf(&LeafName::Dns(HOST.to_owned())).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            leaf.chain.iter().map(|c| c.clone().into()).collect(),
            PrivateKeyDer::try_from(leaf.key_pkcs8.to_vec()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let mut roots = RootCertStore::empty();
    roots.add(ca.root_der().to_vec().into()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(stream) = tls.accept(stream).await else {
                    return;
                };
                let Ok(mut connection) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let target = request.uri().path_and_query().unwrap().as_str();
                    let page = format!("<p>You searched for {}</p>", param(target, "q"));
                    let head = http::Response::builder()
                        .header("content-type", "text/html")
                        .body(())
                        .unwrap();
                    let mut out = respond.send_response(head, false).unwrap();
                    let _ = out.send_data(Bytes::from(page), true);
                }
            });
        }
    });
    (port, roots)
}

/// E-1: what a browser records over HTTPS is mostly HTTP/2. The scan probes
/// it over HTTP/2 and finds what it finds over HTTP/1.1.
#[tokio::test(flavor = "multi_thread")]
async fn an_active_scan_probes_a_request_recorded_over_http2() {
    let (port, roots) = vulnerable_h2_origin().await;
    let lab = lab_trusting(roots);
    let request = format!("GET /search?q=shoes HTTP/2\r\nhost: {HOST}:{port}\r\n\r\n");
    let row = lab.send(Scheme::Https, port, true, &request).await;
    assert_eq!(
        (row.http_version.as_str(), row.status),
        ("HTTP/2", Some(200))
    );

    let report = lab
        .aegis
        .scan_active(&lab.id, None, None, Some(ScanTier::Light))
        .await
        .unwrap();
    assert_eq!((report.failed, report.refused), (0, 0), "{report:?}");
    assert!(report.answered > 0);
    let issue = found(&report.findings, "reflected-input").expect("the reflected value");
    assert_eq!(issue.severity, ScanSeverity::High);
    let probes: Vec<_> = lab.rows();
    assert!(probes.iter().all(|r| r.http_version == "HTTP/2"));
}

/// E-21: history keeps a chunked body without its chunk sizes, so a probe
/// that still said `Transfer-Encoding: chunked` was no valid request.
#[tokio::test(flavor = "multi_thread")]
async fn probes_of_a_chunked_request_are_whole_requests() {
    let (port, seen) = origin(|_| html("ok")).await;
    let lab = lab();
    lab.browse(&format!(
        "POST http://{HOST}:{port}/p?q=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\n\
         Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
         3\r\nabc\r\n0\r\n\r\n"
    ))
    .await;
    let row = lab.rows().swap_remove(0);
    seen.lock().unwrap().clear();
    let report = lab
        .aegis
        .scan_active(&lab.id, Some(vec![row.id]), None, Some(ScanTier::Light))
        .await
        .unwrap();
    assert!(report.answered > 0);
    assert_eq!(report.failed, 0);
    for probe in seen.lock().unwrap().iter() {
        let lower = probe.to_ascii_lowercase();
        assert!(!lower.contains("transfer-encoding"), "{probe}");
        assert!(lower.contains("content-length: 3\r\n"), "{probe}");
        assert!(probe.ends_with("\r\n\r\nabc"), "{probe}");
    }
}

/// Owner test 0.12.0 F5: once the page encodes the value, a rescan says so.
/// The harmless reflection it still sees is kept as a sighting and does not
/// hold the High issue open.
#[tokio::test(flavor = "multi_thread")]
async fn a_fixed_reflection_is_not_found_in_the_next_scan() {
    let fixed = Arc::new(AtomicBool::new(false));
    let read = fixed.clone();
    let (port, _) = origin(move |request| {
        let q = param(target(request), "q");
        let shown = if read.load(Ordering::SeqCst) {
            encoded(&q)
        } else {
            q
        };
        html(&format!("<p>You searched for {shown}</p>"))
    })
    .await;
    let lab = lab();
    let request = format!("GET /search?q=shoes HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    let scan = async || {
        let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
        let report = report.unwrap();
        assert_eq!(report.failed, 0);
        found(&report.findings, "reflected-input").unwrap().clone()
    };

    let issue = scan().await;
    assert_eq!(issue.severity, ScanSeverity::High);
    assert!(issue.retest_clean_at.is_none());

    fixed.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        let rescanned = scan().await;
        assert_eq!(rescanned.id, issue.id);
        assert_eq!(rescanned.severity, ScanSeverity::High, "what it was");
        assert!(rescanned.retest_clean_at.is_some());
        assert_eq!(rescanned.last_seen_at, issue.last_seen_at);
    }

    // Broken again: open again.
    fixed.store(false, Ordering::SeqCst);
    assert!(scan().await.retest_clean_at.is_none());
}

/// RX-1: a rescan closes an issue only when it shows that every place the
/// value comes back in holds it.
#[tokio::test(flavor = "multi_thread")]
async fn a_reflection_that_may_still_run_keeps_its_issue_open() {
    use ScanConfidence::{Firm, Tentative};
    use ScanSeverity::{High, Info, Medium};
    let spaced = |q: &str| encoded(q).replace(' ', "&#32;");
    type Page = Box<dyn Fn(&str) -> String + Send + Sync>;
    type Case = (
        &'static str,
        Page,
        Page,
        (ScanSeverity, ScanConfidence),
        bool,
    );
    // The page before and after the change, how the second is graded when it
    // is all there is, and whether it closes the issue.
    let cases: Vec<Case> = vec![
        (
            "a script variable, every character encoded",
            Box::new(|q| format!("<script>var q = {};</script>", q)),
            Box::new(|q| format!("<script>var q = {};</script>", encoded(q))),
            (High, Firm),
            false,
        ),
        (
            "an attribute without quotes, the space as sent",
            Box::new(|q| format!("<a title={}>x</a>", q)),
            Box::new(|q| format!("<a title={}>x</a>", encoded(q))),
            (High, Firm),
            false,
        ),
        (
            "an attribute without quotes, cut short before the space",
            Box::new(|q| format!("<a title={}>x</a>", q)),
            Box::new(|q| format!("<a title={}>x</a>", &q[..q.find('"').unwrap_or(q.len())])),
            (Medium, Tentative),
            false,
        ),
        (
            "an attribute without quotes, the space encoded",
            Box::new(|q| format!("<a title={}>x</a>", q)),
            Box::new(move |q| format!("<a title={}>x</a>", spaced(q))),
            (Info, Firm),
            true,
        ),
        (
            "plain text, encoded",
            Box::new(|q| format!("<p>{}</p>", q)),
            Box::new(|q| format!("<p>{}</p>", encoded(q))),
            (Info, Firm),
            true,
        ),
        (
            "encoded in the text and cut short in the title",
            Box::new(|q| format!("<p>{}</p>", q)),
            Box::new(|q| {
                let short = &q[..q.find('"').unwrap_or(q.len())];
                format!("<title>{short}</title><p>{}</p>", encoded(q))
            }),
            (Info, Tentative),
            false,
        ),
        (
            "encoded in the text and in a script",
            Box::new(|q| format!("<p>{}</p>", q)),
            Box::new(|q| format!("<p>{0}</p><script>go({0})</script>", encoded(q))),
            (High, Firm),
            false,
        ),
    ];
    for (what, before, after, grade, closes) in cases {
        let changed = Arc::new(AtomicBool::new(true));
        let read = changed.clone();
        let (port, _) = origin(move |request| {
            let q = param(target(request), "q");
            let page = if read.load(Ordering::SeqCst) {
                &after
            } else {
                &before
            };
            html(&page(&q))
        })
        .await;
        let request = format!("GET /search?q=shoes HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
        let scan = async |lab: &Lab| {
            let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
            let report = report.unwrap();
            assert_eq!(report.failed, 0, "{what}");
            found(&report.findings, "reflected-input").unwrap().clone()
        };

        // On its own.
        let fresh = lab();
        fresh.send(Scheme::Http, port, false, &request).await;
        let issue = scan(&fresh).await;
        assert_eq!((issue.severity, issue.confidence), grade, "{what}");

        // After it was High.
        let lab = lab();
        changed.store(false, Ordering::SeqCst);
        lab.send(Scheme::Http, port, false, &request).await;
        assert_eq!(scan(&lab).await.severity, High, "{what}");
        changed.store(true, Ordering::SeqCst);
        let again = scan(&lab).await;
        assert_eq!(again.severity, High, "{what}");
        assert_eq!(again.retest_clean_at.is_some(), closes, "{what}");
    }
}

/// RX-1: one request that no longer shows an issue does not close it while
/// another at the same place still does, or was not answered as before.
#[tokio::test(flavor = "multi_thread")]
async fn an_issue_closes_only_when_every_request_that_reaches_it_is_clean() {
    let state = Arc::new(AtomicUsize::new(0));
    let read = state.clone();
    let (port, _) = origin(move |request| {
        let to = target(request);
        let q = param(to, "q");
        match (param(to, "view").as_str(), read.load(Ordering::SeqCst)) {
            ("old", 0) => html(&format!("<p>{q}</p>")),
            ("old", 1) => html(&format!("<script>go({})</script>", encoded(&q))),
            ("old", 2) => b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n".to_vec(),
            _ => html(&format!("<p>{}</p>", encoded(&q))),
        }
    })
    .await;
    let lab = lab();
    for view in ["new", "old"] {
        let request =
            format!("GET /search?q=shoes&view={view} HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
        lab.send(Scheme::Http, port, false, &request).await;
    }
    for (step, open) in [(0, true), (1, true), (2, true), (3, false)] {
        state.store(step, Ordering::SeqCst);
        let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
        let report = report.unwrap();
        let issues = report.findings.iter().filter(|i| {
            i.kind == "reflected-input" && i.point.as_ref().is_some_and(|p| p.name == "q")
        });
        let issue = issues.clone().next().unwrap();
        assert_eq!(issues.count(), 1);
        assert_eq!(issue.severity, ScanSeverity::High);
        assert_eq!(issue.retest_clean_at.is_none(), open, "step {step}");
    }
}

/// RX-2, RX-3: a page that is not the one tested, or that no longer takes
/// the value, closes no issue of any check, and the issue says why. The two
/// checks whose value never comes back are closed by the tester alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_rescan_that_shows_nothing_closes_nothing() {
    // The menu and footer every page of the site has.
    let words: Vec<String> = (0..120)
        .map(|n| {
            let letter = |n: u8| char::from(b'a' + n % 26);
            format!("menu{}{}", letter(n), letter(n / 26))
        })
        .collect();
    let frame = format!("<nav>{}</nav>", words.join(" "));
    let page = Arc::new(Mutex::new("vulnerable"));
    let read = page.clone();
    let (port, _) = origin(move |request| {
        let q = param(target(request), "q");
        let framed = |shown: &str| html(&format!("{frame}<p>{shown}</p>"));
        match *read.lock().unwrap() {
            "vulnerable" if q == "aegis'\"" => framed("You have an error in your SQL syntax"),
            "vulnerable" if q.contains("etc/passwd") => framed("\nroot:x:0:0:root:/root:/bin/sh\n"),
            "vulnerable" => framed(
                &["${73*137}", "{{73*137}}", "#{73*137}"]
                    .iter()
                    .fold(q, |page, sum| page.replace(sum, "10001")),
            ),
            "fixed" => framed(&encoded(&q)),
            "linked sign-in" => framed(&format!(
                "Please sign in <a href=\"/in?to={}\">here</a>",
                encoded(target(request))
            )),
            "linked in German" => framed(&format!(
                "Sitzung abgelaufen, <a href=\"/in?to={}\">hier anmelden</a>",
                encoded(target(request))
            )),
            bare @ ("Please sign in" | "Something went wrong") => html(bare),
            message => framed(message),
        }
    })
    .await;
    let lab = lab();
    let request = format!("GET /search?q=shoes HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    let another = Some("it got a sign-in page, not the recorded page");
    let missing = Some("the value did not come back");
    let address = Some("the value came back only inside the tested address");
    let unproven =
        Some("its sign did not show, and an answer without it does not prove that it is gone");
    let dropped = [missing, missing, unproven, unproven];
    for (now, notes) in [
        ("vulnerable", [None; 4]),
        ("Please sign in", [another; 4]),
        ("Something went wrong", dropped),
        ("linked sign-in", [another; 4]),
        ("Your session has ended, please authenticate again", dropped),
        ("Sitzung abgelaufen bitte erneut anmelden", dropped),
        ("Une erreur est survenue", dropped),
        ("", dropped),
        ("linked in German", [address, address, unproven, unproven]),
        // Shown to be gone only where the value came back and did no harm.
        ("fixed", [None, None, unproven, unproven]),
    ] {
        *page.lock().unwrap() = now;
        let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
        let report = report.unwrap();
        let kinds = [
            "reflected-input",
            "template-injection",
            "sql-error",
            "path-traversal",
        ];
        for (kind, note) in kinds.iter().zip(notes) {
            let issue = found(&report.findings, kind).unwrap();
            assert_eq!(issue.severity, ScanSeverity::High, "{now}: {kind}");
            assert_eq!(issue.retest_note.as_deref(), note, "{now}: {kind}");
            let closed = now == "fixed" && note.is_none();
            assert_eq!(issue.retest_clean_at.is_some(), closed, "{now}: {kind}");
        }
    }
}

/// E-15, U-2: an attack started while another was ending can be stopped, and
/// the window can see that it runs.
#[tokio::test(flavor = "multi_thread")]
async fn stop_reaches_the_attack_that_replaced_another() {
    let (port, seen) = origin(|_| {
        std::thread::sleep(Duration::from_millis(50));
        html("ok")
    })
    .await;
    let lab = lab();
    let attack = |path: &str| {
        let config = IntruderConfig {
            scheme: Scheme::Http,
            host: HOST.to_owned(),
            port,
            http2: false,
            template: format!("GET /{path}?x=\u{a7}1\u{a7} HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
            attack: IntruderAttack::Sniper,
            sets: vec![PayloadSet {
                source: PayloadSource::Numbers {
                    from: 1,
                    to: 60,
                    step: 1,
                    min_digits: 0,
                    hex: false,
                },
                rules: Vec::new(),
                url_encode: false,
            }],
            grep: IntruderGrep::default(),
            update_length: true,
        };
        let (aegis, id) = (lab.aegis.clone(), lab.id.clone());
        tokio::spawn(async move { aegis.intruder_run(&id, config).await.unwrap() })
    };
    let requests = |path: &str| {
        let seen = seen.lock().unwrap();
        seen.iter().filter(|r| target(r).starts_with(path)).count()
    };
    let reach = async |path: &str, n: usize| {
        for _ in 0..400 {
            if requests(path) >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{path} never reached {n} requests");
    };

    let first = attack("one");
    reach("/one", 2).await;
    let second = attack("two");
    first.await.unwrap();
    reach("/two", 2).await;
    assert!(lab.aegis.active_runs(&lab.id).intruder);

    lab.aegis.intruder_cancel(&lab.id);
    let report = second.await.unwrap();
    assert!(report.rows.len() < 60, "{} were sent", report.rows.len());
    let sent = requests("/two");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(requests("/two"), sent);
    assert!(!lab.aegis.active_runs(&lab.id).intruder);
}
