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
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use aegis_ca::{CertificateAuthority, Keyring, KeyringError, LeafName, MemoryKeyring, Zeroizing};
use aegis_core::Aegis;
use aegis_model::{
    CrawlReport, HistoryQuery, HistoryRow, HostKind, IntruderAttack, IntruderConfig, IntruderGrep,
    PayloadSet, PayloadSource, ProjectId, RepeaterTabView, RepeaterVersion, RuleAction,
    ScanConfidence, ScanInsertionPoints, ScanIssue, ScanSeverity, ScanTier, Scheme, ScopeRuleInput,
    SessionCookie, SessionRule, UpstreamCredentialChange, UpstreamHostMatch, UpstreamKind,
    UpstreamProxyInput, UpstreamRuleInput,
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
    lab_of(dir, aegis)
}

fn lab_of(dir: tempfile::TempDir, aegis: Aegis) -> Lab {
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
                // On a thread of its own: an answer may wait for a [`Gate`].
                let answer = tokio::task::spawn_blocking(move || answer(&request));
                let _ = stream.write_all(&answer.await.unwrap()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, seen)
}

/// Holds back a server's answers until it is opened, or dropped, so a test
/// can look at a run that cannot go on, however busy the machine is.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    fn wait(&self) {
        let (open, changed) = &*self.0;
        let open = open.lock().unwrap();
        // The limit only keeps a broken test from hanging.
        let _ = changed.wait_timeout_while(open, LONG * 4, |open| !*open);
    }

    fn open(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }

    /// Opens it when the test ends, whichever way it does.
    fn opened_at_the_end(&self) -> impl Drop + use<> {
        struct Opens(Gate);
        impl Drop for Opens {
            fn drop(&mut self) {
                self.0.open();
            }
        }
        Opens(self.clone())
    }
}

/// Far longer than anything here takes, even on a machine busy with other
/// tests; a test that gets this far has failed.
const LONG: Duration = Duration::from_secs(30);

/// Waits until `holds` does.
async fn until(what: &str, mut holds: impl AsyncFnMut() -> bool) {
    let all = async {
        while !holds().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let in_time = tokio::time::timeout(LONG, all).await;
    assert!(in_time.is_ok(), "never came: {what}");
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
    // Re-tested, and no answer could show more.
    let unproven = Some("unproven");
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
            let said = if issue.retest_unproven {
                assert_eq!(issue.retest_note, None, "{now}: {kind}");
                unproven
            } else {
                issue.retest_note.as_deref()
            };
            assert_eq!(said, note, "{now}: {kind}");
            let closed = now == "fixed" && note.is_none();
            assert_eq!(issue.retest_clean_at.is_some(), closed, "{now}: {kind}");
        }
    }
}

/// RX-5: what only the tester can settle, the tester marks as fixed. The issue
/// stays closed while scans see nothing, opens when one finds it again, and
/// every report says which it is.
#[tokio::test(flavor = "multi_thread")]
async fn an_issue_marked_as_fixed_opens_when_a_scan_finds_it_again() {
    let fixed = Arc::new(AtomicBool::new(false));
    let read = fixed.clone();
    let (port, _) = origin(move |request| {
        let file = param(target(request), "file");
        if file.contains("etc/passwd") && !read.load(Ordering::SeqCst) {
            html("\nroot:x:0:0:root:/root:/bin/sh\n")
        } else {
            html("no such file")
        }
    })
    .await;
    let lab = lab();
    let request = format!("GET /read?file=a.txt HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    let scan = async || {
        let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
        let report = report.unwrap();
        assert_eq!(report.failed, 0);
        found(&report.findings, "path-traversal").unwrap().clone()
    };
    let reports = async |said: &str, xml: &str, shown: bool| {
        for format in ["html", "xml", "burp-issues"] {
            let made = lab
                .aegis
                .scan_report(&lab.id, "lab".into(), format.into(), false);
            let text = made.await.unwrap().replace("&#39;", "'");
            let text = text.replace("&apos;", "'");
            let what = if format == "xml" { xml } else { said };
            assert_eq!(text.contains(what), shown, "{format}, {what}: {text}");
        }
    };
    const HAND: &str =
        "The last scan can't show whether this is gone. Check it by hand, then mark it as fixed.";
    const FIXED: &str = "Marked as fixed by the tester ";

    let issue = scan().await;
    assert!(!issue.retest_unproven);
    reports(HAND, HAND, false).await;

    fixed.store(true, Ordering::SeqCst);
    assert!(scan().await.retest_unproven);
    reports(HAND, HAND, true).await;

    lab.aegis
        .scan_issue_mark_fixed(&lab.id, issue.id)
        .await
        .unwrap();
    let still = scan().await;
    assert!(still.fixed_at.is_some());
    assert!(!still.retest_unproven);
    assert_eq!(still.dismissed_at, None);
    reports(FIXED, "<marked_as_fixed at=\"", true).await;
    reports(HAND, HAND, false).await;

    fixed.store(false, Ordering::SeqCst);
    let again = scan().await;
    assert_eq!(again.id, issue.id);
    assert_eq!((again.fixed_at, again.dismissed_at), (None, None));
    assert_eq!(again.severity, ScanSeverity::High);
    reports(FIXED, "<marked_as_fixed at=\"", false).await;

    let missing = lab.aegis.scan_issue_mark_fixed(&lab.id, 9_999).await;
    assert_eq!(missing.unwrap_err().code, aegis_model::ErrorCode::NotFound);
}

/// RX-5: a passive scan reads history again, old answers included. One from
/// before the issue was marked as fixed does not open it; a new one does.
#[tokio::test(flavor = "multi_thread")]
async fn old_traffic_does_not_open_an_issue_marked_as_fixed() {
    let (port, _) = origin(|_| html("ok")).await;
    let lab = lab();
    let request = format!("GET / HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    let scan = async || {
        let issues = lab.aegis.scan_passive(&lab.id, None).await.unwrap();
        found(&issues, "csp-missing").unwrap().clone()
    };
    let issue = scan().await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    lab.aegis
        .scan_issue_mark_fixed(&lab.id, issue.id)
        .await
        .unwrap();
    assert!(scan().await.fixed_at.is_some());
    tokio::time::sleep(Duration::from_millis(5)).await;
    lab.send(Scheme::Http, port, false, &request).await;
    let again = scan().await;
    assert_eq!((again.id, again.fixed_at), (issue.id, None));
}

/// RX-4: an open redirect recorded on a page that sends nobody anywhere can
/// be shown to be gone, and until it is, the issue says that it cannot be.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_redirect_recorded_on_a_plain_page_can_close() {
    let page = Arc::new(Mutex::new("open"));
    let read = page.clone();
    let (port, _) = origin(move |request| {
        let to = param(target(request), "redirect");
        match *read.lock().unwrap() {
            "open" if to.starts_with("https://") => {
                format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
                    .into_bytes()
            }
            "names it" => html(&format!("<p>{} is not on this site</p>", encoded(&to))),
            _ => html("<p>nowhere to go</p>"),
        }
    })
    .await;
    let lab = lab();
    let request = format!("GET /go?redirect=no HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    for (now, unproven, closed) in [
        ("open", false, false),
        ("silent", true, false),
        ("names it", false, true),
        ("open", false, false),
    ] {
        *page.lock().unwrap() = now;
        let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
        let report = report.unwrap();
        let issue = found(&report.findings, "open-redirect").unwrap();
        assert_eq!(issue.retest_note, None, "{now}");
        assert_eq!(issue.retest_unproven, unproven, "{now}");
        assert_eq!(issue.retest_clean_at.is_some(), closed, "{now}");
    }
}

/// E-15, U-2: an attack started while another was ending can be stopped, and
/// the window can see that it runs.
#[tokio::test(flavor = "multi_thread")]
async fn stop_reaches_the_attack_that_replaced_another() {
    // The second attack cannot finish by itself.
    let gate = Gate::default();
    let _opens = gate.opened_at_the_end();
    let (held, before) = (gate.clone(), AtomicUsize::new(0));
    let (port, seen) = origin(move |request| {
        if target(request).starts_with("/two") && before.fetch_add(1, Ordering::SeqCst) >= 2 {
            held.wait();
        }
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
        until(&format!("{n} requests for {path}"), async || {
            requests(path) >= n
        })
        .await;
    };

    let first = attack("one");
    reach("/one", 2).await;
    let second = attack("two");
    first.await.unwrap();
    // The third is with the server, which holds back its answer, so none is on
    // its way there when Stop is pressed.
    reach("/two", 3).await;
    assert!(lab.aegis.active_runs(&lab.id).intruder);

    let sent = requests("/two");
    lab.aegis.intruder_cancel(&lab.id);
    let report = tokio::time::timeout(LONG, second).await;
    let report = report.expect("it stopped").unwrap();
    assert!(report.rows.len() < 60, "{} were sent", report.rows.len());
    // Nothing more is sent, not even once the server answers again.
    gate.open();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(requests("/two"), sent);
    assert!(!lab.aegis.active_runs(&lab.id).intruder);
}

/// An answer that is not a page.
fn plain(status: &str, headers: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

/// The value a request sends for a cookie, decoded.
fn cookie(request: &str, name: &str) -> String {
    let sent = request
        .lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split("; "))
        .find_map(|c| c.split_once('=').filter(|(n, _)| *n == name))
        .map_or("", |(_, v)| v);
    param(&format!("/?v={sent}"), "v")
}

impl Lab {
    /// Puts a cookie of the lab host in the jar.
    fn jar(&self, name: &str, value: &str) {
        let cookie = SessionCookie {
            id: 0,
            domain: HOST.to_owned(),
            path: "/".to_owned(),
            name: name.to_owned(),
            value: value.to_owned(),
            secure: false,
            http_only: false,
            expires_at: None,
            updated_at: 0,
        };
        self.aegis.session_cookie_save(&self.id, cookie).unwrap();
    }

    /// A session rule that sends the jar's cookies from every tool.
    fn use_jar(&self) {
        let rule = SessionRule {
            id: 0,
            enabled: true,
            name: "jar".to_owned(),
            position: 0,
            host_pattern: String::new(),
            apply_repeater: true,
            apply_scanner: true,
            apply_intruder: true,
            apply_crawler: true,
            use_cookie_jar: true,
            macro_id: None,
            refresh_before_send: false,
            validity: None,
        };
        self.aegis.session_rule_save(&self.id, rule).unwrap();
    }

    async fn crawl(&self, port: u16, path: &str, pages: u32) -> CrawlReport {
        let seed = format!("http://{HOST}:{port}{path}");
        let run = self.aegis.crawl_run(&self.id, vec![seed], pages, 3);
        run.await.unwrap()
    }

    fn limits(&self, timeout_secs: u16, rate_per_sec: f64) {
        let mut settings = self.aegis.project_detail(&self.id).unwrap().settings;
        settings.timeout_secs = timeout_secs;
        settings.rate_per_sec = rate_per_sec;
        self.aegis.set_settings(&self.id, settings).unwrap();
    }
}

/// E-6: a session rule that sends the jar's cookies leaves alone the one a
/// tool is testing, and still sends the others.
#[tokio::test(flavor = "multi_thread")]
async fn the_cookie_jar_does_not_replace_a_cookie_under_test() {
    let (port, seen) =
        origin(|request| html(&format!("<p>Hi {}</p>", cookie(request, "name")))).await;
    let lab = lab();
    let request =
        format!("GET / HTTP/1.1\r\nHost: {HOST}:{port}\r\nCookie: name=bob; sid=old\r\n\r\n");
    let first = lab.send(Scheme::Http, port, false, &request).await.id;
    let points = ScanInsertionPoints {
        params: false,
        json: false,
        xml: false,
        cookies: true,
        headers: false,
        path_segments: false,
    };
    let scan = async || {
        let only = Some(vec![first]);
        let report = lab.aegis.scan_active(&lab.id, only, Some(points), None);
        let report = report.await.unwrap();
        found(&report.findings, "reflected-input").unwrap().clone()
    };
    let issue = scan().await;
    assert_eq!(issue.severity, ScanSeverity::High);

    lab.jar("name", "from-the-jar");
    lab.jar("sid", "live");
    lab.use_jar();
    let again = scan().await;
    assert_eq!((again.retest_clean_at, again.retest_note), (None, None));
    assert!(again.last_seen_at > issue.last_seen_at, "it is still there");

    seen.lock().unwrap().clear();
    let config = IntruderConfig {
        scheme: Scheme::Http,
        host: HOST.to_owned(),
        port,
        http2: false,
        template: format!(
            "GET / HTTP/1.1\r\nHost: {HOST}\r\nCookie: sid=old; name=\u{a7}x\u{a7}\r\n\r\n"
        ),
        attack: IntruderAttack::Sniper,
        sets: vec![PayloadSet {
            source: PayloadSource::List {
                items: vec!["one".to_owned(), "two".to_owned()],
            },
            rules: Vec::new(),
            url_encode: false,
        }],
        grep: IntruderGrep::default(),
        update_length: true,
    };
    lab.aegis.intruder_run(&lab.id, config).await.unwrap();
    let sent = seen.lock().unwrap();
    let sent: Vec<_> = sent
        .iter()
        .map(|r| (cookie(r, "name"), cookie(r, "sid")))
        .collect();
    let live = |name: &str| (name.to_owned(), "live".to_owned());
    assert_eq!(sent, [live("one"), live("two")]);
}

/// E-7, E-8, E-22: links and redirects are followed where a browser would go,
/// and a link cannot add lines to the request.
#[tokio::test(flavor = "multi_thread")]
async fn the_crawler_follows_links_as_a_browser_does() {
    let (port, seen) = origin(move |request| match target(request) {
        "/" => plain("302 Found", "Location: /app/list.php?page=1\r\n"),
        "/app/list.php?page=1" => html(
            "<a href='?page=2'>next</a>\
             <a href=\"/x HTTP/1.1\r\nX-Injected: 1\r\nY: \">a</a>\
             <a href='/with space/\u{e9}'>b</a>\
             <a href='/away'>c</a>",
        ),
        "/away" => plain("301 Moved", "Location: http://elsewhere.test/\r\n"),
        _ => html("the end"),
    })
    .await;
    let lab = lab();
    let report = lab.crawl(port, "/", 20).await;
    assert!(!report.truncated);
    let mut asked = Vec::new();
    for request in seen.lock().unwrap().iter() {
        assert!(!request.contains("\r\nX-Injected"), "{request}");
        asked.push(target(request).to_owned());
    }
    asked.sort();
    assert_eq!(
        asked,
        [
            "/",
            "/app/list.php?page=1",
            "/app/list.php?page=2",
            "/away",
            "/with%20space/%C3%A9",
            "/x%20HTTP/1.1X-Injected:%201Y:",
        ]
    );
}

/// E-23: a crawl that leaves a page out says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_crawl_that_stops_at_its_cap_says_so() {
    let (port, _) = origin(|request| match target(request) {
        "/" => html("<a href='/a'>a</a><a href='/b'>b</a>"),
        _ => html("the end"),
    })
    .await;
    let lab = lab();
    for (cap, fetched, left_out) in [(1, 1, true), (2, 2, true), (3, 3, false), (4, 3, false)] {
        let report = lab.crawl(port, "/", cap).await;
        assert_eq!(report.pages_fetched, fetched, "cap {cap}");
        assert_eq!(report.truncated, left_out, "cap {cap}");
    }
}

/// E-9: what arrived of a response is shown and kept, with why it stopped.
#[tokio::test(flavor = "multi_thread")]
async fn repeater_shows_a_response_that_ends_early_or_never() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if buf[..n].starts_with(b"GET /short") {
                    let half = b"HTTP/1.1 500 Oops\r\nContent-Length: 100\r\n\r\nstack trace here";
                    stream.write_all(half).await.unwrap();
                    return;
                }
                let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
                stream.write_all(head).await.unwrap();
                while stream.write_all(b"data: tick\n\n").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
        }
    });
    let lab = lab();
    lab.limits(3, 100.0);
    for (path, status, text) in [
        ("/short", 500, "stack trace here"),
        ("/events", 200, "data: tick"),
    ] {
        let tab = RepeaterTabView {
            id: 0,
            position: 0,
            title: "partial".to_owned(),
            scheme: Scheme::Http,
            host: HOST.to_owned(),
            port,
            version: RepeaterVersion::Http1,
            request: format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
            update_length: true,
            last_exchange: None,
        };
        let got = lab.aegis.repeater_send(&lab.id, tab).await.unwrap();
        assert!(got.error.is_some(), "{path}: why it stopped");
        assert_eq!(got.response.expect("what arrived").status, status, "{path}");
        let kept = lab.aegis.exchange(&lab.id, got.exchange_id).unwrap();
        assert_eq!(kept.row.status, Some(status), "{path}");
        assert!(kept.row.error.is_some(), "{path}");
        let shown = format!("{:?}", kept.response.unwrap().body.unwrap());
        assert!(shown.contains(text), "{shown}");
    }
}

/// E-27: waiting for the rate limit is not the server being slow.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_for_the_rate_limit_is_not_a_timeout() {
    let (port, seen) = origin(|_| html("ok")).await;
    let lab = lab();
    // The second one waits longer than the whole time a server gets.
    lab.limits(3, 0.25);
    let request = format!("GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    for _ in 0..2 {
        let row = lab.send(Scheme::Http, port, false, &request).await;
        assert_eq!((row.status, row.error), (Some(200), None));
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
}

/// E-18: closing Aegis in the middle of a scan or a crawl keeps what it had
/// found.
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_that_is_cut_off_keeps_what_it_found() {
    let gate = Gate::default();
    let _opens = gate.opened_at_the_end();
    let (port, _) = origin(move |request| {
        let q = param(target(request), "q");
        // Neither run gets past its first answer.
        if q.contains("aegz") && !q.contains("aegz0\"") || target(request) == "/slow" {
            gate.wait();
        }
        html(&format!("<p>{q}</p><a href='/slow'>s</a>"))
    })
    .await;
    let lab = lab();
    lab.limits(120, 100.0);
    let request = format!("GET /s?q=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    let (aegis, id) = (lab.aegis.clone(), lab.id.clone());
    let scan = tokio::spawn(async move { aegis.scan_active(&id, None, None, None).await });
    let (aegis, id) = (lab.aegis.clone(), lab.id.clone());
    let seed = format!("http://{HOST}:{port}/crawled");
    let crawl = tokio::spawn(async move { aegis.crawl_run(&id, vec![seed], 5, 3).await });
    let kept = async || {
        let issues = lab.aegis.scan_findings(&lab.id).await.unwrap();
        let crawled = issues
            .iter()
            .any(|i| i.path == "/crawled" || i.kind == "csp-missing");
        crawled && found(&issues, "reflected-input").is_some()
    };
    until("what both runs found, while they go on", kept).await;
    assert!(!scan.is_finished() && !crawl.is_finished());
    scan.abort();
    crawl.abort();
    lab.aegis.shutdown().await;
    assert!(kept().await);
}

/// A keyring that waits before it answers, as one does while its unlock
/// prompt is open.
#[derive(Debug, Default)]
struct PromptingKeyring {
    inner: MemoryKeyring,
    prompting: AtomicBool,
    asked: tokio::sync::Notify,
    unlocked: tokio::sync::Notify,
}

type Kept<'a, T> = Pin<Box<dyn Future<Output = Result<T, KeyringError>> + Send + 'a>>;

impl Keyring for PromptingKeyring {
    fn store<'a>(&'a self, id: &'a str, secret: &'a [u8]) -> Kept<'a, ()> {
        self.inner.store(id, secret)
    }

    fn fetch<'a>(&'a self, id: &'a str) -> Kept<'a, Zeroizing<Vec<u8>>> {
        Box::pin(async move {
            if self.prompting.swap(false, Ordering::SeqCst) {
                self.asked.notify_one();
                self.unlocked.notified().await;
            }
            self.inner.fetch(id).await
        })
    }

    fn remove<'a>(&'a self, id: &'a str) -> Kept<'a, ()> {
        self.inner.remove(id)
    }
}

/// E-14: an upstream rule removed while the keyring was being asked for the
/// upstream's password is not used again.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_rule_removed_during_a_keyring_prompt_stays_removed() {
    let (port, seen) = origin(|_| html("direct")).await;
    let (upstream, carried) = origin(|_| plain("502 Bad Gateway", "")).await;
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(PromptingKeyring::default());
    let egress = Egress::new(Arc::new(Loopback), RootCertStore::empty(), Vec::new()).unwrap();
    let aegis = Aegis::open_with(dir.path(), keyring.clone(), Ok(Arc::new(egress)));
    let lab = lab_of(dir, aegis);
    let proxy = UpstreamProxyInput {
        name: "office".to_owned(),
        kind: UpstreamKind::Http,
        host: "127.0.0.1".to_owned(),
        port: upstream,
        allow_cleartext_credentials: false,
    };
    let login = UpstreamCredentialChange::Set {
        user: "user".to_owned(),
        password: "word".to_owned(),
    };
    let saved = lab.aegis.save_upstream_proxy(&lab.id, None, proxy, login);
    let rule = UpstreamRuleInput {
        host_match: UpstreamHostMatch::Any,
        host: String::new(),
        port: None,
        upstream: Some(saved.await.unwrap().id),
        enabled: true,
    };
    lab.aegis.set_upstream_rules(&lab.id, vec![rule]).unwrap();

    keyring.prompting.store(true, Ordering::SeqCst);
    let request = format!("GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    let change = async {
        keyring.asked.notified().await;
        lab.aegis.set_upstream_rules(&lab.id, vec![]).unwrap();
        keyring.unlocked.notify_one();
    };
    let (row, ()) = tokio::join!(lab.send(Scheme::Http, port, false, &request), change);
    assert_eq!(row.status, None, "a change of route stops what is running");
    for _ in 0..2 {
        let row = lab.send(Scheme::Http, port, false, &request).await;
        assert_eq!(row.status, Some(200));
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert!(carried.lock().unwrap().is_empty());
}

/// Scan history reads what the person sent. The active scanner's probes repeat
/// that with values of their own: they are no more sightings of its issues,
/// and none can open one marked as fixed.
#[tokio::test(flavor = "multi_thread")]
async fn scan_history_leaves_out_what_the_scanner_sent() {
    let (port, _) = origin(|_| html("ok")).await;
    let lab = lab();
    let request = format!("GET /in?password=Correct-Horse HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    let scan = async || {
        let issues = lab.aegis.scan_passive(&lab.id, None).await.unwrap();
        ["password-in-url", "csp-missing"].map(|kind| found(&issues, kind).unwrap().clone())
    };
    for issue in scan().await {
        assert_eq!(issue.occurrences, 1, "{}", issue.kind);
        lab.aegis
            .scan_issue_mark_fixed(&lab.id, issue.id)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(5)).await;

    let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
    assert!(report.unwrap().answered > 1);
    for issue in scan().await {
        assert_eq!(issue.occurrences, 1, "{}", issue.kind);
        assert!(issue.fixed_at.is_some(), "{}", issue.kind);
    }

    // What the person sends again is read, and is a sighting.
    lab.send(Scheme::Http, port, false, &request).await;
    for issue in scan().await {
        assert_eq!(issue.occurrences, 2, "{}", issue.kind);
        assert_eq!(issue.fixed_at, None, "{}", issue.kind);
    }
}

/// Scan history leaves probes out, so what only the answer to one shows is
/// reported by the scan that sent it, with that answer as the evidence.
#[tokio::test(flavor = "multi_thread")]
async fn an_active_scan_reports_what_only_a_probes_answer_shows() {
    let (port, _) = origin(|request| {
        if param(target(request), "n").contains('\'') {
            let trace = "Traceback (most recent call last)";
            let head = "HTTP/1.1 500 Oops\r\nContent-Type: text/html\r\nServer: lab/1.2\r\n";
            format!(
                "{head}Content-Length: {}\r\nConnection: close\r\n\r\n{trace}",
                trace.len()
            )
            .into_bytes()
        } else {
            html("ok")
        }
    })
    .await;
    let lab = lab();
    let request = format!("GET /n?n=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    let recorded = lab.send(Scheme::Http, port, false, &request).await;
    let before = lab.aegis.scan_passive(&lab.id, None).await.unwrap();
    assert!(found(&before, "error-disclosure").is_none());

    let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
    let report = report.unwrap();
    for kind in ["error-disclosure", "version-disclosure"] {
        let issue = found(&report.findings, kind).unwrap();
        assert_eq!(issue.occurrences, 1, "{kind}: once for the request");
        assert_eq!(
            issue.path.as_str(),
            if kind == "error-disclosure" { "/n" } else { "" }
        );
        assert_eq!(issue.exchange_id, Some(recorded.id));
        let probe = issue
            .evidence_exchange_id
            .expect("the probe is the evidence");
        let probe = lab.aegis.exchange(&lab.id, probe).unwrap();
        assert_eq!(probe.row.status, Some(500));
    }
    // The page's own issues stay as the recorded traffic showed them.
    let own = |issues: &[ScanIssue]| {
        let issue = found(issues, "csp-missing").unwrap();
        (issue.occurrences, issue.evidence_exchange_id)
    };
    assert_eq!(own(&report.findings), own(&before));
}

/// What the site shows only because it repeats a probe's value is not an
/// issue of the site.
#[tokio::test(flavor = "multi_thread")]
async fn an_active_scan_reports_no_issue_made_of_its_own_value() {
    let (port, _) = origin(|request| {
        let by = param(target(request), "by").to_owned();
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n";
        format!("{head}Server: {by}\r\nX-Powered-By: site/{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", if by == "me" { "x" } else { "4.2" })
            .into_bytes()
    })
    .await;
    let lab = lab();
    let request = format!("GET /n?by=me HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
    let named: Vec<_> = report
        .unwrap()
        .findings
        .into_iter()
        .filter(|f| f.kind == "version-disclosure")
        .map(|f| f.evidence.unwrap())
        .collect();
    assert_eq!(named, ["x-powered-by: site/4.2"]);
}

/// A page of the lab's shop, whose search breaks on any quote. `/a` shows a
/// stack trace too, for a file it cannot find.
fn shop(request: &str) -> Vec<u8> {
    let q = param(target(request), "q");
    let body = if q.contains('\'') {
        "You have an error in your SQL syntax"
    } else if q.contains("passwd") && target(request).starts_with("/a") {
        "Traceback (most recent call last)"
    } else {
        "shoes"
    };
    html(body)
}

/// One cause, one issue: a page that breaks on any quote breaks on the
/// reflection probe too, before the SQL one. Its database error is not told a
/// second time as an error page; another error of the page still is.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_error_is_one_issue() {
    let (port, _) = origin(shop).await;
    let lab = lab();
    for path in ["/a", "/b"] {
        let request = format!("GET {path}?q=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
        lab.send(Scheme::Http, port, false, &request).await;
    }
    let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
    let findings = report.unwrap().findings;
    let of = |kind: &str| {
        let mut of_kind: Vec<_> = findings.iter().filter(|f| f.kind == kind).collect();
        of_kind.sort_by(|a, b| a.path.cmp(&b.path));
        of_kind
    };
    assert_eq!(of("sql-error").len(), 2);
    let pages = of("error-disclosure");
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0].path, "/a");
    let trace = "traceback (most recent call last)";
    assert_eq!(pages[0].evidence.as_deref(), Some(trace));
}

/// The database's message, where the SQL check does not bring it up, or does
/// so at another value, is an error page like any other.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_error_without_an_sql_issue_is_reported() {
    let (port, _) = origin(|request| {
        let of = |name| param(target(request), name);
        let breaks = of("q").contains('<') || of("id").contains('\'');
        html(if breaks {
            "You have an error in your SQL syntax"
        } else if of("file").contains("passwd") {
            "Traceback (most recent call last)"
        } else {
            "shoes"
        })
    })
    .await;
    let lab = lab();
    for query in ["q=1", "id=1&q=1", "q=1&file=1"] {
        let request = format!("GET /{query}?{query} HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
        lab.send(Scheme::Http, port, false, &request).await;
    }
    let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
    let findings = report.unwrap().findings;
    let of = |kind: &str| {
        let mut paths: Vec<_> = findings
            .iter()
            .filter(|f| f.kind == kind)
            .map(|f| f.path.as_str())
            .collect();
        paths.sort_unstable();
        paths
    };
    assert_eq!(of("sql-error"), ["/id=1&q=1"]);
    assert_eq!(of("error-disclosure"), ["/id=1&q=1", "/q=1", "/q=1&file=1"]);
    // Of two errors of one request, the one that tells more is shown.
    let both = |f: &&ScanIssue| f.kind == "error-disclosure" && f.path == "/q=1&file=1";
    let both = findings.iter().find(both).unwrap();
    let trace = "traceback (most recent call last)";
    assert_eq!(both.evidence.as_deref(), Some(trace));
}

/// The SQL issue counts whichever request of the page brings it up, before or
/// after the one whose error page was seen.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_error_is_one_issue_over_every_request_of_the_page() {
    let (port, _) = origin(|request| {
        let q = param(target(request), "q");
        let any_quote = request.contains("breaks=1") && q.contains('\'');
        html(if any_quote || q.contains('<') {
            "You have an error in your SQL syntax"
        } else {
            "shoes"
        })
    })
    .await;
    let lab = lab();
    for query in ["/a?q=1&breaks=1", "/a?q=1", "/b?q=1", "/b?q=1&breaks=1"] {
        let request = format!("GET {query} HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
        lab.send(Scheme::Http, port, false, &request).await;
    }
    let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
    let findings = report.unwrap().findings;
    assert_eq!(findings.iter().filter(|f| f.kind == "sql-error").count(), 2);
    assert!(found(&findings, "error-disclosure").is_none());
}

/// A scan that is stopped before its SQL check has no SQL issue, so what it
/// saw is reported as the error page it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_scan_reports_the_database_error_it_saw() {
    let gate = Gate::default();
    let _opens = gate.opened_at_the_end();
    let waiting = Arc::new(AtomicBool::new(false));
    let waits = waiting.clone();
    let (port, _) = origin(move |request| {
        if param(target(request), "q") == "aegis'\"" {
            waits.store(true, Ordering::SeqCst);
            gate.wait();
        }
        shop(request)
    })
    .await;
    let lab = lab();
    let request = format!("GET /a?q=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    lab.send(Scheme::Http, port, false, &request).await;
    let stop = async {
        let asked = async || waiting.load(Ordering::SeqCst);
        until("the SQL probe", asked).await;
        lab.aegis.scan_cancel(&lab.id);
    };
    let (report, ()) = tokio::join!(lab.aegis.scan_active(&lab.id, None, None, None), stop);
    let report = report.unwrap();
    assert!(report.cancelled);
    assert!(found(&report.findings, "sql-error").is_none());
    let page = found(&report.findings, "error-disclosure").unwrap();
    let message = "you have an error in your sql syntax";
    assert_eq!(page.evidence.as_deref(), Some(message));
}

/// An error page that an earlier scan reported stays exactly as it was, with
/// what the tester did about it, when a later scan has the SQL issue.
#[tokio::test(flavor = "multi_thread")]
async fn an_earlier_error_page_is_left_as_the_tester_left_it() {
    let any_quote = Arc::new(AtomicBool::new(false));
    let now = any_quote.clone();
    let (port, _) = origin(move |request| {
        let q = param(target(request), "q");
        let breaks = q.contains('<') || (now.load(Ordering::SeqCst) && q.contains('\''));
        html(if breaks {
            "You have an error in your SQL syntax"
        } else {
            "shoes"
        })
    })
    .await;
    let lab = lab();
    for path in ["/open", "/dismissed", "/fixed"] {
        let request = format!("GET {path}?q=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
        lab.send(Scheme::Http, port, false, &request).await;
    }
    let pages = async || {
        let mut issues = lab.aegis.scan_findings(&lab.id).await.unwrap();
        issues.retain(|f| f.kind == "error-disclosure");
        issues.sort_by(|a, b| a.path.cmp(&b.path));
        issues
    };
    let scan = async || {
        let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
        report.unwrap().findings
    };
    assert!(found(&scan().await, "sql-error").is_none());
    let first = pages().await;
    assert_eq!(first.len(), 3);
    let of = |path: &str| first.iter().find(|f| f.path == path).unwrap().id;
    lab.aegis
        .scan_issue_dismiss(&lab.id, of("/dismissed"), true)
        .await
        .unwrap();
    lab.aegis
        .scan_issue_mark_fixed(&lab.id, of("/fixed"))
        .await
        .unwrap();
    let before = pages().await;

    any_quote.store(true, Ordering::SeqCst);
    let findings = scan().await;
    assert_eq!(findings.iter().filter(|f| f.kind == "sql-error").count(), 3);
    assert_eq!(format!("{:?}", pages().await), format!("{before:?}"));
}

/// E-3 of the review: the exports give the request whose answer shows the
/// evidence, not only the recorded one the scan started from.
#[tokio::test(flavor = "multi_thread")]
async fn exports_give_the_exchange_that_holds_the_evidence() {
    use base64::Engine as _;
    let (port, _) = origin(shop).await;
    let lab = lab();
    let request = format!("GET /a?q=1 HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    let recorded = lab.send(Scheme::Http, port, false, &request).await.id;
    lab.aegis.scan_passive(&lab.id, None).await.unwrap();
    let report = lab.aegis.scan_active(&lab.id, None, None, None).await;
    let findings = report.unwrap().findings;
    let export = async |format: &str| {
        let (name, format) = ("lab".to_owned(), format.to_owned());
        let text = lab.aegis.scan_report(&lab.id, name, format, true).await;
        text.unwrap()
    };
    let (burp, html, xml) = (
        export("burp-issues").await,
        export("html").await,
        export("xml").await,
    );
    let between = |text: &str, start: &str, end: &str| {
        let at = text.find(start).unwrap() + start.len();
        text[at..at + text[at..].find(end).unwrap()].to_owned()
    };
    for kind in ["sql-error", "error-disclosure"] {
        let issue = found(&findings, kind).unwrap();
        let probe = issue.evidence_exchange_id.unwrap();
        let evidence = issue.evidence.as_deref().unwrap();
        let serial = format!("<serialNumber>{}</serialNumber>", issue.id);
        let item = between(&burp, &serial, "</issue>");
        let response = between(&item, "<response base64=\"true\"><![CDATA[", "]]>");
        let response = base64::engine::general_purpose::STANDARD.decode(response);
        let response = String::from_utf8(response.unwrap()).unwrap().to_lowercase();
        assert!(response.contains(&evidence.to_lowercase()), "{response}");
        assert!(item.contains(&format!("Evidence (exchange {probe}): ")));
        let seen = format!("(exchange {recorded}, evidence in exchange {probe})");
        assert!(item.contains(&seen), "{item}");
        assert!(html.contains(&format!("Evidence in #{probe}</p>")));
        assert!(html.contains(&format!("<td>#{recorded}, evidence in #{probe}</td>")));
        let named = format!("<evidence exchange=\"{probe}\">");
        assert_eq!(xml.matches(&named).count(), 2, "{xml}");
    }
    // What the recorded answer shows is still given with that answer.
    let own = found(&findings, "csp-missing").unwrap();
    assert_eq!(own.evidence_exchange_id, None);
    let serial = format!("<serialNumber>{}</serialNumber>", own.id);
    let item = between(&burp, &serial, "</issue>");
    assert!(item.contains(&format!("(exchange {recorded})")), "{item}");
}
