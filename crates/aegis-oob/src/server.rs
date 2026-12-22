// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The listeners. DNS, HTTP and HTTPS record every callback they see; a
//! loopback polling API hands the log to a client that knows the secret. The
//! server only observes: it answers DNS so a lookup resolves and replies 200
//! to HTTP(S) so a client is not left hanging, and does nothing else with a
//! request.

// ADR-0037: this standalone server's whole job is to bind its own inbound DNS,
// HTTP and HTTPS listeners. It opens no outbound socket and resolves no name,
// so the egress and listener guards (ADR-0003, ADR-0016) do not apply here.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;

use crate::auth::{self, Challenges};
use crate::http;
use crate::store::{Interactions, Protocol, token_of};
use crate::{Config, dns};

/// Longest a whole request head may take to arrive, however slowly it is sent.
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest a TLS handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest an answer may take to be taken by the other side. A page of
/// callbacks is up to 192 KiB and may cross a slow tunnel.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a listener waits after the system refuses it a connection.
const REFUSED_PAUSE: Duration = Duration::from_millis(200);
/// Most callback connections open at once, over HTTP and HTTPS together.
/// Later ones wait in the system's queue. It stays well under the usual limit
/// of 1024 open files.
const MAX_CALLBACKS: usize = 512;
/// Most polling connections open at once. Counted apart from the callbacks, so
/// a flood of those never locks the operator out of the log.
const MAX_POLLS: usize = 32;
/// Most request-head bytes kept from one HTTP(S) callback.
const MAX_HEAD: usize = 8 * 1024;
/// DNS datagram buffer; queries are far smaller than this.
const DNS_BUF: usize = 512;

/// The bound sockets and the addresses they ended up on (useful when a port of
/// 0 was asked for, so a caller can learn the real port).
#[derive(Debug)]
pub struct Bound {
    dns: UdpSocket,
    http: TcpListener,
    https: TcpListener,
    poll: TcpListener,
    pub addrs: Addrs,
}

/// The addresses the four listeners are bound to.
#[derive(Debug, Clone, Copy)]
pub struct Addrs {
    pub dns: SocketAddr,
    pub http: SocketAddr,
    pub https: SocketAddr,
    pub poll: SocketAddr,
}

/// Binds the four listeners named in `config`.
pub async fn bind(config: &Config) -> io::Result<Bound> {
    let dns = UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, config.dns_port)).await?;
    let http = TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, config.http_port)).await?;
    let https = TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, config.https_port)).await?;
    let poll = TcpListener::bind(config.poll_addr).await?;
    let addrs = Addrs {
        dns: dns.local_addr()?,
        http: http.local_addr()?,
        https: https.local_addr()?,
        poll: poll.local_addr()?,
    };
    Ok(Bound {
        dns,
        http,
        https,
        poll,
        addrs,
    })
}

/// Runs the four listeners until the process ends. An error on one connection,
/// or the system running out of files for a while, never ends it: a listener
/// that stopped would lose every later callback and the log held in memory.
pub async fn run(
    bound: Bound,
    config: Config,
    interactions: Arc<Interactions>,
    tls: Arc<ServerConfig>,
) -> io::Result<()> {
    let config = Arc::new(config);
    let acceptor = TlsAcceptor::from(tls);

    let dns_task = tokio::spawn(serve_dns(bound.dns, config.clone(), interactions.clone()));
    let room = Arc::new(Semaphore::new(MAX_CALLBACKS));
    let http_task = tokio::spawn(serve_http(
        bound.http,
        room.clone(),
        config.clone(),
        interactions.clone(),
    ));
    let https_task = tokio::spawn(serve_https(
        bound.https,
        room,
        acceptor,
        config.clone(),
        interactions.clone(),
    ));
    let poll_task = tokio::spawn(serve_poll(bound.poll, config.clone(), interactions.clone()));

    // If any listener stops, the server is no longer whole, so stop.
    tokio::select! {
        r = dns_task => flatten(r),
        r = http_task => flatten(r),
        r = https_task => flatten(r),
        r = poll_task => flatten(r),
    }
}

fn flatten(join: Result<io::Result<()>, tokio::task::JoinError>) -> io::Result<()> {
    match join {
        Ok(inner) => inner,
        Err(e) => Err(io::Error::other(e)),
    }
}

/// The next connection, once there is room for it. A refused accept (such as
/// too many open files) is logged and tried again.
async fn next(
    listener: &TcpListener,
    room: &Arc<Semaphore>,
) -> io::Result<(TcpStream, SocketAddr, OwnedSemaphorePermit)> {
    let permit = room
        .clone()
        .acquire_owned()
        .await
        .map_err(io::Error::other)?;
    loop {
        match listener.accept().await {
            Ok((stream, src)) => return Ok((stream, src, permit)),
            Err(e) => refused("accepting a connection", &e).await,
        }
    }
}

async fn refused(what: &str, error: &io::Error) {
    tracing::warn!(%error, "{what} failed; trying again");
    tokio::time::sleep(REFUSED_PAUSE).await;
}

/// Sends one answer and closes, giving up on a reader that never takes it.
async fn answer<S: AsyncWrite + Unpin>(stream: &mut S, reply: &[u8]) {
    let _ = timeout(ANSWER_TIMEOUT, async {
        stream.write_all(reply).await?;
        stream.shutdown().await
    })
    .await;
}

async fn serve_dns(
    sock: UdpSocket,
    config: Arc<Config>,
    interactions: Arc<Interactions>,
) -> io::Result<()> {
    let mut buf = [0u8; DNS_BUF];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(got) => got,
            Err(e) => {
                refused("reading a DNS query", &e).await;
                continue;
            }
        };
        let Some(query) = dns::parse_query(&buf[..n]) else {
            continue;
        };
        let token = token_of(&query.name, &config.domain);
        interactions.record(
            Protocol::Dns,
            src.ip().to_string(),
            token,
            query.name.clone(),
        );
        let reply = dns::build_response(&query, &buf[..n], config.answer_ip, 60);
        let _ = sock.send_to(&reply, src).await;
    }
}

async fn serve_http(
    listener: TcpListener,
    room: Arc<Semaphore>,
    config: Arc<Config>,
    interactions: Arc<Interactions>,
) -> io::Result<()> {
    loop {
        let (mut stream, src, permit) = next(&listener, &room).await?;
        let config = config.clone();
        let interactions = interactions.clone();
        tokio::spawn(async move {
            let _permit = permit;
            capture_http(&mut stream, src, Protocol::Http, &config, &interactions).await;
            answer(&mut stream, http::ok_response()).await;
        });
    }
}

async fn serve_https(
    listener: TcpListener,
    room: Arc<Semaphore>,
    acceptor: TlsAcceptor,
    config: Arc<Config>,
    interactions: Arc<Interactions>,
) -> io::Result<()> {
    loop {
        let (stream, src, permit) = next(&listener, &room).await?;
        let acceptor = acceptor.clone();
        let config = config.clone();
        let interactions = interactions.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(mut tls)) = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
                return;
            };
            capture_http(&mut tls, src, Protocol::Https, &config, &interactions).await;
            answer(&mut tls, http::ok_response()).await;
        });
    }
}

/// Reads one request head, records it, and leaves the reply to the caller.
async fn capture_http<S>(
    stream: &mut S,
    src: SocketAddr,
    protocol: Protocol,
    config: &Config,
    interactions: &Interactions,
) where
    S: AsyncRead + Unpin,
{
    let Some(bytes) = read_head(stream).await else {
        return;
    };
    let Some(head) = http::parse_head(&bytes) else {
        return;
    };
    let token = head
        .host
        .as_deref()
        .and_then(|host| token_of(host, &config.domain));
    interactions.record(protocol, src.ip().to_string(), token, head.raw);
}

async fn serve_poll(
    listener: TcpListener,
    config: Arc<Config>,
    interactions: Arc<Interactions>,
) -> io::Result<()> {
    let challenges = Arc::new(Challenges::default());
    let room = Arc::new(Semaphore::new(MAX_POLLS));
    loop {
        let (mut stream, _, permit) = next(&listener, &room).await?;
        let config = config.clone();
        let interactions = interactions.clone();
        let challenges = challenges.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let reply = match read_head(&mut stream)
                .await
                .and_then(|b| http::parse_head(&b))
            {
                Some(head) => poll_reply(&head, &config, &interactions, &challenges),
                None => http::not_found_response().to_vec(),
            };
            answer(&mut stream, &reply).await;
        });
    }
}

/// Builds the polling API's reply for one request.
///
/// `GET /challenge?client=<nonce>` answers `{"server": <nonce>, "proof":
/// <mac>}`. `GET /interactions?after=<id>&limit=<n>` must carry
/// `x-aegis-auth: <server nonce> <mac>` over both nonces and the exact
/// target; it answers the page's MAC on the first line and the page JSON
/// after it. The secret itself is never sent (ADR-0037 amendment).
fn poll_reply(
    head: &http::RequestHead,
    config: &Config,
    interactions: &Interactions,
    challenges: &Challenges,
) -> Vec<u8> {
    let (path, query) = head
        .target
        .split_once('?')
        .map_or((head.target.as_str(), ""), |(p, q)| (p, q));

    if path == "/health" {
        return http::json_response("{\"status\":\"ok\"}");
    }
    // An empty secret rejects every read, so the log is never open by accident.
    if config.secret.is_empty() {
        return http::unauthorized_response().to_vec();
    }
    if path == "/challenge" {
        let Some(client) = query_param(query, "client").filter(|c| auth::nonce_ok(c)) else {
            return http::unauthorized_response().to_vec();
        };
        let server = challenges.issue(&client);
        let proof = auth::server_proof(&config.secret, &client, &server);
        return http::json_response(&format!(
            "{{\"server\":\"{server}\",\"proof\":\"{proof}\"}}"
        ));
    }
    if path != "/interactions" {
        return http::not_found_response().to_vec();
    }

    let Some((server, answer)) = header(&head.raw, "x-aegis-auth")
        .and_then(|v| v.split_once(' ').map(|(s, a)| (s.to_owned(), a.to_owned())))
    else {
        return http::unauthorized_response().to_vec();
    };
    let Some(client) = challenges.take(&server) else {
        return http::unauthorized_response().to_vec();
    };
    if !auth::answer_ok(&config.secret, &client, &server, &head.target, &answer) {
        return http::unauthorized_response().to_vec();
    }

    let after = query_param(query, "after")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = query_param(query, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(POLL_PAGE)
        .clamp(1, POLL_PAGE);
    let page = interactions.page(after, limit, POLL_PAGE_BYTES);
    match serde_json::to_string(&page) {
        Ok(body) => {
            let mac = auth::page_mac(&config.secret, &server, body.as_bytes());
            http::page_response(&format!("{mac}\n{body}"))
        }
        Err(_) => http::not_found_response().to_vec(),
    }
}

/// Most callbacks in one poll answer.
const POLL_PAGE: usize = 200;
/// The most bytes of callbacks in one poll answer, measured as sent, under a
/// client's 256 KiB.
const POLL_PAGE_BYTES: usize = 192 * 1024;

/// Reads an HTTP request head from `stream`, stopping at the blank line, a
/// closed connection, the size cap or the time limit, which covers the whole
/// head and not each read: a byte every few seconds must not hold a
/// connection open for hours. Returns `None` on no bytes.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + HEAD_TIMEOUT;
    loop {
        match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break,
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_HEAD {
            break;
        }
    }
    buf.truncate(MAX_HEAD);
    (!buf.is_empty()).then_some(buf)
}

/// The value of a query parameter, read without percent-decoding (the client
/// nonce and the cursor are both URL-safe).
fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

/// A header value read from a raw request head, matched case-insensitively.
fn header(raw: &str, name: &str) -> Option<String> {
    raw.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Interactions;
    use std::net::Ipv4Addr;

    fn config() -> Config {
        Config {
            domain: "oob.example".into(),
            answer_ip: Ipv4Addr::new(1, 2, 3, 4),
            secret: "s3cret-s3cret-s3cret-s3cret-s3cret".into(),
            dns_port: 0,
            http_port: 0,
            https_port: 0,
            poll_addr: "127.0.0.1:0".parse().unwrap(),
            max_interactions: 100,
        }
    }

    fn head(target: &str, extra: &str) -> http::RequestHead {
        http::parse_head(format!("GET {target} HTTP/1.1\r\n{extra}\r\n").as_bytes()).unwrap()
    }

    const CLIENT: &str = "0123456789abcdef0123456789abcdef";

    /// Runs the challenge and one authenticated request; returns the reply.
    fn authed(target: &str, config: &Config, log: &Interactions) -> Vec<u8> {
        let challenges = Challenges::default();
        let reply = poll_reply(
            &head(&format!("/challenge?client={CLIENT}"), ""),
            config,
            log,
            &challenges,
        );
        let text = String::from_utf8_lossy(&reply).into_owned();
        let json: serde_json::Value =
            serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let server = json["server"].as_str().unwrap().to_owned();
        assert_eq!(
            json["proof"].as_str().unwrap(),
            auth::server_proof(&config.secret, CLIENT, &server)
        );
        let answer = auth::client_answer(&config.secret, CLIENT, &server, target);
        poll_reply(
            &head(target, &format!("X-Aegis-Auth: {server} {answer}\r\n")),
            config,
            log,
            &challenges,
        )
    }

    /// The page JSON of a reply, after checking its MAC.
    fn page_of(reply: &[u8]) -> serde_json::Value {
        let text = String::from_utf8_lossy(reply).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        let body = text.split("\r\n\r\n").nth(1).unwrap();
        let (mac, json) = body.split_once('\n').unwrap();
        assert_eq!(mac.len(), 64);
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn the_secret_is_never_sent_and_every_answer_is_checked() {
        let log = Interactions::new(10);
        log.record(
            Protocol::Dns,
            "1.1.1.1".into(),
            Some("abc".into()),
            "abc.oob.example".into(),
        );
        let challenges = Challenges::default();
        let unauthorised =
            |reply: Vec<u8>| String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 401");
        // No answer, the old secret header, a made-up nonce: all refused.
        assert!(unauthorised(poll_reply(
            &head("/interactions", ""),
            &config(),
            &log,
            &challenges
        )));
        assert!(unauthorised(poll_reply(
            &head(
                "/interactions",
                "X-Aegis-Secret: s3cret-s3cret-s3cret-s3cret-s3cret\r\n"
            ),
            &config(),
            &log,
            &challenges
        )));
        let fake = auth::client_answer(
            "s3cret-s3cret-s3cret-s3cret-s3cret",
            CLIENT,
            "ffff",
            "/interactions",
        );
        assert!(unauthorised(poll_reply(
            &head("/interactions", &format!("X-Aegis-Auth: ffff {fake}\r\n")),
            &config(),
            &log,
            &challenges
        )));
        // A bad client nonce gets no challenge.
        assert!(unauthorised(poll_reply(
            &head("/challenge?client=xyz", ""),
            &config(),
            &log,
            &challenges
        )));

        // A real exchange works once, for the target it was made for.
        let reply = poll_reply(
            &head(&format!("/challenge?client={CLIENT}"), ""),
            &config(),
            &log,
            &challenges,
        );
        let text = String::from_utf8_lossy(&reply).into_owned();
        assert!(!text.contains("s3cret-s3cret-s3cret-s3cret-s3cret"));
        let json: serde_json::Value =
            serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let server = json["server"].as_str().unwrap().to_owned();
        let target = "/interactions?after=0&limit=5";
        let answer = auth::client_answer(
            "s3cret-s3cret-s3cret-s3cret-s3cret",
            CLIENT,
            &server,
            target,
        );
        // For another target the answer is refused, and the nonce is spent.
        assert!(unauthorised(poll_reply(
            &head(
                "/interactions?after=0&limit=200",
                &format!("X-Aegis-Auth: {server} {answer}\r\n")
            ),
            &config(),
            &log,
            &challenges
        )));
        assert!(unauthorised(poll_reply(
            &head(target, &format!("X-Aegis-Auth: {server} {answer}\r\n")),
            &config(),
            &log,
            &challenges
        )));
        // A fresh one succeeds, with a page MAC the client can check.
        let reply = authed(target, &config(), &log);
        let text = String::from_utf8_lossy(&reply).into_owned();
        assert!(text.contains("\"token\":\"abc\""));
        assert!(text.contains("\"instance\":"));
        assert!(!text.contains("s3cret-s3cret-s3cret-s3cret-s3cret"));
    }

    #[test]
    fn pages_carry_a_mac_over_their_body() {
        let log = Interactions::new(10);
        log.record(
            Protocol::Http,
            "2.2.2.2".into(),
            Some("tok".into()),
            "GET /".into(),
        );
        let challenges = Challenges::default();
        let reply = poll_reply(
            &head(&format!("/challenge?client={CLIENT}"), ""),
            &config(),
            &log,
            &challenges,
        );
        let text = String::from_utf8_lossy(&reply).into_owned();
        let json: serde_json::Value =
            serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let server = json["server"].as_str().unwrap().to_owned();
        let answer = auth::client_answer(
            "s3cret-s3cret-s3cret-s3cret-s3cret",
            CLIENT,
            &server,
            "/interactions",
        );
        let reply = poll_reply(
            &head(
                "/interactions",
                &format!("X-Aegis-Auth: {server} {answer}\r\n"),
            ),
            &config(),
            &log,
            &challenges,
        );
        let text = String::from_utf8_lossy(&reply).into_owned();
        let body = text.split("\r\n\r\n").nth(1).unwrap();
        let (mac, page) = body.split_once('\n').unwrap();
        assert_eq!(
            mac,
            auth::page_mac(
                "s3cret-s3cret-s3cret-s3cret-s3cret",
                &server,
                page.as_bytes()
            )
        );
    }

    #[test]
    fn health_needs_no_secret() {
        let log = Interactions::new(10);
        let reply = poll_reply(
            &head("/health", ""),
            &config(),
            &log,
            &Challenges::default(),
        );
        assert!(String::from_utf8_lossy(&reply).contains("\"status\":\"ok\""));
    }

    #[test]
    fn an_empty_secret_rejects_everything() {
        let mut c = config();
        c.secret = String::new();
        let log = Interactions::new(10);
        let reply = poll_reply(
            &head(&format!("/challenge?client={CLIENT}"), ""),
            &c,
            &log,
            &Challenges::default(),
        );
        assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 401"));
    }

    #[test]
    fn the_after_cursor_filters() {
        let log = Interactions::new(10);
        log.record(Protocol::Dns, "a".into(), None, "one".into());
        log.record(Protocol::Dns, "b".into(), None, "two".into());
        let page = page_of(&authed("/interactions?after=1", &config(), &log));
        let text = page.to_string();
        assert!(text.contains("two"));
        assert!(!text.contains("one"));
    }

    #[test]
    fn pages_stay_under_the_size_a_client_reads_and_say_what_was_dropped() {
        let log = Interactions::new(5);
        for n in 0..8 {
            log.record(Protocol::Http, "a".into(), None, "A".repeat(40 * 1024 + n));
        }
        // Three were dropped from the front: a client at 0 missed them.
        let page = log.page(0, 200, POLL_PAGE_BYTES);
        assert_eq!(page.oldest, 4);
        assert!(
            page.interactions
                .iter()
                .all(|i| i.detail.len() <= crate::store::PAGE_DETAIL)
        );
        let reply = authed("/interactions?after=0&limit=2", &config(), &log);
        assert!(reply.len() < 256 * 1024);
        let page = page_of(&reply);
        assert_eq!(page["interactions"].as_array().unwrap().len(), 2);
        assert_eq!(page["more"], true);
        // A flood of large callbacks still pages under the cap.
        let big = Interactions::new(100);
        for _ in 0..60 {
            big.record(Protocol::Http, "a".into(), None, "B".repeat(8 * 1024));
        }
        let reply = authed("/interactions", &config(), &big);
        assert!(reply.len() < 256 * 1024, "{}", reply.len());
    }

    /// Re-review RR-1: JSON writes a control character as six bytes and a
    /// quote or backslash as two, so a page must be measured as it is sent.
    #[test]
    fn pages_measured_as_json_stay_under_the_cap_with_escape_heavy_callbacks() {
        let log = Interactions::new(200);
        for n in 0..40 {
            let detail = match n % 3 {
                0 => "\u{1}".repeat(8 * 1024),
                1 => "\"".repeat(8 * 1024),
                _ => "\\\u{7f}\u{202e}".repeat(2 * 1024),
            };
            log.record(Protocol::Http, "203.0.113.9".into(), None, detail);
        }
        let reply = authed("/interactions?after=0&limit=200", &config(), &log);
        assert!(reply.len() < 256 * 1024, "{}", reply.len());
        let page = page_of(&reply);
        assert_eq!(page["more"], true);
        assert!(!page["interactions"].as_array().unwrap().is_empty());
    }
}
