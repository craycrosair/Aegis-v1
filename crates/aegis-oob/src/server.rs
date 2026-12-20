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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::http;
use crate::store::{Interactions, Protocol, token_of};
use crate::{Config, dns};

/// Longest a single callback connection is read before it is answered.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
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

/// Runs the four listeners until the process ends. It returns only on a fatal
/// accept error from one of the TCP listeners.
pub async fn run(
    bound: Bound,
    config: Config,
    interactions: Arc<Interactions>,
    tls: Arc<ServerConfig>,
) -> io::Result<()> {
    let config = Arc::new(config);
    let acceptor = TlsAcceptor::from(tls);

    let dns_task = tokio::spawn(serve_dns(bound.dns, config.clone(), interactions.clone()));
    let http_task = tokio::spawn(serve_http(bound.http, config.clone(), interactions.clone()));
    let https_task = tokio::spawn(serve_https(
        bound.https,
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

async fn serve_dns(
    sock: UdpSocket,
    config: Arc<Config>,
    interactions: Arc<Interactions>,
) -> io::Result<()> {
    let mut buf = [0u8; DNS_BUF];
    loop {
        let (n, src) = sock.recv_from(&mut buf).await?;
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
    config: Arc<Config>,
    interactions: Arc<Interactions>,
) -> io::Result<()> {
    loop {
        let (mut stream, src) = listener.accept().await?;
        let config = config.clone();
        let interactions = interactions.clone();
        tokio::spawn(async move {
            capture_http(&mut stream, src, Protocol::Http, &config, &interactions).await;
            let _ = stream.write_all(http::ok_response()).await;
            let _ = stream.shutdown().await;
        });
    }
}

async fn serve_https(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    config: Arc<Config>,
    interactions: Arc<Interactions>,
) -> io::Result<()> {
    loop {
        let (stream, src) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let config = config.clone();
        let interactions = interactions.clone();
        tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(stream).await else {
                return;
            };
            capture_http(&mut tls, src, Protocol::Https, &config, &interactions).await;
            let _ = tls.write_all(http::ok_response()).await;
            let _ = tls.shutdown().await;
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
    loop {
        let (mut stream, _) = listener.accept().await?;
        let config = config.clone();
        let interactions = interactions.clone();
        tokio::spawn(async move {
            let reply = match read_head(&mut stream)
                .await
                .and_then(|b| http::parse_head(&b))
            {
                Some(head) => poll_reply(&head, &config, &interactions),
                None => http::not_found_response().to_vec(),
            };
            let _ = stream.write_all(&reply).await;
            let _ = stream.shutdown().await;
        });
    }
}

/// Builds the polling API's reply for one request.
fn poll_reply(head: &http::RequestHead, config: &Config, interactions: &Interactions) -> Vec<u8> {
    let (path, query) = head
        .target
        .split_once('?')
        .map_or((head.target.as_str(), ""), |(p, q)| (p, q));

    if path == "/health" {
        return http::json_response("{\"status\":\"ok\"}");
    }
    if path != "/interactions" {
        return http::not_found_response().to_vec();
    }

    // The secret travels in a header only, so it stays out of proxy logs and
    // shell history.
    let supplied = header(&head.raw, "x-aegis-secret");
    if !secret_matches(supplied.as_deref(), &config.secret) {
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
        Ok(body) => http::json_response(&body),
        Err(_) => http::not_found_response().to_vec(),
    }
}

/// Most callbacks in one poll answer.
const POLL_PAGE: usize = 200;
/// About the most detail bytes in one poll answer, under a client's 256 KiB.
const POLL_PAGE_BYTES: usize = 192 * 1024;

/// Whether the supplied secret equals the configured one, compared in time
/// that does not depend on where they differ. An empty configured secret
/// rejects every request, so the log is never open by accident.
fn secret_matches(supplied: Option<&str>, configured: &str) -> bool {
    let Some(supplied) = supplied else {
        return false;
    };
    if configured.is_empty() || supplied.len() != configured.len() {
        return false;
    }
    supplied
        .bytes()
        .zip(configured.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Reads an HTTP request head from `stream`, stopping at the blank line, a
/// closed connection, the size cap or the timeout. Returns `None` on no bytes.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    loop {
        match timeout(READ_TIMEOUT, stream.read(&mut chunk)).await {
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

/// The value of a query parameter, read without percent-decoding (the secret
/// and the cursor are both URL-safe).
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
            secret: "s3cret".into(),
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

    #[test]
    fn poll_needs_the_secret() {
        let log = Interactions::new(10);
        log.record(
            Protocol::Dns,
            "1.1.1.1".into(),
            Some("abc".into()),
            "abc.oob.example".into(),
        );
        let no_secret = poll_reply(&head("/interactions", ""), &config(), &log);
        assert!(String::from_utf8_lossy(&no_secret).starts_with("HTTP/1.1 401"));
        let wrong = poll_reply(
            &head("/interactions", "X-Aegis-Secret: nope"),
            &config(),
            &log,
        );
        assert!(String::from_utf8_lossy(&wrong).starts_with("HTTP/1.1 401"));
        // The secret in the query is not accepted.
        let wrong = poll_reply(&head("/interactions?secret=s3cret", ""), &config(), &log);
        assert!(String::from_utf8_lossy(&wrong).starts_with("HTTP/1.1 401"));
    }

    #[test]
    fn poll_returns_interactions_with_the_right_secret() {
        let log = Interactions::new(10);
        log.record(
            Protocol::Http,
            "2.2.2.2".into(),
            Some("tok".into()),
            "GET /".into(),
        );
        let reply = poll_reply(
            &head("/interactions", "X-Aegis-Secret: s3cret"),
            &config(),
            &log,
        );
        let text = String::from_utf8_lossy(&reply);
        assert!(text.starts_with("HTTP/1.1 200"));
        assert!(text.contains("\"token\":\"tok\""));
        assert!(text.contains("\"instance\":"));
    }

    #[test]
    fn poll_accepts_the_secret_in_a_header() {
        let log = Interactions::new(10);
        let reply = poll_reply(
            &head("/interactions", "X-Aegis-Secret: s3cret"),
            &config(),
            &log,
        );
        assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn health_needs_no_secret() {
        let log = Interactions::new(10);
        let reply = poll_reply(&head("/health", ""), &config(), &log);
        assert!(String::from_utf8_lossy(&reply).contains("\"status\":\"ok\""));
    }

    #[test]
    fn an_empty_secret_rejects_everything() {
        let mut c = config();
        c.secret = String::new();
        let log = Interactions::new(10);
        let reply = poll_reply(&head("/interactions", "X-Aegis-Secret: "), &c, &log);
        assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 401"));
    }

    #[test]
    fn the_after_cursor_filters() {
        let log = Interactions::new(10);
        log.record(Protocol::Dns, "a".into(), None, "one".into());
        log.record(Protocol::Dns, "b".into(), None, "two".into());
        let reply = poll_reply(
            &head("/interactions?after=1", "X-Aegis-Secret: s3cret"),
            &config(),
            &log,
        );
        let text = String::from_utf8_lossy(&reply);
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
        let reply = poll_reply(
            &head("/interactions?after=0&limit=2", "X-Aegis-Secret: s3cret"),
            &config(),
            &log,
        );
        assert!(reply.len() < 256 * 1024);
        let body = String::from_utf8_lossy(&reply);
        let json = body.split("\r\n\r\n").nth(1).unwrap();
        let page: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(page["interactions"].as_array().unwrap().len(), 2);
        assert_eq!(page["more"], true);
        // A flood of large callbacks still pages under the cap.
        let big = Interactions::new(100);
        for _ in 0..60 {
            big.record(Protocol::Http, "a".into(), None, "B".repeat(8 * 1024));
        }
        let reply = poll_reply(
            &head("/interactions", "X-Aegis-Secret: s3cret"),
            &config(),
            &big,
        );
        assert!(reply.len() < 256 * 1024, "{}", reply.len());
    }
}
