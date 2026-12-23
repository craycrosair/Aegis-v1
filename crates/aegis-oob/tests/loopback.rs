// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Drives the server over loopback on ephemeral ports: a DNS lookup and an
//! HTTP callback both land, and the polling API hands them back only with the
//! right secret. The HTTPS listener shares the same `capture_http` path (which
//! the HTTP leg exercises) and its TLS configuration is checked in `tls`; it is
//! left out of this end-to-end driver because completing a handshake from a
//! client would mean installing a certificate verifier that accepts anything,
//! which the threat model forbids anywhere (SR-09).

// This test is a client of the loopback server under test: it opens outbound
// sockets to the ephemeral ports the server bound. The app's socket guards
// (ADR-0003, ADR-0016) are about product code, not a test driving the server.
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::io::BufRead;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aegis_oob::auth;
use aegis_oob::store::Interactions;
use aegis_oob::{Config, server, tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Far longer than anything here takes, even on a machine busy with other
/// tests; a test that gets this far has failed.
const LONG: Duration = Duration::from_secs(30);

fn config() -> Config {
    Config {
        domain: "oob.example".into(),
        answer_ip: Ipv4Addr::new(203, 0, 113, 9),
        secret: "test-secret-test-secret-test-secret".into(),
        bind: Ipv4Addr::UNSPECIFIED.into(),
        dns_port: 0,
        http_port: 0,
        https_port: 0,
        poll_addr: "127.0.0.1:0".parse().unwrap(),
        max_interactions: 100,
    }
}

/// A wire-format A query for `name`.
fn dns_query(name: &str) -> Vec<u8> {
    let mut q = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // A
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

async fn get(addr: std::net::SocketAddr, target: &str, extra: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {target} HTTP/1.1\r\nHost: poll\r\n{extra}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// One page through the challenge-response, as a client does it; the page's
/// MAC is checked. Returns the whole reply.
async fn poll(addr: std::net::SocketAddr, target: &str, secret: &str) -> String {
    let client = "00112233445566778899aabbccddeeff";
    let challenge = get(addr, &format!("/challenge?client={client}"), "").await;
    let Some(json) = challenge.split("\r\n\r\n").nth(1) else {
        return challenge;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(json) else {
        return challenge;
    };
    let server = json["server"].as_str().unwrap().to_owned();
    if json["proof"].as_str() != Some(&auth::server_proof(secret, client, &server)) {
        return "proof refused".to_owned();
    }
    let answer = auth::client_answer(secret, client, &server, target);
    let reply = get(
        addr,
        target,
        &format!("X-Aegis-Auth: {server} {answer}\r\n"),
    )
    .await;
    if let Some(body) = reply.split("\r\n\r\n").nth(1)
        && let Some((mac, page)) = body.split_once('\n')
    {
        assert_eq!(mac, auth::page_mac(secret, &server, page.as_bytes()));
    }
    reply
}

#[tokio::test]
async fn callbacks_land_and_the_poll_api_returns_them() {
    let config = config();
    let tls = tls::server_config(&config.domain).unwrap();
    let bound = server::bind(&config).await.unwrap();
    let addrs = bound.addrs;
    let interactions = Arc::new(Interactions::new(config.max_interactions));
    tokio::spawn(server::run(bound, config, interactions, tls));

    // DNS: a lookup under the domain is answered with the configured address.
    let udp = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    udp.send_to(&dns_query("dnsprobe.oob.example"), addrs.dns)
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[n - 4..n], &[203, 0, 113, 9], "A record address");

    // HTTP: a callback with a host under the domain is recorded and answered.
    let mut http = TcpStream::connect(addrs.http).await.unwrap();
    http.write_all(b"GET /h HTTP/1.1\r\nHost: httpprobe.oob.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), http.read_to_end(&mut got)).await;
    assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 200"));

    // Poll until both callbacks are visible (capture runs in spawned tasks).
    let mut body = String::new();
    for _ in 0..50 {
        body = poll(
            addrs.poll,
            "/interactions",
            "test-secret-test-secret-test-secret",
        )
        .await;
        if body.contains("dnsprobe") && body.contains("httpprobe") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(body.contains("dnsprobe"), "DNS callback: {body}");
    assert!(body.contains("httpprobe"), "HTTP callback: {body}");
    assert!(body.contains("\"token\":\"dnsprobe\""), "DNS token: {body}");
    assert!(
        body.contains("\"protocol\":\"http\""),
        "HTTP protocol: {body}"
    );

    // A client with the wrong secret refuses the server's proof and sends
    // nothing more; the secret itself is never on the wire.
    let denied = poll(addrs.poll, "/interactions", "wrong").await;
    assert_eq!(denied, "proof refused");
    let raw = get(
        addrs.poll,
        "/interactions",
        "X-Aegis-Secret: test-secret-test-secret-test-secret\r\n",
    )
    .await;
    assert!(raw.starts_with("HTTP/1.1 401"), "{raw}");
}

/// Re-review RR-1 against the real listeners: request heads full of
/// characters JSON escapes still come back in answers under the client's
/// 256 KiB, page after page.
#[tokio::test]
async fn escape_heavy_callbacks_page_under_what_a_client_reads() {
    let config = config();
    let tls = tls::server_config(&config.domain).unwrap();
    let bound = server::bind(&config).await.unwrap();
    let addrs = bound.addrs;
    let interactions = Arc::new(Interactions::new(config.max_interactions));
    tokio::spawn(server::run(bound, config, interactions.clone(), tls));

    let filler = "\u{1}\"".repeat(3900);
    for n in 0..40 {
        let mut http = TcpStream::connect(addrs.http).await.unwrap();
        let req = format!("GET /{n} HTTP/1.1\r\nHost: x.oob.example\r\nX: {filler}\r\n\r\n");
        http.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), http.read_to_end(&mut got)).await;
    }
    for _ in 0..50 {
        if interactions.len() == 40 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(interactions.len(), 40);

    let mut after = 0u64;
    let mut seen = 0;
    for _ in 0..40 {
        let reply = poll(
            addrs.poll,
            &format!("/interactions?after={after}&limit=200"),
            "test-secret-test-secret-test-secret",
        )
        .await;
        assert!(reply.len() < 256 * 1024, "{}", reply.len());
        let body = reply.split("\r\n\r\n").nth(1).unwrap();
        let page: serde_json::Value =
            serde_json::from_str(body.split_once('\n').unwrap().1).unwrap();
        let list = page["interactions"].as_array().unwrap();
        seen += list.len();
        after = list.last().map_or(after, |i| i["id"].as_u64().unwrap());
        if page["more"] == false {
            break;
        }
    }
    assert_eq!(seen, 40);
}

/// A server of its own process, stopped when the test ends.
struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// E-16: running out of files is a bad moment, not the end: the log is kept
/// and callbacks are taken again as soon as there is room. The limit is set
/// low for a server of its own, so this test's process keeps its files.
#[tokio::test]
async fn the_server_outlives_running_out_of_files() {
    let secret = "test-secret-test-secret-test-secret";
    let child = std::process::Command::new("sh")
        .args(["-c", "ulimit -n 40; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_aegis-oob"))
        .args(["--domain", "oob.example", "--answer-ip", "203.0.113.9"])
        .args(["--secret", secret, "--poll-addr", "127.0.0.1:0"])
        .args(["--dns-port", "0", "--http-port", "0", "--https-port", "0"])
        .env("NO_COLOR", "1")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server(child);
    let (tell, mut log) = tokio::sync::mpsc::unbounded_channel();
    let lines = std::io::BufReader::new(server.0.stderr.take().unwrap()).lines();
    std::thread::spawn(move || {
        for line in lines.map_while(Result::ok) {
            let _ = tell.send(line);
        }
    });
    let started = log.recv().await.unwrap();
    let address = |name: &str| -> SocketAddr {
        let mut words = started.split_whitespace();
        let of = words.find_map(|w| w.strip_prefix(name)?.strip_prefix('='));
        let bound: SocketAddr = of.unwrap().parse().unwrap();
        SocketAddr::from((Ipv4Addr::LOCALHOST, bound.port()))
    };
    let (http, poll_addr) = (address("http"), address("poll"));
    let callback = async |name: &str| {
        let mut s = TcpStream::connect(http).await.unwrap();
        let request = format!("GET / HTTP/1.1\r\nHost: {name}.oob.example\r\n\r\n");
        s.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        let read = tokio::time::timeout(LONG, s.read_to_end(&mut answer));
        read.await.unwrap().unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200"), "{name}");
    };
    callback("before").await;
    let mut idle = Vec::new();
    for _ in 0..60 {
        idle.push(TcpStream::connect(http).await.unwrap());
    }
    // It meets the limit and says so.
    let said = async {
        while let Some(line) = log.recv().await {
            if line.contains("trying again") {
                return;
            }
        }
        panic!("the server ended");
    };
    tokio::time::timeout(LONG, said)
        .await
        .expect("the limit was met");
    drop(idle);
    callback("after").await;
    assert!(server.0.try_wait().unwrap().is_none(), "still running");
    let page = poll(poll_addr, "/interactions", secret).await;
    assert!(page.contains("before") && page.contains("after"), "{page}");
}

/// E-16: a head sent a byte at a time, or a handshake that never comes, does
/// not hold a connection open.
#[tokio::test]
async fn a_connection_that_dawdles_is_closed() {
    let config = config();
    let tls = tls::server_config(&config.domain).unwrap();
    let bound = server::bind(&config).await.unwrap();
    let addrs = bound.addrs;
    let interactions = Arc::new(Interactions::new(config.max_interactions));
    tokio::spawn(server::run(bound, config, interactions.clone(), tls));

    // Before the server can start its own clock.
    let begun = std::time::Instant::now();
    let mut silent = TcpStream::connect(addrs.https).await.unwrap();
    let mut slow = TcpStream::connect(addrs.http).await.unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\nHost: slow.oob.example\r\nX: ")
        .await
        .unwrap();
    let closed = async {
        let _ = silent.read_to_end(&mut Vec::new()).await;
    };
    let (mut read, mut write) = slow.split();
    let drip = async {
        while write.write_all(b"x").await.is_ok() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let mut answer = Vec::new();
    let answered = async {
        tokio::select! {
            _ = read.read_to_end(&mut answer) => {}
            () = drip => {}
        }
    };
    let both = async { tokio::join!(closed, answered) };
    // Well over the 5 seconds a head and a handshake get, and well under the 30
    // of an answer, which must not be what closes them.
    let limit = Duration::from_secs(15);
    tokio::time::timeout(limit, both).await.expect("closed");
    assert!(begun.elapsed() >= Duration::from_secs(4));
    // What came is a callback all the same.
    assert_eq!(interactions.since(0)[0].token.as_deref(), Some("slow"));
}

/// E-17: a target often puts something of its own in front of the host it was
/// given. The callback still belongs to that host's token.
#[tokio::test]
async fn a_callback_with_labels_in_front_keeps_its_token() {
    let config = config();
    let tls = tls::server_config(&config.domain).unwrap();
    let bound = server::bind(&config).await.unwrap();
    let addrs = bound.addrs;
    let interactions = Arc::new(Interactions::new(config.max_interactions));
    tokio::spawn(server::run(bound, config, interactions.clone(), tls));

    let udp = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let name = "www-data.host-1.a1b2.oob.example";
    udp.send_to(&dns_query(name), addrs.dns).await.unwrap();
    let mut buf = [0u8; 512];
    tokio::time::timeout(LONG, udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let seen = &interactions.since(0)[0];
    assert_eq!(seen.token.as_deref(), Some("a1b2"));
    assert_eq!(seen.detail, name, "the whole name is kept");
}

/// Owner test 0.12.0: kept to one address, the callback ports are closed on
/// every other one of the machine. All of 127.0.0.0/8 is this machine on Linux.
#[tokio::test]
async fn the_callback_ports_keep_to_the_address_they_are_given() {
    let everywhere = server::bind(&config()).await.unwrap().addrs;
    for port in [everywhere.dns, everywhere.http, everywhere.https] {
        assert!(port.ip().is_unspecified());
    }
    let one = Ipv4Addr::new(127, 0, 0, 2);
    let config = Config {
        bind: one.into(),
        ..config()
    };
    let bound = server::bind(&config).await.unwrap();
    let addrs = bound.addrs;
    for port in [addrs.dns, addrs.http, addrs.https] {
        assert_eq!(port.ip(), one);
    }
    for port in [addrs.http.port(), addrs.https.port()] {
        assert!(TcpStream::connect((one, port)).await.is_ok());
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_err()
        );
    }
}
