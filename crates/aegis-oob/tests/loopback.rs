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

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use aegis_oob::auth;
use aegis_oob::store::Interactions;
use aegis_oob::{Config, server, tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

fn config() -> Config {
    Config {
        domain: "oob.example".into(),
        answer_ip: Ipv4Addr::new(203, 0, 113, 9),
        secret: "test-secret-test-secret-test-secret".into(),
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
