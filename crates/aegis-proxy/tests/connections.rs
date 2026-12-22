// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Connections that do not go to plan: an HTTP/2 server that closes while
//! exchanges are open, a browser that leaves, a proxy that stops, and `ws://`
//! opened the way browsers open it, through CONNECT.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::time::Duration;

use aegis_model::{RuleAction, Scheme};
use aegis_proxy::{Decision, Direction};
use bytes::Bytes;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SOON: Duration = Duration::from_secs(10);

async fn first_held(running: &Running) -> u64 {
    for _ in 0..400 {
        if let Some(held) = running.intercept.list().into_iter().next() {
            return held.id;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("nothing was held");
}

/// An HTTP/2 server that answers with `body` and closes the connection:
/// `after` that long idle, or right after each answer when that is zero.
async fn closing_h2_origin(
    tls: tokio_rustls::TlsAcceptor,
    after: Duration,
    body: &'static [u8],
) -> u16 {
    let (listener, port) = loopback_listener().await;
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
                let mut closing = false;
                loop {
                    tokio::select! {
                        next = connection.accept() => {
                            let Some(Ok((_, mut respond))) = next else { return };
                            let head = http::Response::builder().status(200).body(()).unwrap();
                            let mut out = respond.send_response(head, false).unwrap();
                            let _ = out.send_data(Bytes::from_static(body), true);
                            if after.is_zero() {
                                connection.graceful_shutdown();
                            }
                        }
                        () = tokio::time::sleep(after), if !after.is_zero() && !closing => {
                            closing = true;
                            connection.graceful_shutdown();
                        }
                    }
                }
            });
        }
    });
    port
}

async fn h2_browser(running: &Running, authority: &str) -> h2::client::SendRequest<Bytes> {
    let (tunnel, _) = connect(running.proxy.address(), authority).await;
    let tls = tls_via(
        tunnel,
        running.ca.root_der(),
        "a.test",
        &[b"h2", b"http/1.1"],
    )
    .await
    .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender.ready().await.unwrap()
}

fn get(authority: &str, path: &str) -> http::Request<()> {
    http::Request::get(format!("https://{authority}{path}"))
        .body(())
        .unwrap()
}

async fn body_of(mut body: h2::RecvStream) -> Result<Vec<u8>, h2::Error> {
    let mut all = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        let _ = body.flow_control().release_capacity(chunk.len());
        all.extend_from_slice(&chunk);
    }
    Ok(all)
}

/// E-2: a server's idle timeout, often about a minute, is shorter than an
/// operator's thinking time. Forwarding must still send the request.
#[tokio::test]
async fn a_request_held_past_an_http2_servers_idle_close_is_still_sent() {
    let origins = Origins::new();
    let idle = Duration::from_millis(300);
    let port = closing_h2_origin(origins.tls("a.test", &[b"h2"]), idle, b"hello").await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");
    running.intercept.set(true, false);
    let mut browser = h2_browser(&running, &authority).await;
    let (response, _) = browser
        .send_request(get(&authority, "/held"), true)
        .unwrap();
    let id = first_held(&running).await;
    tokio::time::sleep(idle * 4).await;
    assert!(running.intercept.decide(id, Decision::Forward).is_ok());
    let response = tokio::time::timeout(SOON, response).await.unwrap().unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(body_of(response.into_body()).await.unwrap(), b"hello");
    let done = running.history.completed(1).await;
    assert_eq!(done[0].1.status, Some(200));
    assert_eq!(done[0].1.error, None);
}

/// E-2: the response has arrived already; the server going away afterwards
/// must not take it from the operator.
#[tokio::test]
async fn a_response_held_past_an_http2_servers_idle_close_is_still_delivered() {
    let origins = Origins::new();
    let idle = Duration::from_millis(300);
    let port = closing_h2_origin(origins.tls("a.test", &[b"h2"]), idle, b"hello").await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");
    running.intercept.set(false, true);
    let mut browser = h2_browser(&running, &authority).await;
    let (response, _) = browser
        .send_request(get(&authority, "/held"), true)
        .unwrap();
    let id = first_held(&running).await;
    tokio::time::sleep(idle * 4).await;
    assert!(running.intercept.decide(id, Decision::Forward).is_ok());
    let response = tokio::time::timeout(SOON, response).await.unwrap().unwrap();
    assert_eq!(body_of(response.into_body()).await.unwrap(), b"hello");
    assert_eq!(running.history.completed(1).await[0].1.status, Some(200));
}

/// E-2: a server that retires its connection right after answering. Every
/// response reaches the browser whole and every history row is complete.
#[tokio::test]
async fn responses_survive_an_http2_server_that_closes_after_each() {
    static BODY: [u8; 300_000] = [b'x'; 300_000];
    let origins = Origins::new();
    let tls = origins.tls("a.test", &[b"h2"]);
    let port = closing_h2_origin(tls, Duration::ZERO, &BODY).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");
    for n in 0..20 {
        let mut browser = h2_browser(&running, &authority).await;
        let (response, _) = browser.send_request(get(&authority, "/x"), true).unwrap();
        let response = tokio::time::timeout(SOON, response).await.unwrap().unwrap();
        let body = body_of(response.into_body()).await;
        assert_eq!(body.map(|b| b.len()).unwrap(), BODY.len(), "load {n}");
    }
    for (_, response) in running.history.completed(20).await {
        assert_eq!(response.error, None);
        assert_eq!(response.body.unwrap().size, BODY.len() as u64);
    }
}

/// An HTTP/2 server that reads requests and never answers.
async fn silent_h2_origin(tls: tokio_rustls::TlsAcceptor) -> u16 {
    let (listener, port) = loopback_listener().await;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let stream = tls.accept(stream).await.unwrap();
                let mut connection = h2::server::handshake(stream).await.unwrap();
                let mut waiting = Vec::new();
                while let Some(Ok(pair)) = connection.accept().await {
                    waiting.push(pair);
                }
            });
        }
    });
    port
}

async fn begun(running: &Running, n: usize) {
    for _ in 0..400 {
        if running.history.count() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("history never reached {n} rows");
}

/// E-2: however a stream ends, its history row says how.
#[tokio::test]
async fn a_history_row_is_completed_when_the_browser_leaves_or_the_proxy_stops() {
    let origins = Origins::new();
    let port = silent_h2_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");

    // The browser cancels one request, as when a page is left.
    let mut browser = h2_browser(&running, &authority).await;
    let (response, _) = browser.send_request(get(&authority, "/a"), true).unwrap();
    begun(&running, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(response);
    let done = running.history.completed(1).await;
    let error = done[0].1.error.clone().unwrap();
    assert!(error.contains("browser cancelled"), "{error}");

    // The browser closes the whole connection.
    let (tunnel, _) = connect(running.proxy.address(), &authority).await;
    let tls = tls_via(tunnel, running.ca.root_der(), "a.test", &[b"h2"])
        .await
        .unwrap();
    let (sender, connection) = h2::client::handshake(tls).await.unwrap();
    let connection = tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut sender = sender.ready().await.unwrap();
    let _response = sender.send_request(get(&authority, "/b"), true).unwrap();
    begun(&running, 2).await;
    connection.abort();
    let done = running.history.completed(2).await;
    assert!(done[1].1.error.is_some());

    // The proxy stops, over HTTP/2 and over HTTP/1.1.
    let mut browser = h2_browser(&running, &authority).await;
    let _response = browser.send_request(get(&authority, "/c"), true).unwrap();
    begun(&running, 3).await;
    let (listener, plain) = loopback_listener().await;
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf).await;
        // The head and a part of the body, then nothing.
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
            .await;
        let _ = stream.read(&mut buf).await;
    });
    let mut http1 = dial(running.proxy.address()).await;
    let request = format!("GET http://a.test:{plain}/d HTTP/1.1\r\nHost: a.test:{plain}\r\n\r\n");
    http1.write_all(request.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    assert!(http1.read(&mut buf).await.unwrap() > 0);
    running.proxy.stop().await;
    let done = running.history.completed(4).await;
    let ends: Vec<_> = done[2..]
        .iter()
        .map(|(request, response)| {
            let error = response.error.clone().unwrap();
            assert!(error.contains("proxy stopped"), "{error}");
            (request.path.as_str(), response.status)
        })
        .collect();
    // What was known of the answer is kept.
    assert_eq!(ends, [("/c", None), ("/d", Some(200))]);
}

/// A masked WebSocket text frame, as a browser sends it.
fn frame(text: &[u8]) -> Vec<u8> {
    let key = [0x11, 0x22, 0x33, 0x44];
    let mut frame = vec![0x81, 0x80 | u8::try_from(text.len()).unwrap()];
    frame.extend_from_slice(&key);
    frame.extend(text.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    frame
}

/// Opens `ws://` through CONNECT and reads the server's 101.
async fn browser_websocket(running: &Running, port: u16) -> TcpStream {
    let authority = format!("a.test:{port}");
    let (mut stream, answer) = connect(running.proxy.address(), &authority).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let request = format!(
        "GET /ws?x=1 HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nOrigin: http://{authority}\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\
         Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));
    stream
}

async fn websocket_origin(origins: &Origins, tls: bool) -> Origin {
    let tls = tls.then(|| origins.tls("a.test", &[b"http/1.1"]));
    h1_origin(tls, |_| {
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            .to_vec()
    })
    .await
}

/// E-3, owner test F1: a browser opens `ws://` with CONNECT and then a plain
/// HTTP upgrade. The upgrade and its messages are recorded, and there is no
/// row for the CONNECT.
#[tokio::test]
async fn a_browsers_plain_websocket_is_recorded() {
    let origins = Origins::new();
    let origin = websocket_origin(&origins, false).await;
    let running = start(&origins, &["a.test"], true).await;
    let mut stream = browser_websocket(&running, origin.port).await;
    let sent = frame(b"hello");
    stream.write_all(&sent).await.unwrap();
    let mut echoed = vec![0u8; sent.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, sent);
    drop(stream);

    let done = running.history.completed(1).await;
    let (request, response) = &done[0];
    assert_eq!(
        (request.method.as_str(), request.path.as_str()),
        ("GET", "/ws?x=1")
    );
    assert_eq!((request.scheme, request.port), (Scheme::Http, origin.port));
    assert_eq!(response.status, Some(101));
    for _ in 0..400 {
        if !running.history.ws_done.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let messages = running.history.ws.lock().unwrap().clone();
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().all(|(_, m)| m.data == b"hello"));
    assert_eq!(running.history.count(), 1);
}

/// E-3, owner test P3-ws-intercept: with WebSocket hold on, nothing reaches
/// the server before the operator decides, and what they typed is sent.
#[tokio::test]
async fn a_browsers_plain_websocket_message_is_held_and_edited() {
    let origins = Origins::new();
    let origin = websocket_origin(&origins, false).await;
    let running = start(&origins, &["a.test"], true).await;
    running.intercept.set_websockets(true);
    let mut stream = browser_websocket(&running, origin.port).await;
    stream.write_all(&frame(b"hello")).await.unwrap();
    let id = first_held(&running).await;
    assert_eq!(running.intercept.list()[0].direction, Direction::WsToServer);
    let decision = Decision::Edited {
        text: b"changed".to_vec(),
        update_length: false,
    };
    assert!(running.intercept.decide(id, decision).is_ok());
    // The test server echoes the bytes it got, still masked. A server never
    // masks, so that is not a message Aegis can hold, and it is passed on.
    let mut echoed = [0u8; 2 + 4 + 7];
    tokio::time::timeout(SOON, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    let key: [u8; 4] = echoed[2..6].try_into().unwrap();
    let text: Vec<u8> = echoed[6..]
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % 4])
        .collect();
    assert_eq!(text, b"changed");
}

/// A scope rule for one scheme covers `ws://` or `wss://` alone. A tunnel is
/// read only when the scheme it carries is in scope.
#[tokio::test]
async fn a_tunnel_is_read_only_for_the_scheme_the_scope_names() {
    let origins = Origins::new();
    let origin = websocket_origin(&origins, false).await;
    let running = start(&origins, &["a.test"], true).await;
    let rule = |scheme| {
        let mut rule = lab("a.test");
        assert_eq!(rule.action, RuleAction::Include);
        rule.scheme = Some(scheme);
        rule
    };

    running.policy.set_rules(vec![rule(Scheme::Http)]);
    drop(browser_websocket(&running, origin.port).await);
    assert_eq!(running.history.completed(1).await[0].1.status, Some(101));

    // Now only https is named: the same connection passes by unrecorded.
    running.policy.set_rules(vec![rule(Scheme::Https)]);
    let mut stream = browser_websocket(&running, origin.port).await;
    stream.write_all(&frame(b"private")).await.unwrap();
    let mut echoed = [0u8; 13];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(running.history.count(), 1);
}
