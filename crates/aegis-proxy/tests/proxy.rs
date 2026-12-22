// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The proxy end to end on loopback: real TLS on both sides, real HTTP/1.1
//! and HTTP/2, the real egress layer and scope decisions.

mod support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use aegis_model::Scheme;
use aegis_proxy::repeater::{self, RepeaterError, RepeaterProtocol, RepeaterRequest};
use aegis_proxy::{Decision, Direction, Origin, RewriteRule, RewriteTarget};
use bytes::Bytes;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn held(running: &Running) -> Option<aegis_proxy::HeldSummary> {
    for _ in 0..200 {
        if let Some(first) = running.intercept.list().into_iter().next() {
            return Some(first);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    None
}

#[tokio::test]
async fn https_http1_is_intercepted_and_recorded() {
    let origins = Origins::new();
    let origin = h1_origin(Some(origins.tls("a.test", &[b"http/1.1"])), |_| {
        ok(
            "hello",
            &["Alt-Svc: h3=\":443\"", "Content-Type: text/plain"],
        )
    })
    .await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{}", origin.port);
    let (tunnel, answer) = connect(running.proxy.address(), &authority).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let mut tls = tls_via(
        tunnel,
        running.ca.root_der(),
        "a.test",
        &[b"h2", b"http/1.1"],
    )
    .await
    .unwrap();
    // The origin speaks HTTP/1.1 only, so the browser is offered that alone.
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    for path in ["/one", "/two"] {
        tls.write_all(format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let (head, body) = read_response(&mut tls).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(!head.to_ascii_lowercase().contains("alt-svc"), "{head}");
        assert_eq!(body, b"hello");
    }
    let done = running.history.completed(2).await;
    assert_eq!(done.len(), 2);
    let (request, response) = &done[1];
    assert_eq!(request.origin, Origin::Proxy);
    assert_eq!(request.scheme, Scheme::Https);
    assert_eq!(request.host, "a.test");
    assert_eq!(request.path, "/two");
    assert_eq!(response.status, Some(200));
    assert_eq!(response.mime.as_deref(), Some("text/plain"));
    assert_eq!(response.body.as_ref().unwrap().data, b"hello");
    // History keeps the response as the server sent it.
    assert!(String::from_utf8_lossy(response.head.as_ref().unwrap()).contains("Alt-Svc"));
    assert_eq!(origin.seen.requests().len(), 2);
    // One upstream connection served both requests.
    assert_eq!(origin.seen.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn https_http2_is_intercepted_and_recorded() {
    let origins = Origins::new();
    let origin = h2_origin(origins.tls("a.test", &[b"h2", b"http/1.1"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{}", origin.port);
    let (tunnel, _) = connect(running.proxy.address(), &authority).await;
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
    let mut sender = sender.ready().await.unwrap();
    for n in 0..3 {
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://{authority}/form?n={n}"))
            .body(())
            .unwrap();
        let (response, mut upload) = sender.send_request(request, false).unwrap();
        upload
            .send_data(Bytes::from(format!("body {n}")), true)
            .unwrap();
        let (parts, mut body) = response.await.unwrap().into_parts();
        assert_eq!(parts.status, 200);
        assert!(parts.headers.get("alt-svc").is_none());
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            data.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(data, format!("echo:body {n}").into_bytes());
    }
    let done = running.history.completed(3).await;
    let (request, response) = &done[2];
    assert_eq!(request.http_version, "HTTP/2");
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/form?n=2");
    assert_eq!(request.body.as_ref().unwrap().data, b"body 2");
    assert!(
        String::from_utf8_lossy(&request.head)
            .starts_with("POST /form?n=2 HTTP/2\r\nhost: a.test:")
    );
    assert_eq!(response.http_version.as_deref(), Some("HTTP/2"));
    assert_eq!(response.body.as_ref().unwrap().data, b"echo:body 2");
    assert_eq!(origin.seen.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn out_of_scope_https_is_tunnelled_untouched_and_not_recorded() {
    let origins = Origins::new();
    let origin = h1_origin(Some(origins.tls("b.test", &[b"http/1.1"])), |_| {
        ok("direct", &[])
    })
    .await;
    let running = start(&origins, &["a.test"], true).await;
    let (tunnel, answer) =
        connect(running.proxy.address(), &format!("b.test:{}", origin.port)).await;
    assert!(answer.starts_with("HTTP/1.1 200"));
    // The browser sees the origin's own certificate, not one from Aegis.
    let mut tls = tls_via(tunnel, origins.ca.root_der(), "b.test", &[b"http/1.1"])
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: b.test\r\n\r\n")
        .await
        .unwrap();
    let (_, body) = read_response(&mut tls).await;
    assert_eq!(body, b"direct");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(running.history.count(), 0);
}

#[tokio::test]
async fn a_dropped_request_never_reaches_the_server() {
    let origins = Origins::new();
    let origin = h1_origin(None, |_| ok("served", &[])).await;
    let running = start(&origins, &["a.test"], true).await;
    running.intercept.set(true, false);
    let address = running.proxy.address();
    let port = origin.port;
    let browser = tokio::spawn(async move {
        let mut stream = dial(address).await;
        stream
            .write_all(
                format!("GET http://a.test:{port}/secret HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        read_response(&mut stream).await
    });
    let summary = held(&running).await.expect("nothing was held");
    assert_eq!(summary.direction, Direction::Request);
    assert_eq!(summary.method, "GET");
    running
        .intercept
        .decide(summary.id, summary.held_at, Decision::Drop)
        .unwrap();
    let (head, _) = browser.await.unwrap();
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert_eq!(origin.seen.connections.load(Ordering::SeqCst), 0);
    let done = running.history.completed(1).await;
    assert!(done[0].1.error.is_some());
}

/// F-09: a request and its response held by the operator are recorded with
/// the hold apart from the total, so history never shows the operator's wait
/// as the server's time. An exchange that was not held has no hold time.
#[tokio::test]
async fn time_held_in_intercept_is_recorded_apart_from_the_total() {
    let origins = Origins::new();
    let origin = h1_origin(None, |_| ok("served", &[])).await;
    let running = start(&origins, &["a.test"], true).await;
    running.intercept.set(true, true);
    let address = running.proxy.address();
    let port = origin.port;
    let browser = tokio::spawn(async move {
        let mut stream = dial(address).await;
        stream
            .write_all(
                format!("GET http://a.test:{port}/held HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        read_response(&mut stream).await
    });
    let request = held(&running).await.expect("the request was not held");
    tokio::time::sleep(Duration::from_millis(400)).await;
    running
        .intercept
        .decide(request.id, request.held_at, Decision::Forward)
        .unwrap();
    let response = loop {
        let item = held(&running).await.expect("the response was not held");
        if item.direction == Direction::Response {
            break item;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    running
        .intercept
        .decide(response.id, response.held_at, Decision::Forward)
        .unwrap();
    let (head, _) = browser.await.unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let done = running.history.completed(1).await;
    let hold = done[0].1.hold_ms.expect("no hold time recorded");
    let total = done[0].1.duration_ms.unwrap();
    assert!(hold >= 700, "hold {hold} ms");
    assert!(total >= hold, "total {total} ms, hold {hold} ms");
    // The server answered at once: what is left is small.
    assert!(total - hold < 500, "total {total} ms, hold {hold} ms");

    // Interception off: nothing held, no hold time.
    running.intercept.set(false, false);
    let mut stream = dial(address).await;
    stream
        .write_all(
            format!("GET http://a.test:{port}/plain HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let (head, _) = read_response(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let done = running.history.completed(2).await;
    assert_eq!(done[1].1.hold_ms, None);
}

#[tokio::test]
async fn requests_and_responses_can_be_edited() {
    let origins = Origins::new();
    let origin = h1_origin(None, |request| {
        let text = String::from_utf8_lossy(request);
        ok(
            if text.contains("/edited") {
                "server saw edit"
            } else {
                "server saw original"
            },
            &[],
        )
    })
    .await;
    let running = start(&origins, &["a.test"], true).await;
    running.intercept.set(true, true);
    let address = running.proxy.address();
    let port = origin.port;
    let browser = tokio::spawn(async move {
        let mut stream = dial(address).await;
        stream
            .write_all(
                format!(
                    "GET http://a.test:{port}/original HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        read_response(&mut stream).await
    });
    let request = held(&running).await.expect("nothing was held");
    let text = running.intercept.get(request.id).unwrap().text;
    let edited = String::from_utf8(text)
        .unwrap()
        .replace("/original", "/edited");
    // An edit that changes the host is refused and stays held.
    let moved = edited.replace("a.test", "evil.test");
    assert!(
        running
            .intercept
            .decide(
                request.id,
                request.held_at,
                Decision::Edited {
                    text: moved.into_bytes(),
                    update_length: true
                }
            )
            .is_err()
    );
    running
        .intercept
        .decide(
            request.id,
            request.held_at,
            Decision::Edited {
                text: edited.into_bytes(),
                update_length: true,
            },
        )
        .unwrap();
    // Wait for the response to be held.
    let mut response = None;
    for _ in 0..200 {
        response = running
            .intercept
            .list()
            .into_iter()
            .find(|h| h.direction == Direction::Response);
        if response.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let response = response.unwrap();
    let text = String::from_utf8(running.intercept.get(response.id).unwrap().text).unwrap();
    assert!(text.ends_with("server saw edit"));
    let changed = text.replace("server saw edit", "changed by the operator");
    running
        .intercept
        .decide(
            response.id,
            response.held_at,
            Decision::Edited {
                text: changed.into_bytes(),
                update_length: true,
            },
        )
        .unwrap();
    let (_, body) = browser.await.unwrap();
    assert_eq!(body, b"changed by the operator");
    let done = running.history.completed(1).await;
    let (request, response) = &done[0];
    assert_eq!(request.path, "/edited");
    assert!(String::from_utf8_lossy(request.original.as_ref().unwrap()).contains("/original"));
    assert_eq!(
        response.body.as_ref().unwrap().data,
        b"changed by the operator"
    );
    assert!(response.original.is_some());
}

#[tokio::test]
async fn websocket_upgrades_are_carried_through() {
    let origins = Origins::new();
    let origin = h1_origin(None, |_| {
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            .to_vec()
    })
    .await;
    let running = start(&origins, &["a.test"], true).await;
    let mut stream = dial(running.proxy.address()).await;
    let port = origin.port;
    stream
        .write_all(
            format!(
                "GET http://a.test:{port}/ws HTTP/1.1\r\nHost: a.test:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));
    stream.write_all(b"frame bytes").await.unwrap();
    let mut echoed = [0u8; 11];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"frame bytes");
    let done = running.history.completed(1).await;
    assert_eq!(done[0].1.status, Some(101));
}

#[tokio::test]
async fn websocket_messages_are_recorded_in_both_directions() {
    let origins = Origins::new();
    // The origin echoes what it receives after the upgrade.
    let origin = h1_origin(None, |_| {
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            .to_vec()
    })
    .await;
    let running = start(&origins, &["a.test"], true).await;
    let mut stream = dial(running.proxy.address()).await;
    let port = origin.port;
    stream
        .write_all(
            format!(
                "GET http://a.test:{port}/ws HTTP/1.1\r\nHost: a.test:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
        head.push(byte[0]);
    }
    // A masked text frame, as a browser sends it.
    let payload = b"{\"op\":\"hello\"}";
    let key = [0x11, 0x22, 0x33, 0x44];
    let mut frame = vec![0x81, 0x80 | u8::try_from(payload.len()).unwrap()];
    frame.extend_from_slice(&key);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    stream.write_all(&frame).await.unwrap();
    let mut echoed = vec![0u8; frame.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    // Forwarded byte for byte, mask and all.
    assert_eq!(echoed, frame);
    drop(stream);

    let done = running.history.completed(1).await;
    assert_eq!(done[0].1.status, Some(101));
    assert!(
        done[0]
            .1
            .note
            .as_deref()
            .unwrap()
            .contains("messages are recorded")
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if !running.history.ws_done.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the connection's summary never came"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let ws = running.history.ws.lock().unwrap().clone();
    assert_eq!(ws.len(), 2, "{ws:?}");
    assert!(ws[0].1.from_client && !ws[1].1.from_client);
    for (id, m) in &ws {
        assert_eq!(*id, 1);
        assert_eq!(m.kind, aegis_http::WsKind::Text);
        assert_eq!(m.data, b"{\"op\":\"hello\"}");
    }
    let summary = running.history.ws_done.lock().unwrap()[0].1;
    assert_eq!((summary.recorded, summary.not_recorded), (2, 0));
}

#[tokio::test]
async fn sni_must_name_the_connect_host() {
    let origins = Origins::new();
    let origin = h1_origin(Some(origins.tls("a.test", &[b"http/1.1"])), |_| {
        ok("x", &[])
    })
    .await;
    let running = start(&origins, &["a.test", "other.test"], true).await;
    let (tunnel, _) = connect(running.proxy.address(), &format!("a.test:{}", origin.port)).await;
    assert!(
        tls_via(tunnel, running.ca.root_der(), "other.test", &[b"http/1.1"])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn without_an_unlocked_ca_in_scope_https_is_refused() {
    let origins = Origins::new();
    let origin = h1_origin(Some(origins.tls("a.test", &[b"http/1.1"])), |_| {
        ok("x", &[])
    })
    .await;
    let running = start(&origins, &["a.test"], false).await;
    let (_, answer) = connect(running.proxy.address(), &format!("a.test:{}", origin.port)).await;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert_eq!(origin.seen.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn nothing_is_served_on_the_proxy_port() {
    let origins = Origins::new();
    let running = start(&origins, &["a.test"], true).await;
    let mut stream = dial(running.proxy.address()).await;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(matches!(read, Ok(Ok(0))), "{rest:?}");
}

#[tokio::test]
async fn requests_into_the_proxy_itself_are_refused() {
    let origins = Origins::new();
    let running = start(&origins, &["127.0.0.1"], true).await;
    let port = running.proxy.address().port();
    let mut stream = dial(running.proxy.address()).await;
    stream
        .write_all(
            format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let (head, _) = read_response(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
}

/// F-03: what a browser sends once it stops bypassing the proxy for
/// loopback. A lab addressed as 127.0.0.1 is recorded like any other host.
#[tokio::test]
async fn a_lab_addressed_by_its_loopback_ip_is_recorded() {
    let origins = Origins::new();
    let origin = h1_origin(None, |_| ok("local lab", &[])).await;
    let running = start(&origins, &["127.0.0.1"], true).await;
    let port = origin.port;
    let mut stream = dial(running.proxy.address()).await;
    stream
        .write_all(
            format!("GET http://127.0.0.1:{port}/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let (head, body) = read_response(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, b"local lab");
    let done = running.history.completed(1).await;
    assert_eq!(done[0].0.host, "127.0.0.1");
    assert_eq!(done[0].0.port, port);
    assert_eq!(done[0].0.path, "/login");
    assert_eq!(done[0].1.status, Some(200));
}

#[tokio::test]
async fn repeater_sends_http1_exactly_as_written() {
    let origins = Origins::new();
    // Duplicate Content-Length: a strict server would refuse it, so a raw
    // listener reads the bytes without parsing them.
    let typed = "POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nContent-Length:  4\r\nX-Odd:no-space\r\n\r\nbody".to_owned();
    let origin = raw_origin(typed.len(), ok("seen", &[])).await;
    let running = start(&origins, &["a.test"], true).await;
    let port = origin.port;
    let sent = repeater::send(
        &running.egress,
        &*running.policy,
        &*running.history,
        &RepeaterRequest {
            scheme: Scheme::Http,
            host: "a.test".to_owned(),
            port,
            protocol: RepeaterProtocol::Http1,
            request: typed.clone().into_bytes(),
            update_length: false,
            note: None,
        },
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap();
    let received = sent.response.unwrap();
    assert_eq!(received.status, 200);
    assert!(received.text.ends_with(b"seen"));
    // The server read the very bytes that were typed.
    assert_eq!(origin.seen.requests(), vec![typed.into_bytes()]);
    let done = running.history.completed(1).await;
    assert_eq!(done[0].0.origin, Origin::Repeater);
}

#[tokio::test]
async fn repeater_sends_http2() {
    let origins = Origins::new();
    let origin = h2_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let sent = repeater::send(
        &running.egress,
        &*running.policy,
        &*running.history,
        &RepeaterRequest {
            scheme: Scheme::Https,
            host: "a.test".to_owned(),
            port: origin.port,
            protocol: RepeaterProtocol::Http2,
            request: b"PUT /item HTTP/2\nx-test: 1\n\npayload".to_vec(),
            update_length: true,
            note: None,
        },
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap();
    let received = sent.response.unwrap();
    assert_eq!(received.http_version, "HTTP/2");
    assert!(
        received.text.ends_with(b"echo:payload"),
        "{:?}",
        String::from_utf8_lossy(&received.text)
    );
    assert_eq!(origin.seen.requests().len(), 1);
}

#[tokio::test]
async fn repeater_refuses_out_of_scope_before_any_packet() {
    let origins = Origins::new();
    let origin = h1_origin(None, |_| ok("never", &[])).await;
    let running = start(&origins, &["a.test"], true).await;
    let refused = repeater::send(
        &running.egress,
        &*running.policy,
        &*running.history,
        &RepeaterRequest {
            scheme: Scheme::Http,
            host: "b.test".to_owned(),
            port: origin.port,
            protocol: RepeaterProtocol::Http1,
            request: b"GET / HTTP/1.1\nHost: b.test\n\n".to_vec(),
            update_length: false,
            note: None,
        },
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;
    assert!(
        matches!(refused, Err(RepeaterError::OutOfScope(_))),
        "{refused:?}"
    );
    assert_eq!(origin.seen.connections.load(Ordering::SeqCst), 0);
    assert_eq!(running.history.count(), 0);
}

#[tokio::test]
async fn a_scope_change_closes_tunnels_the_new_scope_includes() {
    let origins = Origins::new();
    let origin = h1_origin(Some(origins.tls("b.test", &[b"http/1.1"])), |_| {
        ok("x", &[])
    })
    .await;
    let running = start(&origins, &["a.test"], true).await;
    let (mut tunnel, _) =
        connect(running.proxy.address(), &format!("b.test:{}", origin.port)).await;
    running.policy.set(&["a.test", "b.test"]);
    running.proxy.scope_changed().await;
    let mut buffer = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), tunnel.read(&mut buffer)).await;
    assert!(matches!(read, Ok(Ok(0) | Err(_))), "{read:?}");
}

#[tokio::test]
async fn large_bodies_pass_whole_both_ways() {
    let origins = Origins::new();
    let download: Vec<u8> = (0..5 * 1024 * 1024).map(|i: u32| (i % 251) as u8).collect();
    let served = download.clone();
    let origin = h1_origin(
        Some(origins.tls("a.test", &[b"http/1.1"])),
        move |request| {
            // Say how much of the upload arrived.
            let size = request.len();
            let mut out = [format!(
                "HTTP/1.1 200 OK\r\nX-Received: {size}\r\nContent-Length: {}\r\n\r\n",
                served.len()
            )
            .into_bytes()]
            .concat();
            out.extend_from_slice(&served);
            out
        },
    )
    .await;
    let running = start(&origins, &["a.test"], true).await;
    let (tunnel, _) = connect(running.proxy.address(), &format!("a.test:{}", origin.port)).await;
    let mut tls = tls_via(tunnel, running.ca.root_der(), "a.test", &[b"http/1.1"])
        .await
        .unwrap();
    let upload: Vec<u8> = (0..2 * 1024 * 1024).map(|i: u32| (i % 241) as u8).collect();
    let head = format!(
        "POST /up HTTP/1.1\r\nHost: a.test:{}\r\nContent-Length: {}\r\n\r\n",
        origin.port,
        upload.len()
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.write_all(&upload).await.unwrap();
    // Compared without printing megabytes on failure.
    let (head, body) = read_response(&mut tls).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(body == download, "download differs: {} bytes", body.len());
    let seen = origin.seen.requests();
    assert!(seen[0].ends_with(&upload), "upload differs");
    let done = running.history.completed(1).await;
    assert!(
        done[0].0.body.as_ref().unwrap().data == upload,
        "recorded upload differs"
    );
    assert!(
        done[0].1.body.as_ref().unwrap().data == download,
        "recorded download differs"
    );
}

#[tokio::test]
async fn match_and_replace_changes_both_ways_and_history_keeps_the_original() {
    let origins = Origins::new();
    let origin = h1_origin(Some(origins.tls("a.test", &[b"http/1.1"])), |_| {
        ok("hello admin=false", &["Content-Type: text/plain"])
    })
    .await;
    let running = start(&origins, &["a.test"], true).await;
    let rule = |target, regex, pattern: &str, replacement: &str| RewriteRule {
        enabled: true,
        target,
        regex,
        pattern: pattern.to_owned(),
        replacement: replacement.to_owned(),
    };
    running
        .intercept
        .set_rules(&[
            rule(
                RewriteTarget::RequestHead,
                true,
                "^User-Agent:.*$",
                "User-Agent: Aegis",
            ),
            rule(RewriteTarget::RequestHead, false, "", "X-Added: 1"),
            rule(
                RewriteTarget::ResponseBody,
                false,
                "admin=false",
                "admin=true",
            ),
            // Naming another host is refused when checked: never applied.
            rule(
                RewriteTarget::RequestHead,
                true,
                "^Host:.*$",
                "Host: elsewhere.test",
            ),
        ])
        .unwrap();
    let authority = format!("a.test:{}", origin.port);
    let (tunnel, _) = connect(running.proxy.address(), &authority).await;
    let mut tls = tls_via(tunnel, running.ca.root_der(), "a.test", &[b"http/1.1"])
        .await
        .unwrap();
    tls.write_all(
        format!("GET /x HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Firefox\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let (_, body) = read_response(&mut tls).await;
    // The Host rule makes the request invalid, so no request rule applied.
    assert_eq!(body, b"hello admin=true");
    let seen = String::from_utf8(origin.seen.requests()[0].clone()).unwrap();
    assert!(seen.contains("User-Agent: Firefox"), "{seen}");

    // Without the Host rule the request rules apply.
    running
        .intercept
        .set_rules(&[
            rule(
                RewriteTarget::RequestHead,
                true,
                "^User-Agent:.*$",
                "User-Agent: Aegis",
            ),
            rule(RewriteTarget::RequestHead, false, "", "X-Added: 1"),
        ])
        .unwrap();
    tls.write_all(
        format!("GET /y HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Firefox\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let (_, body) = read_response(&mut tls).await;
    assert_eq!(body, b"hello admin=false");
    let seen = String::from_utf8(origin.seen.requests()[1].clone()).unwrap();
    assert!(
        seen.contains("User-Agent: Aegis\r\nX-Added: 1\r\n"),
        "{seen}"
    );
    assert!(!seen.contains("Firefox"), "{seen}");

    let done = running.history.completed(2).await;
    let (_, first_response) = &done[0];
    assert_eq!(
        first_response.note.as_deref(),
        Some("changed by match and replace")
    );
    assert!(first_response.original.is_some());
    assert_eq!(
        first_response.body.as_ref().unwrap().data,
        b"hello admin=true"
    );
    let (second_request, _) = &done[1];
    assert_eq!(
        second_request.note.as_deref(),
        Some("changed by match and replace")
    );
    assert!(String::from_utf8_lossy(second_request.original.as_ref().unwrap()).contains("Firefox"));
}

// ---- Measurement (ignored): docs/releases/0.12.0/PERFORMANCE.md -------------

/// p50, p95 and p99 of `samples`, in microseconds.
fn percentiles(mut samples: Vec<Duration>) -> (u128, u128, u128) {
    samples.sort();
    let at = |p: f64| {
        let i = ((samples.len() as f64 - 1.0) * p).round() as usize;
        samples[i].as_micros()
    };
    (at(0.50), at(0.95), at(0.99))
}

/// One GET on an open connection, timed to the last body byte.
#[allow(
    clippy::unwrap_used,
    reason = "test helper: a failed write fails the measurement"
)]
async fn timed_get<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    request: &str,
) -> Duration {
    let started = std::time::Instant::now();
    stream.write_all(request.as_bytes()).await.unwrap();
    let (head, _) = read_response(stream).await;
    let took = started.elapsed();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    took
}

/// Time the proxy adds to a request on loopback, against the same request
/// sent straight to the origin: plain HTTP and intercepted HTTPS, on one
/// kept-alive connection and on a new connection each time. Interception
/// off, so nothing waits for the operator; history kept in memory. The
/// client turns Nagle's algorithm off, as Chromium, Firefox and curl do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, run by hand for PERFORMANCE.md"]
#[allow(clippy::print_stdout, clippy::too_many_lines)]
async fn measure_added_latency() {
    const N: usize = 2_000;
    let origins = Origins::new();
    let body = "x".repeat(4096);
    let plain = {
        let body = body.clone();
        h1_origin(None, move |_| ok(&body, &["Content-Type: text/html"])).await
    };
    let secure = {
        let body = body.clone();
        h1_origin(Some(origins.tls("a.test", &[b"http/1.1"])), move |_| {
            ok(&body, &["Content-Type: text/html"])
        })
        .await
    };
    let running = start(&origins, &["a.test"], true).await;
    let proxy = running.proxy.address();
    let origin_root = origins.ca.root_der().to_vec();
    let report = |label: &str, direct: Vec<Duration>, proxied: Vec<Duration>| {
        let (d50, d95, d99) = percentiles(direct);
        let (p50, p95, p99) = percentiles(proxied);
        println!(
            "{label}: direct p50 {d50} µs p95 {d95} µs p99 {d99} µs | via Aegis p50 {p50} µs \
             p95 {p95} µs p99 {p99} µs | added p50 {} µs p95 {} µs p99 {} µs",
            p50.saturating_sub(d50),
            p95.saturating_sub(d95),
            p99.saturating_sub(d99)
        );
    };

    // Plain HTTP, kept alive.
    let port = plain.port;
    let direct_req = format!("GET /p HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n");
    let proxy_req = format!("GET http://a.test:{port}/p HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n");
    let mut direct = Vec::with_capacity(N);
    let mut stream = dial_nodelay(([127, 0, 0, 1], port).into()).await;
    for _ in 0..N {
        direct.push(timed_get(&mut stream, &direct_req).await);
    }
    let mut proxied = Vec::with_capacity(N);
    let mut stream = dial_nodelay(proxy).await;
    for _ in 0..N {
        proxied.push(timed_get(&mut stream, &proxy_req).await);
    }
    report("HTTP, keep-alive", direct, proxied);

    // Plain HTTP, a new connection each time.
    let close_direct =
        format!("GET /p HTTP/1.1\r\nHost: a.test:{port}\r\nConnection: close\r\n\r\n");
    let close_proxy = format!(
        "GET http://a.test:{port}/p HTTP/1.1\r\nHost: a.test:{port}\r\nConnection: close\r\n\r\n"
    );
    let mut direct = Vec::with_capacity(N / 4);
    for _ in 0..N / 4 {
        let started = std::time::Instant::now();
        let mut stream = dial_nodelay(([127, 0, 0, 1], port).into()).await;
        stream.write_all(close_direct.as_bytes()).await.unwrap();
        let (head, _) = read_response(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        direct.push(started.elapsed());
    }
    let mut proxied = Vec::with_capacity(N / 4);
    for _ in 0..N / 4 {
        let started = std::time::Instant::now();
        let mut stream = dial_nodelay(proxy).await;
        stream.write_all(close_proxy.as_bytes()).await.unwrap();
        let (head, _) = read_response(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        proxied.push(started.elapsed());
    }
    report("HTTP, new connection each", direct, proxied);

    // HTTPS intercepted, kept alive.
    let port = secure.port;
    let authority = format!("a.test:{port}");
    let req = format!("GET /s HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    let mut direct = Vec::with_capacity(N);
    let mut tls = tls_via(
        dial_nodelay(([127, 0, 0, 1], port).into()).await,
        &origin_root,
        "a.test",
        &[b"http/1.1"],
    )
    .await
    .unwrap();
    for _ in 0..N {
        direct.push(timed_get(&mut tls, &req).await);
    }
    let (tunnel, answer) = connect_nodelay(proxy, &authority).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let mut tls = tls_via(tunnel, running.ca.root_der(), "a.test", &[b"http/1.1"])
        .await
        .unwrap();
    let mut proxied = Vec::with_capacity(N);
    for _ in 0..N {
        proxied.push(timed_get(&mut tls, &req).await);
    }
    report("HTTPS intercepted, keep-alive", direct, proxied);

    // HTTPS intercepted, a new connection and handshake each time.
    let close_req = format!("GET /s HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let mut direct = Vec::with_capacity(N / 4);
    for _ in 0..N / 4 {
        let started = std::time::Instant::now();
        let mut tls = tls_via(
            dial_nodelay(([127, 0, 0, 1], port).into()).await,
            &origin_root,
            "a.test",
            &[b"http/1.1"],
        )
        .await
        .unwrap();
        tls.write_all(close_req.as_bytes()).await.unwrap();
        let (head, _) = read_response(&mut tls).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        direct.push(started.elapsed());
    }
    let mut proxied = Vec::with_capacity(N / 4);
    for _ in 0..N / 4 {
        let started = std::time::Instant::now();
        let (tunnel, answer) = connect_nodelay(proxy, &authority).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let mut tls = tls_via(tunnel, running.ca.root_der(), "a.test", &[b"http/1.1"])
            .await
            .unwrap();
        tls.write_all(close_req.as_bytes()).await.unwrap();
        let (head, _) = read_response(&mut tls).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        proxied.push(started.elapsed());
    }
    report("HTTPS intercepted, new connection each", direct, proxied);
}
