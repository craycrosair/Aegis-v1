// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! WebSocket replay (B1b) against a loopback server that speaks WebSocket.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aegis_http::{Deflate, WsKind, WsReader, WsSide, encode_frame};
use aegis_model::Scheme;
use aegis_proxy::repeater::RepeaterError;
use aegis_proxy::{WsReplayRequest, WsSendKind, ws_replay_open};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// What the server saw: the handshake bytes, and whether every client frame
/// was masked.
#[derive(Default)]
struct ServerSaw {
    handshake: Mutex<Vec<u8>>,
    unmasked: Mutex<u32>,
}

/// Answers the handshake with `status`, then (for 101) pings once and echoes
/// each text message as "echo:<text>", and answers a close with a close.
async fn ws_server(status: &'static str) -> (u16, Arc<ServerSaw>) {
    let (listener, port) = loopback_listener().await;
    let saw = Arc::new(ServerSaw::default());
    let kept = saw.clone();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }
        *kept.handshake.lock().unwrap() = head;
        let answer = format!(
            "HTTP/1.1 {status}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(answer.as_bytes()).await.unwrap();
        if !status.starts_with("101") {
            return;
        }
        stream
            .write_all(&encode_frame(WsKind::Ping, b"are you there", None))
            .await
            .unwrap();
        let mut reader = WsReader::new(WsSide::Client, Deflate::default(), 1 << 20, 1 << 20);
        let mut buf = vec![0u8; 4096];
        loop {
            let n = match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            // Client frames carry the mask bit in their second byte; count
            // any frame start that does not (frames here fit one read).
            if buf[1] & 0x80 == 0 {
                *kept.unmasked.lock().unwrap() += 1;
            }
            for m in reader.feed(&buf[..n]) {
                match m.kind {
                    WsKind::Text => {
                        let mut reply = b"echo:".to_vec();
                        reply.extend_from_slice(&m.data);
                        stream
                            .write_all(&encode_frame(WsKind::Text, &reply, None))
                            .await
                            .unwrap();
                    }
                    WsKind::Close => {
                        let _ = stream
                            .write_all(&encode_frame(WsKind::Close, &m.data, None))
                            .await;
                        return;
                    }
                    _ => {}
                }
            }
        }
    });
    (port, saw)
}

fn handshake(port: u16) -> Vec<u8> {
    format!(
        "GET /ws HTTP/1.1\r\nHost: a.test:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .into_bytes()
}

fn request(host: &str, port: u16, handshake: Vec<u8>) -> WsReplayRequest {
    WsReplayRequest {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port,
        handshake,
        note: Some("WebSocket replay".to_owned()),
    }
}

#[tokio::test]
async fn replay_sends_the_handshake_as_written_and_records_both_directions() {
    let origins = Origins::new();
    let running = start(&origins, &["a.test"], true).await;
    let (port, saw) = ws_server("101 Switching Protocols").await;
    let replay = ws_replay_open(
        &running.egress,
        &*running.policy,
        running.history.clone(),
        &request("a.test", port, handshake(port)),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(replay.status(), 101);
    assert_eq!(replay.ended(), None);
    replay
        .send(WsSendKind::Text, b"hello".to_vec())
        .await
        .unwrap();
    assert_eq!(
        replay.send(WsSendKind::Text, vec![0xff, 0xfe]).await,
        Err("a text message must be UTF-8".to_owned())
    );

    // The server's echo, its ping and the automatic pong all reach history.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let ws = running.history.ws.lock().unwrap().clone();
        let echoed = ws
            .iter()
            .any(|(_, m)| !m.from_client && m.data == b"echo:hello");
        let ponged = ws
            .iter()
            .any(|(_, m)| m.from_client && m.kind == WsKind::Pong);
        if echoed && ponged {
            break;
        }
        assert!(Instant::now() < deadline, "{ws:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    replay.close().await;
    assert_eq!(replay.ended().as_deref(), Some("closed by you"));
    let deadline = Instant::now() + Duration::from_secs(5);
    while running.history.ws_done.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "the replay's summary never came");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert_eq!(*saw.handshake.lock().unwrap(), handshake(port));
    assert_eq!(*saw.unmasked.lock().unwrap(), 0, "client frames are masked");
    let done = running.history.completed(1).await;
    assert_eq!(done[0].0.origin, aegis_proxy::Origin::Repeater);
    assert_eq!(done[0].1.status, Some(101));
    let ws = running.history.ws.lock().unwrap().clone();
    let id = replay.exchange_id();
    assert!(ws.iter().all(|(e, _)| *e == id));
    let sent: Vec<_> = ws
        .iter()
        .filter(|(_, m)| m.from_client && m.kind == WsKind::Text)
        .map(|(_, m)| m.data.clone())
        .collect();
    assert_eq!(sent, vec![b"hello".to_vec()]);
    assert!(
        replay
            .send(WsSendKind::Text, b"late".to_vec())
            .await
            .unwrap_err()
            .contains("closed")
    );
}

#[tokio::test]
async fn replay_reports_a_refused_upgrade_and_keeps_it_in_history() {
    let origins = Origins::new();
    let running = start(&origins, &["a.test"], true).await;
    let (port, _) = ws_server("403 Forbidden").await;
    let replay = ws_replay_open(
        &running.egress,
        &*running.policy,
        running.history.clone(),
        &request("a.test", port, handshake(port)),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(replay.status(), 403);
    assert!(replay.ended().unwrap().contains("403 Forbidden"));
    let done = running.history.completed(1).await;
    assert_eq!(done[0].1.status, Some(403));
    assert!(replay.send(WsSendKind::Text, b"x".to_vec()).await.is_err());
}

#[tokio::test]
async fn replay_refuses_out_of_scope_and_non_websocket_requests_before_any_packet() {
    let origins = Origins::new();
    let running = start(&origins, &["a.test"], true).await;
    let (listener, port) = loopback_listener().await;
    let accepted = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });

    let out = ws_replay_open(
        &running.egress,
        &*running.policy,
        running.history.clone(),
        &request("b.test", port, handshake(port)),
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(out, Err(RepeaterError::OutOfScope(_))), "{out:?}");

    let plain = format!("GET /ws HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n").into_bytes();
    let not_ws = ws_replay_open(
        &running.egress,
        &*running.policy,
        running.history.clone(),
        &request("a.test", port, plain),
        CancellationToken::new(),
    )
    .await;
    assert!(
        matches!(not_ws, Err(RepeaterError::Invalid(_))),
        "{not_ws:?}"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    assert_eq!(running.history.count(), 0);
}

#[tokio::test]
async fn a_scope_change_ends_an_open_replay() {
    let origins = Origins::new();
    let running = start(&origins, &["a.test"], true).await;
    let (port, _) = ws_server("101 Switching Protocols").await;
    let replay = ws_replay_open(
        &running.egress,
        &*running.policy,
        running.history.clone(),
        &request("a.test", port, handshake(port)),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(replay.ended(), None);
    running.policy.set(&["other.test"]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while replay.ended().is_none() {
        assert!(Instant::now() < deadline, "the replay outlived its scope");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(replay.send(WsSendKind::Text, b"x".to_vec()).await.is_err());
}

/// Reads one short unmasked frame, as the proxy passes the server's on.
async fn read_frame(stream: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
    let mut h = [0u8; 2];
    stream.read_exact(&mut h).await.unwrap();
    assert_eq!(h[1] & 0x80, 0, "server frames are not masked");
    let mut payload = vec![0u8; usize::from(h[1] & 0x7f)];
    stream.read_exact(&mut payload).await.unwrap();
    (h[0] & 0x0f, payload)
}

/// Waits for one held message of `direction` and returns its id and text.
async fn held(
    intercept: &aegis_proxy::Intercept,
    direction: aegis_proxy::Direction,
) -> (u64, Vec<u8>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(item) = intercept
            .list()
            .into_iter()
            .find(|h| h.direction == direction)
        {
            let message = intercept.get(item.id).unwrap();
            assert_eq!(item.method, "WS");
            return (item.id, message.text);
        }
        assert!(Instant::now() < deadline, "nothing was held");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn websocket_messages_are_held_edited_and_dropped_in_intercept() {
    use aegis_proxy::{Decision, Direction};
    let origins = Origins::new();
    let running = start(&origins, &["a.test"], true).await;
    running.intercept.set_websockets(true);
    let (port, saw) = ws_server("101 Switching Protocols").await;
    let mut browser = dial(running.proxy.address()).await;
    browser
        .write_all(
            format!(
                "GET http://a.test:{port}/ws HTTP/1.1\r\nHost: a.test:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        browser.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));
    // The compression offer was taken out so messages can be held.
    let sent = String::from_utf8(saw.handshake.lock().unwrap().clone()).unwrap();
    assert!(
        !sent
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions"),
        "{sent}"
    );
    // A control frame is never held.
    assert_eq!(
        read_frame(&mut browser).await,
        (0x9, b"are you there".to_vec())
    );

    let send = |text: &'static [u8]| encode_frame(WsKind::Text, text, Some([7, 7, 7, 7]));

    // Edited on the way to the server, passed unchanged on the way back.
    browser.write_all(&send(b"one")).await.unwrap();
    let (id, text) = held(&running.intercept, Direction::WsToServer).await;
    assert_eq!(text, b"one");
    running
        .intercept
        .decide(
            id,
            held_since(&running, id),
            Decision::Edited {
                text: b"uno".to_vec(),
                update_length: false,
            },
        )
        .unwrap();
    let (id, text) = held(&running.intercept, Direction::WsToClient).await;
    assert_eq!(text, b"echo:uno");
    running
        .intercept
        .decide(id, held_since(&running, id), Decision::Forward)
        .unwrap();
    assert_eq!(read_frame(&mut browser).await, (0x1, b"echo:uno".to_vec()));

    // A text message must stay UTF-8.
    browser.write_all(&send(b"two")).await.unwrap();
    let (id, _) = held(&running.intercept, Direction::WsToServer).await;
    assert!(
        running
            .intercept
            .decide(
                id,
                held_since(&running, id),
                Decision::Edited {
                    text: vec![0xff],
                    update_length: false
                }
            )
            .is_err()
    );
    // Dropped: the server never sees it.
    running
        .intercept
        .decide(id, held_since(&running, id), Decision::Drop)
        .unwrap();

    // Switching holding off passes the held message on unchanged.
    browser.write_all(&send(b"three")).await.unwrap();
    held(&running.intercept, Direction::WsToServer).await;
    running.intercept.set_websockets(false);
    assert_eq!(
        read_frame(&mut browser).await,
        (0x1, b"echo:three".to_vec())
    );
    drop(browser);

    let deadline = Instant::now() + Duration::from_secs(5);
    while running.history.ws_done.lock().unwrap().is_empty() {
        assert!(
            Instant::now() < deadline,
            "the connection's summary never came"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ws = running.history.ws.lock().unwrap().clone();
    let texts: Vec<(bool, Vec<u8>)> = ws
        .iter()
        .filter(|(_, m)| m.kind == WsKind::Text)
        .map(|(_, m)| (m.from_client, m.data.clone()))
        .collect();
    // History shows what was sent: the edit, not the dropped message.
    assert_eq!(
        texts,
        vec![
            (true, b"uno".to_vec()),
            (false, b"echo:uno".to_vec()),
            (true, b"three".to_vec()),
            (false, b"echo:three".to_vec()),
        ]
    );
    let summary = running.history.ws_done.lock().unwrap()[0].1;
    assert_eq!((summary.edited, summary.dropped), (1, 1));
    let done = running.history.completed(1).await;
    assert!(
        done[0]
            .0
            .note
            .as_deref()
            .unwrap_or_default()
            .contains("compression offer removed"),
        "{:?}",
        done[0].0.note
    );
}
