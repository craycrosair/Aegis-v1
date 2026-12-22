// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Traffic that is ordinary on the web and easy to get wrong in a proxy:
//! live streams, compressed bodies, odd addresses, HEAD, uploads that wait to
//! be asked for, calls that go both ways, and a path the scope leaves out.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aegis_model::{RuleAction, ScopeRuleInput};
use aegis_proxy::{Decision, RewriteRule, RewriteTarget};
use bytes::Bytes;
use support::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// Far longer than anything here takes, even on a machine busy with other
/// tests: what has not come by then does not come.
const SOON: Duration = Duration::from_secs(30);

fn rule(target: RewriteTarget, pattern: &str, replacement: &str) -> RewriteRule {
    RewriteRule {
        enabled: true,
        target,
        regex: false,
        pattern: pattern.to_owned(),
        replacement: replacement.to_owned(),
    }
}

/// Reads until `what` has come or [`SOON`] is over; returns what came.
async fn read_until<S: AsyncRead + Unpin>(stream: &mut S, what: &str) -> String {
    let mut all = Vec::new();
    let _ = timeout(SOON, async {
        while !String::from_utf8_lossy(&all).contains(what) {
            if stream.read_buf(&mut all).await.unwrap_or(0) == 0 {
                break;
            }
        }
    })
    .await;
    String::from_utf8_lossy(&all).into_owned()
}

/// E-4: a body Aegis cannot decode cannot be searched or scanned, so the
/// server is not offered that coding.
#[tokio::test]
async fn servers_are_offered_only_codings_aegis_can_read() {
    let origins = Origins::new();
    let h1 = h1_origin(None, |_| ok("done", &[])).await;
    let h2 = h2_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;

    let mut browser = dial(running.proxy.address()).await;
    let request = format!(
        "GET http://a.test:{0}/ HTTP/1.1\r\nHost: a.test:{0}\r\n\
         accept-encoding: gzip, deflate, br;q=0.9, zstd\r\nX-Kept: as is\r\n\r\n",
        h1.port
    );
    browser.write_all(request.as_bytes()).await.unwrap();
    read_response(&mut browser).await;
    let sent = String::from_utf8(h1.seen.requests().remove(0)).unwrap();
    assert!(
        sent.contains("accept-encoding: gzip, deflate, br;q=0.9\r\nX-Kept: as is\r\n"),
        "{sent}"
    );

    let authority = format!("a.test:{}", h2.port);
    let mut browser = h2_browser(&running, &authority).await;
    let mut request = get(&authority, "/");
    let offer = "gzip, deflate, br, zstd".parse().unwrap();
    request.headers_mut().insert("accept-encoding", offer);
    let (answer, _) = browser.send_request(request, true).unwrap();
    assert_eq!(
        answer.await.unwrap().headers()["x-offered"],
        "gzip, deflate, br"
    );
}

/// A server that sends one event and then keeps the stream open.
async fn live_origin(tls: Option<tokio_rustls::TlsAcceptor>) -> u16 {
    let (listener, port) = loopback_listener().await;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                if let Some(tls) = tls {
                    let stream = tls.accept(stream).await.unwrap();
                    let mut connection = h2::server::handshake(stream).await.unwrap();
                    let mut open = Vec::new();
                    while let Some(Ok((_, mut respond))) = connection.accept().await {
                        let head = http::Response::builder()
                            .header("content-type", "text/event-stream")
                            .body(())
                            .unwrap();
                        let mut out = respond.send_response(head, false).unwrap();
                        out.send_data(Bytes::from_static(b"data: 1\n\n"), false)
                            .unwrap();
                        open.push(out);
                    }
                    return;
                }
                let _ = stream.read(&mut [0u8; 2048]).await;
                let event = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                    Transfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n";
                stream.write_all(event).await.unwrap();
                let _ = stream.read(&mut [0u8; 1]).await;
            });
        }
    });
    port
}

/// E-10: events reach the page as they are sent, with a rule on that changes
/// only the head, one that changes bodies, and Intercept holding responses.
#[tokio::test]
async fn a_live_stream_reaches_the_page_whatever_is_switched_on() {
    let origins = Origins::new();
    let h1 = live_origin(None).await;
    let h2 = live_origin(Some(origins.tls("a.test", &[b"h2"]))).await;
    let running = start(&origins, &["a.test"], true).await;
    let head_rule = rule(RewriteTarget::ResponseHead, "", "X-Added: 1");
    let body_rule = rule(RewriteTarget::ResponseBody, "data", "atad");
    for (rules, hold) in [
        (vec![head_rule.clone()], false),
        (vec![head_rule, body_rule], false),
        (vec![], true),
    ] {
        running.intercept.set_rules(&rules).unwrap();
        running.intercept.set(false, hold);

        let mut browser = dial(running.proxy.address()).await;
        let request =
            format!("GET http://a.test:{h1}/events HTTP/1.1\r\nHost: a.test:{h1}\r\n\r\n");
        browser.write_all(request.as_bytes()).await.unwrap();
        let got = read_until(&mut browser, "data: 1").await;
        assert!(got.contains("data: 1"), "HTTP/1.1, hold {hold}: {got:?}");
        assert_eq!(got.contains("X-Added: 1"), !hold, "{got:?}");

        let authority = format!("a.test:{h2}");
        let mut browser = h2_browser(&running, &authority).await;
        let (answer, _) = browser
            .send_request(get(&authority, "/events"), true)
            .unwrap();
        let answer = timeout(SOON, answer).await.expect("HTTP/2 head").unwrap();
        assert_eq!(answer.headers().contains_key("x-added"), !hold);
        let event = timeout(SOON, answer.into_body().data()).await;
        assert_eq!(
            event.expect("HTTP/2 event").unwrap().unwrap(),
            "data: 1\n\n"
        );
    }
}

/// E-10: a rule for the head does not make a large body wait or change.
#[tokio::test]
async fn a_head_rule_leaves_the_body_as_sent() {
    let origins = Origins::new();
    let origin = h1_origin(None, |_| ok(&"x".repeat(300_000), &["Server: old"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let change = rule(RewriteTarget::ResponseHead, "Server: old", "Server: new");
    running.intercept.set_rules(&[change]).unwrap();
    let mut browser = dial(running.proxy.address()).await;
    let request = format!(
        "GET http://a.test:{0}/ HTTP/1.1\r\nHost: a.test:{0}\r\n\r\n",
        origin.port
    );
    browser.write_all(request.as_bytes()).await.unwrap();
    let (head, body) = read_response(&mut browser).await;
    assert!(head.contains("Server: new\r\n"), "{head}");
    assert!(head.contains("300000"), "{head}");
    assert_eq!(body.len(), 300_000);
    let rows = running.history.completed(1).await;
    assert_eq!(rows[0].1.body.as_ref().unwrap().size, 300_000);
}

/// E-12: an excluded path is passed by over HTTPS as it is over plain HTTP:
/// not recorded, not held and not changed.
#[tokio::test]
async fn an_excluded_path_is_excluded_inside_https_too() {
    let origins = Origins::new();
    let secure = h1_origin(Some(origins.tls("a.test", &[b"http/1.1"])), |r| {
        ok(&String::from_utf8_lossy(r), &[])
    })
    .await;
    let h2 = h2_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let exclude = ScopeRuleInput {
        action: RuleAction::Exclude,
        allow_private: false,
        path_prefix: Some("/logout".to_owned()),
        ..lab("a.test")
    };
    running.policy.set_rules(vec![lab("a.test"), exclude]);
    let add = rule(RewriteTarget::RequestHead, "", "X-Added: 1");
    running.intercept.set_rules(&[add]).unwrap();

    let authority = format!("a.test:{}", secure.port);
    let (tunnel, _) = connect(running.proxy.address(), &authority).await;
    let mut browser = tls_via(tunnel, running.ca.root_der(), "a.test", &[b"http/1.1"])
        .await
        .unwrap();
    // The same connection carries both, in either order.
    for (path, inside) in [("/in", true), ("/logout?now=1", false), ("/again", true)] {
        running.intercept.set(!inside, false);
        let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        browser.write_all(request.as_bytes()).await.unwrap();
        let (_, body) = timeout(SOON, read_response(&mut browser)).await.unwrap();
        let sent = String::from_utf8(body).unwrap();
        assert!(
            sent.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
            "{sent}"
        );
        assert_eq!(sent.contains("X-Added: 1"), inside, "{sent}");
    }

    let authority = format!("a.test:{}", h2.port);
    let mut browser = h2_browser(&running, &authority).await;
    for (path, inside) in [("/in2", true), ("/logout/2", false)] {
        running.intercept.set(!inside, false);
        browser = browser.ready().await.unwrap();
        let (answer, _) = browser.send_request(get(&authority, path), true).unwrap();
        let answer = timeout(SOON, answer).await.unwrap().unwrap();
        assert_eq!(answer.status(), 200, "{path}");
        body_of(answer.into_body()).await.unwrap();
    }
    let rows = running.history.completed(3).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(running.history.count(), 3);
    let paths: Vec<_> = rows.iter().map(|(r, _)| r.path.as_str()).collect();
    assert_eq!(paths, ["/in", "/again", "/in2"]);
}

/// E-20: addresses a browser or a tester sends are carried as written, and
/// the scope still decides on them.
#[tokio::test]
async fn unusual_addresses_are_sent_as_written() {
    let origins = Origins::new();
    let origin = h1_origin(None, |_| ok("done", &[])).await;
    let running = start(&origins, &["a.test"], true).await;
    let exclude = ScopeRuleInput {
        action: RuleAction::Exclude,
        allow_private: false,
        path_prefix: Some("/admin".to_owned()),
        ..lab("a.test")
    };
    let long = format!("/?q={}", "a".repeat(9_000));
    let port = origin.port;
    let mut sent = 0;
    for (path, recorded) in [
        ("/caf\u{e9}?q=\u{65e5}", true),
        ("/a\\b?f=..\\..\\win.ini", true),
        ("/?q=a|b{c}\"^`", true),
        (long.as_str(), true),
        ("/admin/\u{e9}", false),
    ] {
        if !recorded {
            let rules = vec![lab("a.test"), exclude.clone()];
            running.policy.set_rules(rules);
        }
        for host in ["a.test", "out.test"] {
            let mut browser = dial(running.proxy.address()).await;
            let request = format!(
                "GET http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}:{port}\r\n\
                 Connection: close\r\n\r\n"
            );
            browser.write_all(request.as_bytes()).await.unwrap();
            let answer = read_until(&mut browser, "done").await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{host}{path}: {answer}");
            let seen = String::from_utf8(origin.seen.requests()[sent].clone()).unwrap();
            assert!(
                seen.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
                "{seen}"
            );
            sent += 1;
            let mine = |r: &Record| r.request.as_ref().unwrap().path == path;
            let kept = running.history.exchanges.lock().unwrap().iter().any(mine);
            assert_eq!(kept, recorded, "{host}{path}");
        }
    }
    assert_eq!(running.history.count(), 4, "nothing of out.test is kept");
}

/// E-24: a HEAD answer's length is the page's, though no body follows.
#[tokio::test]
async fn a_head_answer_keeps_its_length_under_a_rule() {
    let origins = Origins::new();
    let origin = h1_origin(None, |r| {
        let status = if r.starts_with(b"HEAD") {
            "200 OK"
        } else {
            "304 Not Modified"
        };
        format!("HTTP/1.1 {status}\r\nContent-Length: 1234\r\n\r\n").into_bytes()
    })
    .await;
    let running = start(&origins, &["a.test"], true).await;
    let add = rule(RewriteTarget::ResponseHead, "", "X-Added: 1");
    let body = rule(RewriteTarget::ResponseBody, "a", "b");
    for (rules, hold) in [
        (vec![add.clone()], false),
        (vec![add.clone(), body], false),
        (vec![add], true),
    ] {
        running.intercept.set_rules(&rules).unwrap();
        running.intercept.set(false, hold);
        for method in ["HEAD", "GET"] {
            let mut browser = dial(running.proxy.address()).await;
            let request = format!(
                "{method} http://a.test:{0}/ HTTP/1.1\r\nHost: a.test:{0}\r\n\r\n",
                origin.port
            );
            browser.write_all(request.as_bytes()).await.unwrap();
            if hold {
                let id = first_held(&running).await;
                running
                    .intercept
                    .decide(id, held_since(&running, id), Decision::Forward)
                    .unwrap();
            }
            let answer = read_until(&mut browser, "\r\n\r\n").await;
            assert!(answer.contains("Content-Length: 1234\r\n"), "{answer}");
            assert!(answer.contains("X-Added: 1\r\n"), "{answer}");
        }
    }
}

/// E-25: a client that waits to be asked for its upload is asked.
#[tokio::test]
async fn an_upload_that_waits_to_be_asked_for_is_asked_for() {
    let origins = Origins::new();
    let origin = h1_origin(None, |_| ok("done", &[])).await;
    let running = start(&origins, &["a.test"], true).await;
    let mut client = dial(running.proxy.address()).await;
    let head = format!(
        "POST http://a.test:{0}/up HTTP/1.1\r\nHost: a.test:{0}\r\n\
         Expect: 100-continue\r\nContent-Length: 5\r\n\r\n",
        origin.port
    );
    client.write_all(head.as_bytes()).await.unwrap();
    let asked = read_until(&mut client, "\r\n\r\n").await;
    assert_eq!(asked, "HTTP/1.1 100 Continue\r\n\r\n");
    client.write_all(b"hello").await.unwrap();
    let (_, body) = read_response(&mut client).await;
    assert_eq!(body, b"done");
    let sent = String::from_utf8(origin.seen.requests().remove(0)).unwrap();
    assert!(sent.ends_with("\r\n\r\nhello"), "{sent}");
}

/// What a [`two_way_origin`] was sent: each request's headers, then its body
/// as it comes.
type Got = Arc<Mutex<Vec<(http::HeaderMap, Vec<u8>)>>>;

/// An HTTP/2 server that answers at once and sends back each message it gets.
async fn two_way_origin(tls: tokio_rustls::TlsAcceptor) -> (u16, Got) {
    let got = Got::default();
    let seen = got.clone();
    let (listener, port) = loopback_listener().await;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (tls, seen) = (tls.clone(), seen.clone());
            tokio::spawn(async move {
                let stream = tls.accept(stream).await.unwrap();
                let mut connection = h2::server::handshake(stream).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let (parts, mut body) = request.into_parts();
                        let at = {
                            let mut seen = seen.lock().unwrap();
                            seen.push((parts.headers, Vec::new()));
                            seen.len() - 1
                        };
                        let head = http::Response::builder()
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut out = respond.send_response(head, false).unwrap();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            seen.lock().unwrap()[at].1.extend_from_slice(&chunk);
                            out.send_data(chunk, false).unwrap();
                        }
                        let _ = out.send_data(Bytes::new(), true);
                    });
                }
            });
        }
    });
    (port, got)
}

/// E-26: on an HTTP/2 call that goes both ways, the answer comes while the
/// request is still being sent, and more can be sent after it.
#[tokio::test]
async fn an_http2_call_goes_both_ways() {
    let origins = Origins::new();
    let (port, _) = two_way_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");
    let mut client = h2_browser(&running, &authority).await;
    for mime in ["application/grpc", "application/octet-stream"] {
        client = client.ready().await.unwrap();
        let request = http::Request::post(format!("https://{authority}/call"))
            .header("content-type", mime)
            .body(())
            .unwrap();
        let (answer, mut up) = client.send_request(request, false).unwrap();
        up.send_data(Bytes::from_static(b"one"), false).unwrap();
        let answer = timeout(SOON, answer).await;
        let mut body = answer.expect("answered before the upload ends").unwrap();
        let body = body.body_mut();
        assert_eq!(body.data().await.unwrap().unwrap(), "one");
        up.send_data(Bytes::from_static(b"two"), true).unwrap();
        let next = timeout(SOON, body.data())
            .await
            .expect("the second message");
        assert_eq!(next.unwrap().unwrap(), "two");
        assert!(body.data().await.is_none_or(|end| end.unwrap().is_empty()));
    }
    for (request, response) in running.history.completed(2).await {
        assert_eq!(request.path, "/call");
        assert_eq!(response.status, Some(200));
        assert_eq!(response.body.unwrap().size, 6);
    }
}

const GRPC: [&str; 2] = ["application/grpc", "application/grpc-web+proto"];

/// Starts a call with one message and leaves its request open.
async fn call(
    client: &mut h2::client::SendRequest<Bytes>,
    authority: &str,
    mime: &str,
) -> (h2::client::ResponseFuture, h2::SendStream<Bytes>) {
    let request = http::Request::post(format!("https://{authority}/call"))
        .header("content-type", mime)
        .header("x-seen", "as typed")
        .body(())
        .unwrap();
    std::future::poll_fn(|cx| client.poll_ready(cx))
        .await
        .unwrap();
    let (answer, mut up) = client.send_request(request, false).unwrap();
    up.send_data(Bytes::from_static(b"one"), false).unwrap();
    (answer, up)
}

/// EB2-1: with Intercept on, a gRPC request whose messages come with a pause
/// between them waits for its end and is held; nothing leaves before the
/// operator decides.
#[tokio::test]
async fn a_grpc_request_is_held_like_any_other() {
    let origins = Origins::new();
    let (port, got) = two_way_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");
    let mut client = h2_browser(&running, &authority).await;
    running.intercept.set(true, false);
    for (n, mime) in GRPC.into_iter().enumerate() {
        let (answer, mut up) = call(&mut client, &authority, mime).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        up.send_data(Bytes::from_static(b"two"), true).unwrap();
        let id = first_held(&running).await;
        let text = running.intercept.get(id).unwrap().text;
        assert!(text.ends_with(b"\r\n\r\nonetwo"), "{mime}");
        assert_eq!(got.lock().unwrap().len(), n, "{mime}: sent undecided");
        running
            .intercept
            .decide(id, held_since(&running, id), Decision::Forward)
            .unwrap();
        let answer = timeout(SOON, answer).await.unwrap().unwrap();
        assert_eq!(body_of(answer.into_body()).await.unwrap(), b"onetwo");
    }
}

/// EB2-1: a rule that applies to a gRPC request changes it, and one that does
/// not leaves a two-way call alone.
#[tokio::test]
async fn a_grpc_request_is_changed_by_the_rules_that_apply() {
    let origins = Origins::new();
    let (port, got) = two_way_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");
    let mut client = h2_browser(&running, &authority).await;
    let head = rule(RewriteTarget::RequestHead, "as typed", "changed");
    let body = rule(RewriteTarget::RequestBody, "one", "uno");
    for (rule, sent) in [
        (head, ("changed", "onetwo")),
        (body, ("as typed", "unotwo")),
    ] {
        running.intercept.set_rules(&[rule]).unwrap();
        for mime in GRPC {
            let (answer, mut up) = call(&mut client, &authority, mime).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            up.send_data(Bytes::from_static(b"two"), true).unwrap();
            let answer = timeout(SOON, answer).await.unwrap().unwrap();
            let body = body_of(answer.into_body()).await.unwrap();
            assert_eq!(String::from_utf8(body).unwrap(), sent.1, "{mime}");
            let (headers, _) = got.lock().unwrap().pop().unwrap();
            assert_eq!(headers["x-seen"], sent.0, "{mime}");
        }
    }
    let elsewhere = rule(RewriteTarget::RequestHead, "not in it", "changed");
    running.intercept.set_rules(&[elsewhere]).unwrap();
    let (answer, _up) = call(&mut client, &authority, GRPC[0]).await;
    let answer = timeout(SOON, answer).await.expect("passed on").unwrap();
    assert_eq!(answer.status(), 200);
}

/// EB2-1: a call that sends more only after it is answered cannot be held or
/// changed, so with Intercept on or a rule that applies it is refused, with
/// the reason in history, and nothing reaches the server. The state when the
/// wait ends decides: switching Intercept on during it counts.
#[tokio::test]
async fn a_two_way_call_that_cannot_be_held_is_refused() {
    let origins = Origins::new();
    let (port, got) = two_way_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");
    let mut client = h2_browser(&running, &authority).await;
    let mut calls = 0;
    for how in ["on", "switched on while it waits", "a rule"] {
        for mime in GRPC {
            running.intercept.set_rules(&[]).unwrap();
            running.intercept.set(how == "on", false);
            if how == "a rule" {
                let body = rule(RewriteTarget::RequestBody, "x", "y");
                running.intercept.set_rules(&[body]).unwrap();
            }
            let (answer, _up) = call(&mut client, &authority, mime).await;
            if how == "switched on while it waits" {
                running.intercept.set(true, false);
            }
            let answer = timeout(SOON, answer).await;
            let answer = answer.expect("refused").unwrap();
            assert_eq!(answer.status(), 502, "{how}, {mime}");
            let said = String::from_utf8(body_of(answer.into_body()).await.unwrap()).unwrap();
            let by = if how == "a rule" {
                "match and replace cannot change a streaming call"
            } else {
                "Intercept cannot hold a streaming call"
            };
            assert!(said.contains(by), "{how}, {mime}: {said}");
            assert!(got.lock().unwrap().is_empty(), "{how}, {mime}: it was sent");
            assert!(running.intercept.list().is_empty(), "{how}, {mime}");
            calls += 1;
            let done = running.history.completed(calls).await;
            let (request, response) = done.last().unwrap();
            assert!(request.note.as_ref().unwrap().contains(by), "{request:?}");
            assert!(response.error.as_ref().unwrap().contains(by));
            assert_eq!(response.status, None);
        }
    }
    // Off again, the same call goes both ways.
    running.intercept.set_rules(&[]).unwrap();
    running.intercept.set(false, false);
    let (answer, mut up) = call(&mut client, &authority, GRPC[0]).await;
    let mut answer = timeout(SOON, answer).await.expect("passed on").unwrap();
    let body = answer.body_mut();
    assert_eq!(body.data().await.unwrap().unwrap(), "one");
    up.send_data(Bytes::from_static(b"two"), true).unwrap();
    assert_eq!(body.data().await.unwrap().unwrap(), "two");
}

/// EB2-1, the same gap for every other upload: one that pauses is still held
/// when Intercept is switched on during the pause.
#[tokio::test]
async fn an_upload_is_held_when_intercept_is_switched_on_while_it_waits() {
    let origins = Origins::new();
    let (port, got) = two_way_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{port}");
    let mut client = h2_browser(&running, &authority).await;
    let (answer, mut up) = call(&mut client, &authority, "application/octet-stream").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    running.intercept.set(true, false);
    // Past the 3 seconds after which it would have been passed on.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(got.lock().unwrap().is_empty(), "sent undecided");
    up.send_data(Bytes::from_static(b"two"), true).unwrap();
    let id = first_held(&running).await;
    running
        .intercept
        .decide(id, held_since(&running, id), Decision::Forward)
        .unwrap();
    let answer = timeout(SOON, answer).await.unwrap().unwrap();
    assert_eq!(body_of(answer.into_body()).await.unwrap(), b"onetwo");
}

/// An upload over 32 MiB is passed on whatever is switched on, so history must
/// say that Intercept did not hold it, or that no rule changed it.
#[tokio::test]
async fn history_says_when_a_large_upload_was_not_held() {
    const SIZE: usize = 33 * 1024 * 1024;
    let origins = Origins::new();
    let h1 = h1_origin(None, |_| ok("done", &["Connection: close"])).await;
    let (h2, _) = two_way_origin(origins.tls("a.test", &[b"h2"])).await;
    let running = start(&origins, &["a.test"], true).await;
    let authority = format!("a.test:{h2}");
    let mut client = h2_browser(&running, &authority).await;
    let mut sent = 0;
    for (hold, change, said) in [
        (
            true,
            false,
            "not held in Intercept, because it is over 32 MiB; ",
        ),
        (
            false,
            true,
            "not changed by match and replace, because it is over 32 MiB; ",
        ),
        (false, false, ""),
    ] {
        running.intercept.set(hold, false);
        let body = rule(RewriteTarget::RequestBody, "x", "y");
        let rules = if change { vec![body] } else { Vec::new() };
        running.intercept.set_rules(&rules).unwrap();

        let mut browser = dial(running.proxy.address()).await;
        let head = format!(
            "POST http://a.test:{0}/up HTTP/1.1\r\nHost: a.test:{0}\r\nContent-Length: {SIZE}\r\n\r\n",
            h1.port
        );
        browser.write_all(head.as_bytes()).await.unwrap();
        browser.write_all(&vec![b'a'; SIZE]).await.unwrap();
        let answer = read_until(&mut browser, "done").await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

        let (answer, mut up) = call(&mut client, &authority, "application/octet-stream").await;
        let upload = tokio::spawn(async move {
            let mut left = Bytes::from(vec![b'a'; SIZE]);
            while !left.is_empty() {
                up.reserve_capacity(left.len().min(64 * 1024));
                let room = std::future::poll_fn(|cx| up.poll_capacity(cx)).await;
                let part = left.split_to(room.unwrap().unwrap().min(left.len()));
                up.send_data(part, false).unwrap();
            }
            up.send_data(Bytes::new(), true).unwrap();
        });
        let answer = timeout(SOON, answer).await;
        let got = body_of(answer.unwrap().unwrap().into_body()).await.unwrap();
        assert_eq!(got.len(), SIZE + 3);
        upload.await.unwrap();

        sent += 2;
        let done = running.history.completed(sent).await;
        let notes: Vec<_> = done[sent - 2..]
            .iter()
            .map(|(request, _)| request.note.clone().unwrap())
            .collect();
        assert_eq!(
            notes,
            [
                format!(
                    "{said}request body of {SIZE} bytes forwarded but not stored (over 32 MiB)"
                ),
                format!("{said}request body over 32 MiB: forwarded, only the first 32 MiB stored"),
            ]
        );
    }
}
