// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! One browser connection: the first request decides what it is.
//!
//! ```text
//! CONNECT host:port   in scope  -> TLS terminated with an Aegis leaf, exchanges
//!                                  recorded (not TLS: carried untouched, logged)
//!                     otherwise -> opaque tunnel, not recorded
//! GET http://host/... in scope  -> forwarded and recorded, one connection each
//!                     otherwise -> forwarded once, not recorded, then closed
//! GET /...  (origin-form)       -> closed unanswered: nothing is served on the
//!                                  proxy port (SR-26)
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_http::{HeadReader, Limits, RequestHead, parse_request_head};
use aegis_model::Scheme;
use aegis_net::{Alpn, CancellationToken, Protocol};
use aegis_scope::{Destination, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::LazyConfigAcceptor;

use crate::h1::{After, Exchange, IDLE, failed};
use crate::io::{Prefixed, reply};
use crate::record::{Origin, RecordedRequest, now_ms};
use crate::{Shared, certs, h1, h2, tunnel};

/// Waiting for the browser's first bytes after the tunnel is established.
const FIRST_BYTES: Duration = Duration::from_secs(10);
/// The browser's side of the TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(15);

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

pub(crate) async fn serve(
    shared: Arc<Shared>,
    stream: TcpStream,
    peer: SocketAddr,
    cancel: CancellationToken,
) {
    if !peer.ip().to_canonical().is_loopback() {
        return;
    }
    let (read, mut out) = stream.into_split();
    let mut browser = HeadReader::new(read);
    loop {
        let limits = Limits::default();
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            next = tokio::time::timeout(IDLE, browser.request_head(&limits)) => next,
        };
        let Ok(Ok(Some(head))) = next else {
            return;
        };
        if head.method == "CONNECT" {
            let (read, leftover) = browser.into_parts();
            let Ok(stream) = read.reunite(out) else {
                return;
            };
            connect(&shared, stream, leftover, &head, peer, &cancel).await;
            return;
        }
        if !head
            .target
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        {
            return;
        }
        let Ok(destination) = Destination::parse(&head.target) else {
            reply(&mut out, 400, "the URL cannot be forwarded as written").await;
            return;
        };
        if destination.scheme() != Scheme::Http
            || !crate::edit::host_matches(&head.headers, &destination)
        {
            reply(&mut out, 400, "the Host header does not match the URL").await;
            return;
        }
        let in_scope = match shared.policy.current().await {
            Ok((scope, _)) => scope.admit(&destination).is_ok(),
            Err(_) => {
                reply(&mut out, 503, "the project's scope could not be read").await;
                return;
            }
        };
        let wire_head = origin_form(&head, &destination, !in_scope);
        if !in_scope {
            tunnel::plain(
                &shared,
                browser,
                out,
                &head,
                wire_head,
                destination,
                peer,
                &cancel,
            )
            .await;
            return;
        }
        let Ok(Some((sent, _))) = parse_request_head(&wire_head, &Limits::default()) else {
            return;
        };
        // The full URL, so a scope rule with a path prefix decides this
        // request the same way it decided the admission above.
        let exchange = Exchange {
            shared: &shared,
            origin: &destination,
            cancel: &cancel,
            held_ms: crate::record::HoldClock::default(),
        };
        let mut upstream = None;
        match exchange
            .run(&mut browser, &mut out, sent, &mut upstream)
            .await
        {
            After::KeepAlive => {}
            After::Close => return,
            After::Upgrade(up, recording) => {
                let (read, leftover) = browser.into_parts();
                let Ok(stream) = read.reunite(out) else {
                    return;
                };
                let browser = Prefixed::new(leftover, stream);
                match recording {
                    Some(r) => {
                        crate::ws::relay(
                            browser,
                            up.into_stream(),
                            r,
                            shared.recorder.clone(),
                            shared.intercept.clone(),
                            &cancel,
                        )
                        .await;
                    }
                    None => {
                        tunnel::bridge(browser, up.into_stream(), &cancel).await;
                    }
                }
                return;
            }
        }
    }
}

/// The request as sent to an origin server: origin-form target, proxy
/// headers removed, and for an out-of-scope request `Connection: close`
/// unless it asks for an upgrade.
fn origin_form(head: &RequestHead, destination: &Destination, close: bool) -> Vec<u8> {
    let mut out = format!(
        "{} {} {}\r\n",
        head.method,
        destination.request_target(),
        head.version.as_str()
    )
    .into_bytes();
    let upgrade = head.headers.iter().any(|h| h.is("upgrade"));
    for header in &head.headers {
        if header.is("proxy-connection")
            || header.is("proxy-authorization")
            || (close && !upgrade && header.is("connection"))
        {
            continue;
        }
        out.extend_from_slice(&header.name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(&header.value);
        out.extend_from_slice(b"\r\n");
    }
    if close && !upgrade {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// `host:port`, nothing else (no path, user or scheme).
fn connect_target(target: &str) -> Option<Destination> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b);
    if target.is_empty() || !target.bytes().all(allowed) {
        return None;
    }
    let (_, port) = target.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Destination::parse(&format!("https://{target}/")).ok()
}

fn connect_record(destination: &Destination, note: &str) -> RecordedRequest {
    let authority = format!("{}:{}", destination.host(), destination.port());
    RecordedRequest {
        origin: Origin::Proxy,
        started_at: now_ms(),
        scheme: Scheme::Https,
        host: destination.host().to_string(),
        port: destination.port(),
        http_version: "HTTP/1.1".to_owned(),
        method: "CONNECT".to_owned(),
        path: authority.clone(),
        head: format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes(),
        body: None,
        in_scope: true,
        original: None,
        note: Some(note.to_owned()),
    }
}

async fn connect(
    shared: &Arc<Shared>,
    mut browser: TcpStream,
    leftover: Vec<u8>,
    head: &RequestHead,
    peer: SocketAddr,
    cancel: &CancellationToken,
) {
    let Some(destination) = connect_target(&head.target) else {
        reply(&mut browser, 400, "the CONNECT target must be host:port").await;
        return;
    };
    let in_scope = match shared.policy.current().await {
        Ok((scope, _)) => scope.admit(&destination).is_ok(),
        Err(_) => {
            reply(&mut browser, 503, "the project's scope could not be read").await;
            return;
        }
    };
    if !in_scope {
        tunnel::connect(shared, browser, leftover, destination, peer, cancel).await;
        return;
    }
    let started = Instant::now();
    let exchange = Exchange {
        shared,
        origin: &destination,
        cancel,
        held_ms: crate::record::HoldClock::default(),
    };
    let Some(ca) = shared.certs.get() else {
        let reason = "the certificate authority is locked, so this in-scope host cannot be \
                      intercepted; unlock it in Aegis";
        shared.report(reason.to_owned());
        reply(&mut browser, 503, reason).await;
        exchange
            .record_failure(
                connect_record(&destination, "not intercepted"),
                reason.to_owned(),
                started,
            )
            .await;
        return;
    };
    if browser.write_all(ESTABLISHED).await.is_err() {
        return;
    }

    let mut first = leftover;
    if first.is_empty() {
        let mut buf = vec![0u8; 4096];
        let read = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            read = tokio::time::timeout(FIRST_BYTES, browser.read(&mut buf)) => read,
        };
        match read {
            Ok(Ok(0)) | Ok(Err(_)) => return,
            Ok(Ok(n)) => first.extend_from_slice(&buf[..n]),
            // The client waits for the server to speak first: not TLS.
            Err(_) => {}
        }
    }
    let browser = Prefixed::new(first.clone(), browser);
    if first.first() != Some(&0x16) {
        raw(shared, browser, &destination, cancel).await;
        return;
    }

    let start = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        start = tokio::time::timeout(
            HANDSHAKE,
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), browser),
        ) => start,
    };
    let Ok(Ok(start)) = start else { return };
    let hello = start.client_hello();
    if let Some(sni) = hello.server_name() {
        let matches = match destination.host() {
            Host::Domain(name) => name.eq_ignore_ascii_case(sni.trim_end_matches('.')),
            Host::Ip(_) => false,
        };
        if !matches {
            // A different name inside an approved tunnel would reach another
            // virtual host the scope never saw (SR-05).
            return;
        }
    }
    let offered: Vec<Vec<u8>> = hello
        .alpn()
        .map(|protocols| protocols.map(<[u8]>::to_vec).collect())
        .unwrap_or_default();
    let offers_h2 = offered.iter().any(|p| p == b"h2");
    let offers_h1 = offered.iter().any(|p| p == b"http/1.1");
    let alpn = if offers_h2 {
        Alpn::H2OrHttp1
    } else {
        Alpn::Http1
    };
    let upstream = shared
        .egress
        .open(&*shared.policy, &destination, alpn, cancel)
        .await;
    if let Err(e) = &upstream
        && crate::scope_moved(e)
    {
        // The scope changed since the CONNECT was decided: close, and the
        // browser's next connection is decided afresh. Other failures (an
        // address the scope refuses, an untrusted certificate) are answered
        // inside the tunnel, so the operator sees why.
        return;
    }
    let upstream_h2 = matches!(&upstream, Ok(opened) if opened.protocol == Protocol::H2);
    let chosen: Option<&[u8]> = if offered.is_empty() {
        None
    } else if upstream_h2 {
        Some(b"h2")
    } else if offers_h1 {
        Some(b"http/1.1")
    } else {
        // Only HTTP/2 offered and the server does not speak it.
        return;
    };
    let config = match certs::server_config(&ca, destination.host(), chosen) {
        Ok(config) => config,
        Err(reason) => {
            shared.report(format!("no certificate could be issued: {reason}"));
            return;
        }
    };
    let tls = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        tls = tokio::time::timeout(HANDSHAKE, start.into_stream(config)) => tls,
    };
    let Ok(Ok(tls)) = tls else { return };
    match upstream {
        Ok(opened) if opened.protocol == Protocol::H2 => {
            h2::serve(shared, tls, opened, &destination, cancel).await;
        }
        upstream => h1::serve(shared, tls, upstream, &destination, cancel).await,
    }
}

/// In scope but not TLS: carried untouched to the same host and port and
/// logged as a connection.
async fn raw(
    shared: &Shared,
    browser: Prefixed<TcpStream>,
    destination: &Destination,
    cancel: &CancellationToken,
) {
    let started = Instant::now();
    let note = "not TLS: carried through untouched; its contents are not recorded";
    let Ok(plain) = Destination::parse(&format!(
        "http://{}:{}/",
        destination.host(),
        destination.port()
    )) else {
        return;
    };
    let exchange = Exchange {
        shared,
        origin: destination,
        cancel,
        held_ms: crate::record::HoldClock::default(),
    };
    let opened = shared
        .egress
        .open(&*shared.policy, &plain, Alpn::Http1, cancel)
        .await;
    let opened = match opened {
        Ok(opened) => opened,
        Err(e) => {
            exchange
                .record_failure(connect_record(destination, note), e.to_string(), started)
                .await;
            return;
        }
    };
    let id = match shared
        .recorder
        .begin(connect_record(destination, note))
        .await
    {
        Ok(id) => id,
        Err(e) => {
            shared.report(e.to_string());
            return;
        }
    };
    let remote = opened.connected.ip().to_string();
    let via = opened.upstream.clone();
    let (up, down) = tunnel::bridge(browser, opened.stream, cancel).await;
    let mut response = failed(String::new(), started);
    response.error = None;
    response.remote_ip = Some(remote);
    response.upstream = via;
    response.note = Some(format!("{note}; {up} bytes sent, {down} bytes received"));
    if let Err(e) = shared.recorder.complete(id, response).await {
        shared.report(e.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_targets_are_host_and_port_only() {
        assert_eq!(connect_target("a.test:443").unwrap().port(), 443);
        assert_eq!(connect_target("[::1]:8443").unwrap().port(), 8443);
        for bad in [
            "a.test",
            "a.test:",
            "a.test:x",
            "u@a.test:443",
            "a.test/x:443",
            "",
            "[::1]",
        ] {
            assert!(connect_target(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn origin_form_drops_proxy_headers() {
        let raw = b"GET http://a.test/x?y HTTP/1.1\r\nHost: a.test\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\n";
        let (head, _) = parse_request_head(raw, &Limits::default())
            .unwrap()
            .unwrap();
        let destination = Destination::parse(&head.target).unwrap();
        assert_eq!(
            origin_form(&head, &destination, false),
            b"GET /x?y HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\n\r\n"
        );
        assert_eq!(
            origin_form(&head, &destination, true),
            b"GET /x?y HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"
        );
    }
}
