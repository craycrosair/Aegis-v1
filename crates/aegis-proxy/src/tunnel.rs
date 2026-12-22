// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Out-of-scope traffic: opaque tunnels and single plain-HTTP requests,
//! never intercepted or recorded (ADR-0010 to ADR-0012). The address is
//! still checked: Aegis's own listeners, unspecified, link-local and
//! reserved addresses are refused, and private ones only for a loopback
//! client on a loopback listener.

use std::net::SocketAddr;

use aegis_http::{BodyCapture, HeadReader, RequestHead, copy_body, header_value, request_framing};
use aegis_net::{CancellationToken, Stream, TunnelClient};
use aegis_scope::{AuthorizedTarget, Destination};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::Shared;
use crate::h1::MAX_FORWARD;
use crate::io::{Prefixed, reply};

/// Copies both ways until either side closes or `cancel` fires. Returns the
/// bytes sent to `b` and to `a`.
pub(crate) async fn bridge<A, B>(mut a: A, mut b: B, cancel: &CancellationToken) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => (0, 0),
        copied = tokio::io::copy_bidirectional(&mut a, &mut b) => copied.unwrap_or((0, 0)),
    }
}

/// Resolves, checks and connects an out-of-scope target, directly or through
/// the upstream proxy the project's rules choose (ADR-0044). Rules that
/// cannot be read connect nothing: a project that must use an upstream
/// never falls back to a direct connection.
async fn open(
    shared: &Shared,
    destination: &Destination,
    peer: SocketAddr,
) -> Result<Box<dyn Stream>, (u16, String)> {
    let routes = shared.policy.routes().await.map_err(|_| {
        (
            502,
            "the project's upstream proxy settings could not be read, so nothing was sent"
                .to_owned(),
        )
    })?;
    let addresses = shared
        .egress
        .resolve_tunnel(destination.host(), destination.port(), &routes)
        .await
        .map_err(|e| (502, e.to_string()))?;
    let target = AuthorizedTarget::passthrough(
        destination.clone(),
        &addresses,
        TunnelClient {
            peer,
            bind: shared.bind,
        },
        &shared.egress.listeners(),
    )
    .map_err(|e| (403, e.to_string()))?;
    shared
        .egress
        .connect_tunnel(&target, &routes)
        .await
        .map(|(stream, _)| stream)
        .map_err(|e| (502, e.to_string()))
}

/// An out-of-scope CONNECT: answered once the target is connected, then
/// bytes are copied untouched.
pub(crate) async fn connect(
    shared: &Shared,
    mut browser: TcpStream,
    leftover: Vec<u8>,
    destination: Destination,
    plain: Destination,
    peer: SocketAddr,
    cancel: &CancellationToken,
) {
    let mut upstream = match open(shared, &destination, peer).await {
        Ok(upstream) => upstream,
        Err((status, reason)) => {
            reply(&mut browser, status, &reason).await;
            return;
        }
    };
    if browser
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
        return;
    }
    let cancel = cancel.child_token();
    // Not read, so what it carries is not known: either scheme coming into
    // scope closes it.
    let _open = shared.tunnels.add(vec![destination, plain], cancel.clone());
    bridge(browser, upstream, &cancel).await;
}

/// An out-of-scope tunnel whose CONNECT was already answered: the scope
/// names the host, but not for the scheme the tunnel turned out to carry.
pub(crate) async fn established(
    shared: &Shared,
    browser: Prefixed<TcpStream>,
    destination: Destination,
    peer: SocketAddr,
    cancel: &CancellationToken,
) {
    let Ok(upstream) = open(shared, &destination, peer).await else {
        return;
    };
    let cancel = cancel.child_token();
    let _open = shared.tunnels.add(vec![destination], cancel.clone());
    bridge(browser, upstream, &cancel).await;
}

/// One out-of-scope plain-HTTP request: forwarded with `Connection: close`
/// (or as an upgrade), the answer copied back, and the browser's connection
/// closed after it, so a second request cannot follow on this connection.
#[allow(clippy::too_many_arguments)] // The connection halves and the request already read.
pub(crate) async fn plain(
    shared: &Shared,
    mut browser: HeadReader<OwnedReadHalf>,
    mut out: OwnedWriteHalf,
    head: &RequestHead,
    wire_head: Vec<u8>,
    destination: Destination,
    peer: SocketAddr,
    cancel: &CancellationToken,
) {
    let framing = match request_framing(head) {
        Ok(framing) => framing,
        Err(e) => {
            reply(
                &mut out,
                400,
                &format!("the request was not forwarded: {e}"),
            )
            .await;
            return;
        }
    };
    let upstream = match open(shared, &destination, peer).await {
        Ok(upstream) => upstream,
        Err((status, reason)) => {
            reply(&mut out, status, &reason).await;
            return;
        }
    };
    let (mut up_read, mut up_write) = tokio::io::split(upstream);
    if up_write.write_all(&wire_head).await.is_err() {
        return;
    }
    let upgrade = header_value(&head.headers, "upgrade").is_some();
    if upgrade {
        let (read, leftover) = browser.into_parts();
        let Ok(browser) = read.reunite(out) else {
            return;
        };
        let upstream = up_read.unsplit(up_write);
        let cancel = cancel.child_token();
        let _open = shared.tunnels.add(vec![destination], cancel.clone());
        bridge(Prefixed::new(leftover, browser), upstream, &cancel).await;
        return;
    }
    let mut capture = BodyCapture::new(0);
    let sent = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        sent = copy_body(&mut browser, framing, Some(&mut up_write), &mut capture, MAX_FORWARD) => sent,
    };
    if sent.is_err() {
        return;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        _ = tokio::io::copy(&mut up_read, &mut out) => {}
    }
    let _ = out.shutdown().await;
}
