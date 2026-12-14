// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Out-of-scope traffic: opaque tunnels and single plain-HTTP requests,
//! never intercepted or recorded (ADR-0010 to ADR-0012). The address is
//! still checked: Aegis's own listeners, unspecified, link-local and
//! reserved addresses are refused, and private ones only for a loopback
//! client on a loopback listener.

use std::net::SocketAddr;

use aegis_http::{BodyCapture, HeadReader, RequestHead, copy_body, header_value, request_framing};
use aegis_net::{CancellationToken, TunnelClient};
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

async fn open(
    shared: &Shared,
    destination: &Destination,
    peer: SocketAddr,
) -> Result<TcpStream, (u16, String)> {
    let addresses = shared
        .egress
        .resolve_tunnel(destination.host(), destination.port())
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
        .connect_tunnel(&target)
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
    let _open = shared.tunnels.add(destination, cancel.clone());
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
    let (mut up_read, mut up_write) = upstream.into_split();
    if up_write.write_all(&wire_head).await.is_err() {
        return;
    }
    let upgrade = header_value(&head.headers, "upgrade").is_some();
    if upgrade {
        let (read, leftover) = browser.into_parts();
        let Ok(browser) = read.reunite(out) else {
            return;
        };
        let Ok(upstream) = up_read.reunite(up_write) else {
            return;
        };
        let cancel = cancel.child_token();
        let _open = shared.tunnels.add(destination, cancel.clone());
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
