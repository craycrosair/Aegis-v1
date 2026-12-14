// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The proxy's listening socket: the one place outside `aegis-net` that may
//! bind (ADR-0016). It binds the IPv4 loopback address only, so nothing on the
//! network can reach the proxy (SR-25, AT-11).

use std::net::{Ipv4Addr, SocketAddr};

use tokio::net::TcpListener;

/// Binds `127.0.0.1:port`; port 0 lets the system choose.
#[allow(clippy::disallowed_methods)] // ADR-0016: the proxy's listener, loopback only.
pub(crate) async fn bind_loopback(port: u16) -> std::io::Result<TcpListener> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await?;
    let bound = listener.local_addr()?;
    if !bound.ip().is_loopback() {
        return Err(std::io::Error::other(
            "the proxy listener is not on loopback",
        ));
    }
    Ok(listener)
}
