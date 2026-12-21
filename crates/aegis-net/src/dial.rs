// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The only code in Aegis that resolves names or opens outbound sockets.
//! The boundary check refuses this attribute anywhere else.
#![allow(clippy::disallowed_methods)]

use std::{io, net::IpAddr, net::SocketAddr, time::Duration};

use aegis_scope::{AuthorizedTarget, Lease};
use tokio::net::TcpStream;

use crate::guard::{Guarded, guarded};

/// One lookup through the system resolver, so `/etc/hosts`, VPN and lab DNS
/// behave as the operator expects. The answer is untrusted until checked.
pub(crate) async fn lookup(host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
    Ok(tokio::net::lookup_host((host, port))
        .await?
        .map(|address| address.ip())
        .collect())
}

/// Connects to one of the target's checked addresses. Takes no host name, so
/// nothing can be resolved again between the check and the connection.
///
/// The connection attempt, and every read and write on the stream returned,
/// happens only while the target's lease holds.
pub(crate) async fn connect(
    target: &AuthorizedTarget,
    per_address: Duration,
) -> io::Result<(Guarded<TcpStream>, SocketAddr)> {
    let lease = target.lease().ok_or_else(crate::guard::refused)?;
    let mut last = io::Error::new(io::ErrorKind::NotConnected, "no address");
    for &address in target.addresses() {
        let attempt = guarded(lease, TcpStream::connect(address));
        match tokio::time::timeout(per_address, attempt).await {
            Ok(Ok(Ok(stream))) => {
                // Defence in depth: the kernel must agree about the peer.
                let peer = stream.peer_addr()?;
                if (peer.ip().to_canonical(), peer.port()) != (address.ip(), address.port()) {
                    return Err(io::Error::other("connected to an unexpected address"));
                }
                // Small writes go out at once. With Nagle on, the request
                // that follows a TLS handshake's last flight waited for the
                // server's delayed ACK: about 40 ms on every new HTTPS
                // connection through the proxy (PERFORMANCE.md).
                let _ = stream.set_nodelay(true);
                return Ok((Guarded::new(stream, lease.clone()), address));
            }
            Ok(Ok(Err(e))) => last = e,
            // Withdrawn: try no further address.
            Ok(Err(_)) => return Err(crate::guard::refused()),
            Err(_) => last = io::Error::from(io::ErrorKind::TimedOut),
        }
    }
    Err(last)
}

/// Connects an out-of-scope tunnel (`AuthorizedTarget::passthrough`). Such a
/// target belongs to no project and holds no lease, so this refuses any other
/// kind: a scoped target always goes through [`connect`] and its lease.
pub(crate) async fn connect_tunnel(
    target: &AuthorizedTarget,
    per_address: Duration,
) -> io::Result<(TcpStream, SocketAddr)> {
    if !target.is_passthrough() {
        return Err(crate::guard::refused());
    }
    let mut last = io::Error::new(io::ErrorKind::NotConnected, "no address");
    for &address in target.addresses() {
        match tokio::time::timeout(per_address, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                let peer = stream.peer_addr()?;
                if (peer.ip().to_canonical(), peer.port()) != (address.ip(), address.port()) {
                    return Err(io::Error::other("connected to an unexpected address"));
                }
                let _ = stream.set_nodelay(true);
                return Ok((stream, address));
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = io::Error::from(io::ErrorKind::TimedOut),
        }
    }
    Err(last)
}

/// Connects to an upstream proxy's checked addresses (ADR-0044). The caller
/// has checked every address with `upstream::check`; this takes addresses,
/// never a name. For scoped traffic the attempt, and every read and write on
/// the stream returned, happen only while the target's lease holds; an
/// out-of-scope tunnel has no lease, as with [`connect_tunnel`].
pub(crate) async fn connect_upstream(
    addresses: &[SocketAddr],
    lease: Option<&Lease>,
    per_address: Duration,
) -> io::Result<(Box<dyn crate::Stream>, SocketAddr)> {
    let mut last = io::Error::new(io::ErrorKind::NotConnected, "no address");
    for &address in addresses {
        let outcome = match lease {
            Some(lease) => {
                match tokio::time::timeout(per_address, guarded(lease, TcpStream::connect(address)))
                    .await
                {
                    Ok(Ok(result)) => Ok(result),
                    // Withdrawn: try no further address.
                    Ok(Err(_)) => return Err(crate::guard::refused()),
                    Err(elapsed) => Err(elapsed),
                }
            }
            None => tokio::time::timeout(per_address, TcpStream::connect(address)).await,
        };
        match outcome {
            Ok(Ok(stream)) => {
                let peer = stream.peer_addr()?;
                if (peer.ip().to_canonical(), peer.port()) != (address.ip(), address.port()) {
                    return Err(io::Error::other("connected to an unexpected address"));
                }
                let _ = stream.set_nodelay(true);
                let stream: Box<dyn crate::Stream> = match lease {
                    Some(lease) => Box::new(Guarded::new(stream, lease.clone())),
                    None => Box::new(stream),
                };
                return Ok((stream, address));
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = io::Error::from(io::ErrorKind::TimedOut),
        }
    }
    Err(last)
}

/// Connects to an operator-configured service endpoint, such as an AI model
/// server. The caller has already checked every address with
/// [`crate::service::check_addresses`]; this takes addresses, never a name, so
/// nothing is resolved again between that check and the connection.
pub(crate) async fn connect_service(
    addresses: &[SocketAddr],
    per_address: Duration,
) -> io::Result<(TcpStream, SocketAddr)> {
    let mut last = io::Error::new(io::ErrorKind::NotConnected, "no address");
    for &address in addresses {
        match tokio::time::timeout(per_address, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                let peer = stream.peer_addr()?;
                if (peer.ip().to_canonical(), peer.port()) != (address.ip(), address.port()) {
                    return Err(io::Error::other("connected to an unexpected address"));
                }
                return Ok((stream, address));
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = io::Error::from(io::ErrorKind::TimedOut),
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    //! `Egress` also drops a revoked request, which would hide a missing gate
    //! here, so the gate is tested on its own.
    #![allow(clippy::unwrap_used)]

    use std::{io::Read, net::TcpListener};

    use aegis_lease::Authority;
    use aegis_model::{HostKind, ProjectId, RuleAction, ScopeRule, ScopeRuleInput};
    use aegis_scope::{Destination, Scope};
    use tokio::io::AsyncWriteExt;

    use super::*;

    fn target(port: u16, authority: Option<&Authority>) -> AuthorizedTarget {
        let rule = ScopeRule {
            id: 1,
            rule: ScopeRuleInput {
                action: RuleAction::Include,
                scheme: None,
                host_kind: HostKind::Exact,
                host: "127.0.0.1".to_owned(),
                port: None,
                path_prefix: None,
                allow_private: true,
                note: None,
            },
        };
        let project = ProjectId::parse("00000000-0000-4000-8000-000000000001").unwrap();
        let mut scope = Scope::new(project, 1, &[rule]).unwrap();
        if let Some(authority) = authority {
            scope = scope.leased(authority.grant());
        }
        scope
            .admit(&Destination::parse(&format!("http://127.0.0.1:{port}/")).unwrap())
            .unwrap()
            .authorize_addresses(&["127.0.0.1".parse().unwrap()], &[])
            .unwrap()
    }

    fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    #[tokio::test]
    async fn a_revoked_or_unleased_target_is_not_connected() {
        let (listener, port) = listener();
        let authority = Authority::new();
        let revoked = target(port, Some(&authority));
        drop(authority.revoke());
        for target in [revoked, target(port, None)] {
            let error = connect(&target, Duration::from_secs(5)).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
        let nothing = listener.accept().unwrap_err();
        assert_eq!(nothing.kind(), io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn the_connected_stream_stays_under_the_lease() {
        let (listener, port) = listener();
        let authority = Authority::new();
        let (mut stream, _) = connect(&target(port, Some(&authority)), Duration::from_secs(5))
            .await
            .unwrap();
        listener.set_nonblocking(false).unwrap();
        let (mut peer, _) = listener.accept().unwrap();

        drop(authority.revoke());
        let error = stream.write_all(b"too late").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        drop(stream);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).unwrap();
        assert!(received.is_empty());
    }
}
