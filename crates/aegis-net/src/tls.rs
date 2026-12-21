// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
use std::{io, sync::Arc};

use aegis_scope::Host;
use rustls::{ClientConfig, RootCertStore, client::Resumption, pki_types::ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{NetError, error::TlsFailure};

/// Standard certificate verification against `roots`. There is deliberately no
/// way to configure a different verifier.
pub(crate) fn config(roots: RootCertStore) -> Result<Arc<ClientConfig>, NetError> {
    config_with_alpn(roots, vec![b"http/1.1".to_vec()])
}

/// The same verification, offering the given application protocols.
pub(crate) fn config_with_alpn(
    roots: RootCertStore,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>, NetError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            tracing::warn!(detail = %e, "TLS configuration refused");
            NetError::Tls(TlsFailure::Setup)
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    // Every connection presents and verifies a certificate.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// The system trust store, including certificates the operator added.
pub(crate) fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
}

/// The handshake names the host from the URL, never the address connected to
/// (unless the URL itself names an address).
pub(crate) async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    config: Arc<ClientConfig>,
    host: &Host,
    stream: S,
) -> Result<TlsStream<S>, NetError> {
    let name = match host {
        Host::Domain(name) => ServerName::try_from(name.clone())
            .map_err(|_| NetError::Tls(TlsFailure::InvalidHostName))?,
        Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
    };
    TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(|e| NetError::Tls(describe(&e)))
}

/// The handshake with an HTTPS upstream proxy (ADR-0044), verified against
/// the proxy's own name from the operator's settings, or its address.
pub(crate) async fn handshake_proxy<S: AsyncRead + AsyncWrite + Unpin>(
    config: Arc<ClientConfig>,
    host: &str,
    stream: S,
) -> Result<TlsStream<S>, TlsFailure> {
    let name = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(host.to_owned()).map_err(|_| TlsFailure::InvalidHostName)?,
    };
    TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(|e| describe(&e))
}

/// The kind of failure for people; the library's text for the log only.
fn describe(error: &io::Error) -> TlsFailure {
    let tls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    let failure = tls.map_or(TlsFailure::HandshakeFailed, TlsFailure::from_rustls);
    match tls {
        Some(detail) => tracing::debug!(code = failure.code(), %detail, "TLS handshake failed"),
        None => {
            tracing::debug!(code = failure.code(), kind = ?error.kind(), "TLS handshake failed")
        }
    }
    failure
}
