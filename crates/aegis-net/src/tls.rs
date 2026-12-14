// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use std::{io, sync::Arc};

use aegis_scope::Host;
use rustls::{ClientConfig, RootCertStore, client::Resumption, pki_types::ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::NetError;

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
        .map_err(|e| NetError::Tls(e.to_string()))?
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
            .map_err(|_| NetError::Tls("the host name cannot be used with TLS".to_owned()))?,
        Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
    };
    TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(|e| NetError::Tls(describe(&e)))
}

fn describe(error: &io::Error) -> String {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .map_or_else(|| "the handshake failed".to_owned(), ToString::to_string)
}
