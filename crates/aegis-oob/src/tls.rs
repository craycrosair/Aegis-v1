// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! A self-signed certificate for the HTTPS callback listener. The listener
//! only needs to complete a handshake so a client's HTTPS callback is seen;
//! clients do not verify it, so a self-signed leaf for the server's domain and
//! its wildcard is enough.

use std::sync::Arc;

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// What went wrong building the TLS configuration.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate generation failed: {0}")]
    Generate(String),
    #[error("rustls configuration failed: {0}")]
    Rustls(String),
}

/// A rustls server configuration presenting a fresh self-signed leaf for
/// `domain` and `*.domain`.
pub fn server_config(domain: &str) -> Result<Arc<ServerConfig>, TlsError> {
    let key = KeyPair::generate().map_err(|e| TlsError::Generate(e.to_string()))?;
    let sans = vec![format!("*.{domain}"), domain.to_string()];
    let mut params = CertificateParams::new(sans).map_err(|e| TlsError::Generate(e.to_string()))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, domain);
    params.distinguished_name = dn;
    let cert = params
        .self_signed(&key)
        .map_err(|e| TlsError::Generate(e.to_string()))?;

    let chain: Vec<CertificateDer<'static>> = vec![cert.der().clone()];
    let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(chain, private)
        .map_err(|e| TlsError::Rustls(e.to_string()))?;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_config_is_built_for_a_domain() {
        assert!(server_config("oob.example").is_ok());
    }
}
