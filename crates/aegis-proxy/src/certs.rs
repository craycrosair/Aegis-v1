// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Terminating the browser's TLS with a leaf from the Aegis CA.

use std::sync::{Arc, PoisonError, RwLock};

use aegis_ca::{CertificateAuthority, LeafName};
use aegis_scope::Host;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::NoServerSessionStorage;

/// The unlocked CA, or none while it is locked or missing. Interception is
/// refused without one; tunnels and plain HTTP keep working.
#[derive(Debug, Default)]
pub(crate) struct Certificates(RwLock<Option<Arc<CertificateAuthority>>>);

impl Certificates {
    pub(crate) fn set(&self, ca: Option<Arc<CertificateAuthority>>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = ca;
    }

    pub(crate) fn get(&self) -> Option<Arc<CertificateAuthority>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

pub(crate) fn leaf_name(host: &Host) -> LeafName {
    match host {
        Host::Domain(name) => LeafName::Dns(name.to_ascii_lowercase()),
        Host::Ip(ip) => LeafName::Ip(*ip),
    }
}

/// A server configuration presenting a leaf for exactly `host`, offering
/// `alpn` (one protocol, mirrored from the upstream) or nothing.
pub(crate) fn server_config(
    ca: &CertificateAuthority,
    host: &Host,
    alpn: Option<&[u8]>,
) -> Result<Arc<ServerConfig>, String> {
    let leaf = ca.leaf(&leaf_name(host)).map_err(|e| e.to_string())?;
    let chain: Vec<CertificateDer<'static>> = leaf
        .chain
        .iter()
        .map(|der| CertificateDer::from(der.clone()))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8.to_vec()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = alpn.map(|p| vec![p.to_vec()]).unwrap_or_default();
    // Each connection is decided afresh; nothing resumes a past decision.
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}
