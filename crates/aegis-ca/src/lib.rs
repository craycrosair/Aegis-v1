// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The interception certificate authority (ADR-0007, `docs/WP3_DESIGN.md`
//! section 7).
//!
//! One CA per user installation. Its private key is never written in
//! plaintext: it is sealed with XChaCha20-Poly1305 under a key held in the
//! desktop's Secret Service, or derived with Argon2id from a passphrase the
//! operator chooses when no Secret Service is available. Leaf certificates
//! are issued on demand per host, carry only that host, and live in memory.
//!
//! This crate never installs trust anywhere. The dedicated browser profiles
//! that trust the CA belong to the browser launcher.

mod archive;
mod authority;
mod keyring;
mod seal;
mod store;

pub use archive::{
    ARCHIVE_MAGIC, ArchiveError, FRAME as ARCHIVE_FRAME, MAX_MANIFEST, open_archive, seal_archive,
};
pub use authority::{CertificateAuthority, Leaf, LeafName};
pub use keyring::{
    CallbackKeyring, Keyring, KeyringError, MemoryKeyring, ProviderKeyring, SecretServiceKeyring,
    UpstreamKeyring,
};
pub use store::{CaInfo, CaStore, MIN_PASSPHRASE_CHARS, Protection};
/// Secrets passed to this crate's functions are held in this wrapper.
pub use zeroize::Zeroizing;

/// Why a CA operation failed. Messages hold no key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaError {
    #[error("no CA exists yet")]
    Missing,
    #[error("a CA already exists")]
    Exists,
    #[error("the passphrase is wrong, or the CA file was changed")]
    WrongKey,
    #[error("the passphrase must be at least {0} characters")]
    WeakPassphrase(usize),
    #[error("this CA is protected by a passphrase; enter it to unlock")]
    PassphraseRequired,
    #[error("the desktop keyring: {0}")]
    Keyring(KeyringError),
    #[error("the CA files are damaged: {0}")]
    Corrupt(String),
    #[error("certificate error: {0}")]
    Certificate(String),
    #[error("file error: {0}")]
    Io(String),
}

impl From<std::io::Error> for CaError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<rcgen::Error> for CaError {
    fn from(error: rcgen::Error) -> Self {
        Self::Certificate(error.to_string())
    }
}

impl From<KeyringError> for CaError {
    fn from(error: KeyringError) -> Self {
        Self::Keyring(error)
    }
}
