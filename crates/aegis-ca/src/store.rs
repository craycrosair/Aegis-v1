// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The CA on disk: `root.pem` and `ca.json` (the sealed key) in a 0700
//! directory, each file 0600, written by rename so a crash leaves the old
//! state or the new one.

use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

use crate::{
    CaError, CertificateAuthority, Keyring, KeyringError,
    authority::fingerprint,
    seal::{self, KdfParams},
};

/// Shortest passphrase accepted when there is no keyring.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

const ROOT_FILE: &str = "root.pem";
const SEALED_FILE: &str = "ca.json";
const AAD_PREFIX: &[u8] = b"aegis-ca-key-v1:";

/// How the CA key's sealing key is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    /// A random key in the desktop's Secret Service.
    SecretService,
    /// A key derived with Argon2id from the operator's passphrase.
    Passphrase,
}

#[derive(Debug, Serialize, Deserialize)]
struct Sealed {
    version: u32,
    protection: Protection,
    fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<KdfParams>,
    nonce: String,
    key: String,
}

/// What the files say about the CA, without unlocking it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaInfo {
    pub protection: Protection,
    pub fingerprint: String,
    pub subject: String,
    pub not_before: String,
    pub not_after: String,
    pub root_pem: String,
}

/// The CA directory and the keyring it may use.
pub struct CaStore {
    dir: PathBuf,
    keyring: Arc<dyn Keyring>,
}

impl std::fmt::Debug for CaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn ensure_private_dir(path: &Path) -> Result<(), CaError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(CaError::Io(format!(
            "{} is not a plain directory",
            path.display()
        ))),
        Ok(meta) => {
            if meta.permissions().mode() & 0o777 != 0o700 {
                fs::set_permissions(path, Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(path)?;
            fs::set_permissions(path, Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), CaError> {
    let temporary = dir.join(format!(".{name}.new"));
    let _ = fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, dir.join(name))?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

impl CaStore {
    #[must_use]
    pub fn new(dir: PathBuf, keyring: Arc<dyn Keyring>) -> Self {
        Self { dir, keyring }
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path of the public root certificate, for browsers to import.
    #[must_use]
    pub fn root_path(&self) -> PathBuf {
        self.dir.join(ROOT_FILE)
    }

    fn read_sealed(&self) -> Result<Option<(Sealed, String)>, CaError> {
        let sealed = match fs::read(self.dir.join(SEALED_FILE)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let sealed: Sealed = serde_json::from_slice(&sealed)
            .map_err(|_| CaError::Corrupt("ca.json is not readable".to_owned()))?;
        if sealed.version != 1 {
            return Err(CaError::Corrupt(format!(
                "unknown ca.json version {}",
                sealed.version
            )));
        }
        let pem = fs::read_to_string(self.root_path())
            .map_err(|_| CaError::Corrupt("root.pem is missing".to_owned()))?;
        Ok(Some((sealed, pem)))
    }

    /// The CA as the files describe it, or `None` if there is none.
    pub fn info(&self) -> Result<Option<CaInfo>, CaError> {
        let Some((sealed, pem)) = self.read_sealed()? else {
            return Ok(None);
        };
        let der = crate::authority::pem_to_der(&pem)?;
        if fingerprint(&der) != sealed.fingerprint {
            return Err(CaError::Corrupt(
                "root.pem does not match ca.json".to_owned(),
            ));
        }
        let parsed = crate::authority::parse_root(&der)?;
        Ok(Some(CaInfo {
            protection: sealed.protection,
            fingerprint: sealed.fingerprint,
            subject: parsed.subject,
            not_before: rfc3339(parsed.not_before),
            not_after: rfc3339(parsed.not_after),
            root_pem: pem,
        }))
    }

    /// Creates the CA with its sealing key in the Secret Service. Fails with
    /// [`CaError::Keyring`] when there is no usable keyring, so the caller can
    /// offer a passphrase instead.
    pub async fn create_with_keyring(
        &self,
        label: &str,
    ) -> Result<Arc<CertificateAuthority>, CaError> {
        if self.read_sealed()?.is_some() {
            return Err(CaError::Exists);
        }
        let (authority, pkcs8) = CertificateAuthority::generate(label)?;
        let wrapping: Zeroizing<[u8; 32]> = Zeroizing::new(seal::random()?);
        self.keyring
            .store(authority.fingerprint(), wrapping.as_ref())
            .await?;
        let result = self.write(
            &authority,
            &pkcs8,
            &wrapping,
            Protection::SecretService,
            None,
        );
        if result.is_err() {
            let _ = self.keyring.remove(authority.fingerprint()).await;
        }
        result?;
        Ok(Arc::new(authority))
    }

    /// Creates the CA with its key sealed under a passphrase.
    pub async fn create_with_passphrase(
        &self,
        label: &str,
        passphrase: &str,
    ) -> Result<Arc<CertificateAuthority>, CaError> {
        if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(CaError::WeakPassphrase(MIN_PASSPHRASE_CHARS));
        }
        if self.read_sealed()?.is_some() {
            return Err(CaError::Exists);
        }
        let (authority, pkcs8) = CertificateAuthority::generate(label)?;
        let salt: [u8; 16] = seal::random()?;
        let params = KdfParams::DEFAULT;
        let passphrase = Zeroizing::new(passphrase.as_bytes().to_vec());
        let wrapping =
            tokio::task::spawn_blocking(move || seal::derive(&passphrase, &salt, params))
                .await
                .map_err(|e| CaError::Io(e.to_string()))??;
        self.write(
            &authority,
            &pkcs8,
            &wrapping,
            Protection::Passphrase,
            Some((salt, params)),
        )?;
        Ok(Arc::new(authority))
    }

    fn write(
        &self,
        authority: &CertificateAuthority,
        pkcs8: &[u8],
        wrapping: &[u8; 32],
        protection: Protection,
        kdf: Option<([u8; 16], KdfParams)>,
    ) -> Result<(), CaError> {
        ensure_private_dir(&self.dir)?;
        let aad = [AAD_PREFIX, authority.fingerprint().as_bytes()].concat();
        let (nonce, sealed) = seal::seal(wrapping, pkcs8, &aad)?;
        let record = Sealed {
            version: 1,
            protection,
            fingerprint: authority.fingerprint().to_owned(),
            salt: kdf.map(|(salt, _)| seal::hex(&salt)),
            kdf: kdf.map(|(_, params)| params),
            nonce: seal::hex(&nonce),
            key: seal::hex(&sealed),
        };
        let json = serde_json::to_vec_pretty(&record).map_err(|e| CaError::Io(e.to_string()))?;
        write_private(&self.dir, ROOT_FILE, authority.root_pem().as_bytes())?;
        write_private(&self.dir, SEALED_FILE, &json)?;
        Ok(())
    }

    /// Unlocks the CA. A passphrase is needed only for a CA protected by one.
    pub async fn unlock(
        &self,
        passphrase: Option<&str>,
    ) -> Result<Arc<CertificateAuthority>, CaError> {
        let Some((sealed, pem)) = self.read_sealed()? else {
            return Err(CaError::Missing);
        };
        let wrapping: Zeroizing<[u8; 32]> = match sealed.protection {
            Protection::SecretService => {
                let secret = self.keyring.fetch(&sealed.fingerprint).await?;
                let array: [u8; 32] = secret.as_slice().try_into().map_err(|_| {
                    CaError::Corrupt("the keyring entry has the wrong size".to_owned())
                })?;
                Zeroizing::new(array)
            }
            Protection::Passphrase => {
                let passphrase = Zeroizing::new(
                    passphrase
                        .ok_or(CaError::PassphraseRequired)?
                        .as_bytes()
                        .to_vec(),
                );
                let salt = seal::unhex(sealed.salt.as_deref().unwrap_or_default())?;
                let params = sealed.kdf.ok_or_else(|| {
                    CaError::Corrupt("missing key derivation settings".to_owned())
                })?;
                tokio::task::spawn_blocking(move || seal::derive(&passphrase, &salt, params))
                    .await
                    .map_err(|e| CaError::Io(e.to_string()))??
            }
        };
        let aad = [AAD_PREFIX, sealed.fingerprint.as_bytes()].concat();
        let pkcs8 = seal::open(
            &wrapping,
            &seal::unhex(&sealed.nonce)?,
            &seal::unhex(&sealed.key)?,
            &aad,
        )?;
        let authority = CertificateAuthority::load(&pem, &pkcs8)?;
        if authority.fingerprint() != sealed.fingerprint {
            return Err(CaError::Corrupt(
                "root.pem does not match ca.json".to_owned(),
            ));
        }
        Ok(Arc::new(authority))
    }

    /// Deletes the CA: its keyring entry, the sealed key and the root. The
    /// key is unrecoverable afterwards.
    pub async fn delete(&self) -> Result<(), CaError> {
        if let Ok(Some((sealed, _))) = self.read_sealed()
            && sealed.protection == Protection::SecretService
        {
            match self.keyring.remove(&sealed.fingerprint).await {
                Ok(()) | Err(KeyringError::NotFound | KeyringError::Unavailable) => {}
                Err(other) => return Err(other.into()),
            }
        }
        for name in [SEALED_FILE, ROOT_FILE] {
            match fs::remove_file(self.dir.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}
