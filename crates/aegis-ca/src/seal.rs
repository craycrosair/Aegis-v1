// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! XChaCha20-Poly1305 sealing and Argon2id key derivation.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CaError, authority::getrandom};

/// Argon2id cost, stored with each file so it can be raised later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl KdfParams {
    /// 64 MiB, three passes, one lane (RFC 9106 second recommendation).
    pub(crate) const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        lanes: 1,
    };
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], CaError> {
    let mut bytes = [0u8; N];
    getrandom(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn derive(
    passphrase: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CaError> {
    // Refuse a cost no real file of ours carries, so a crafted file cannot make
    // unlocking allocate without bound.
    if params.memory_kib > 1 << 21 || params.iterations > 64 || params.lanes > 16 {
        return Err(CaError::Corrupt(
            "key derivation settings out of range".to_owned(),
        ));
    }
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.memory_kib, params.iterations, params.lanes, Some(32))
            .map_err(|_| CaError::Corrupt("key derivation settings out of range".to_owned()))?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|_| CaError::Corrupt("key derivation failed".to_owned()))?;
    Ok(key)
}

pub(crate) fn seal(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; 24], Vec<u8>), CaError> {
    let nonce: [u8; 24] = random()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let sealed = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CaError::Corrupt("encryption failed".to_owned()))?;
    Ok((nonce, sealed))
}

pub(crate) fn open(
    key: &[u8; 32],
    nonce: &[u8],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CaError> {
    if nonce.len() != 24 {
        return Err(CaError::Corrupt("bad nonce".to_owned()));
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad })
        .map(Zeroizing::new)
        .map_err(|_| CaError::WrongKey)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Result<Vec<u8>, CaError> {
    if !text.len().is_multiple_of(2) {
        return Err(CaError::Corrupt("bad hex".to_owned()));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(text.get(i..i + 2).unwrap_or("zz"), 16)
                .map_err(|_| CaError::Corrupt("bad hex".to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing_round_trips_and_detects_tampering() {
        let key = [7u8; 32];
        let (nonce, mut sealed) = seal(&key, b"secret", b"aad").unwrap();
        assert_eq!(
            open(&key, &nonce, &sealed, b"aad").unwrap().as_slice(),
            b"secret"
        );
        assert_eq!(
            open(&key, &nonce, &sealed, b"other"),
            Err(CaError::WrongKey)
        );
        assert_eq!(
            open(&[8u8; 32], &nonce, &sealed, b"aad"),
            Err(CaError::WrongKey)
        );
        sealed[0] ^= 1;
        assert_eq!(open(&key, &nonce, &sealed, b"aad"), Err(CaError::WrongKey));
    }

    #[test]
    fn derivation_depends_on_passphrase_and_salt() {
        let cheap = KdfParams {
            memory_kib: 64,
            iterations: 1,
            lanes: 1,
        };
        let a = derive(b"one passphrase", b"0123456789abcdef", cheap).unwrap();
        let b = derive(b"one passphrase", b"0123456789abcdef", cheap).unwrap();
        let c = derive(b"two passphrase", b"0123456789abcdef", cheap).unwrap();
        let d = derive(b"one passphrase", b"fedcba9876543210", cheap).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
        assert_ne!(*a, *d);
        let huge = KdfParams {
            memory_kib: u32::MAX,
            iterations: 1,
            lanes: 1,
        };
        assert!(derive(b"x", b"0123456789abcdef", huge).is_err());
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(unhex(&hex(&[0, 255, 16])).unwrap(), vec![0, 255, 16]);
        assert!(unhex("abc").is_err());
        assert!(unhex("zz").is_err());
    }
}
