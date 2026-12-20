// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Passphrase-sealed archive streams (ADR-0041).
//!
//! A 56-byte header (magic, version, Argon2id cost, salt, nonce prefix)
//! followed by frames of a 4-byte little-endian length and XChaCha20-Poly1305
//! ciphertext. Frame `i` uses nonce `prefix ‖ i (big-endian u32) ‖ last` and
//! the whole header as associated data (the STREAM construction), so frames
//! cannot be reordered, dropped, cut short or added to. Frame 0 holds the
//! caller's manifest; the payload follows in frames of [`FRAME`] bytes, and
//! the last frame is marked.

use std::io::{Read, Write};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::seal::{KdfParams, derive, random};

/// The first bytes of every archive.
pub const ARCHIVE_MAGIC: &[u8; 8] = b"AEGISAR1";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 8 + 1 + 12 + 16 + 19;
/// Payload bytes per frame.
pub const FRAME: usize = 1024 * 1024;
/// The largest manifest kept in frame 0.
pub const MAX_MANIFEST: usize = 64 * 1024;
const TAG: usize = 16;

/// Why an archive could not be written or read.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("this is not an Aegis project archive")]
    NotAnArchive,
    #[error("this archive was made by a newer version of Aegis")]
    NewerVersion,
    #[error("the passphrase is wrong, or this is not an Aegis archive")]
    WrongPassphrase,
    #[error("the archive is damaged or incomplete")]
    Damaged,
    #[error("the manifest is larger than an archive can hold")]
    ManifestTooLarge,
    #[error("file error: {0}")]
    Io(String),
    #[error("encryption failed: {0}")]
    Crypto(String),
}

impl From<std::io::Error> for ArchiveError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

fn nonce(prefix: &[u8; 19], counter: u32, last: bool) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..19].copy_from_slice(prefix);
    n[19..23].copy_from_slice(&counter.to_be_bytes());
    n[23] = u8::from(last);
    n
}

/// Reads until `buf` is full or the input ends; returns how much was read.
fn fill(src: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match src.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

struct Sealer {
    cipher: XChaCha20Poly1305,
    prefix: [u8; 19],
    header: [u8; HEADER_LEN],
    counter: u32,
}

impl Sealer {
    fn frame(
        &mut self,
        dst: &mut impl Write,
        plain: &[u8],
        last: bool,
    ) -> Result<(), ArchiveError> {
        let sealed = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce(&self.prefix, self.counter, last)),
                Payload {
                    msg: plain,
                    aad: &self.header,
                },
            )
            .map_err(|_| ArchiveError::Crypto("a frame could not be sealed".to_owned()))?;
        let len = u32::try_from(sealed.len())
            .map_err(|_| ArchiveError::Crypto("frame too large".to_owned()))?;
        dst.write_all(&len.to_le_bytes())?;
        dst.write_all(&sealed)?;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| ArchiveError::Crypto("the archive is too large".to_owned()))?;
        Ok(())
    }
}

/// Seals `manifest` and everything `src` yields into `dst` under a key
/// derived from `passphrase`.
pub fn seal_archive(
    passphrase: &[u8],
    manifest: &[u8],
    src: &mut impl Read,
    dst: &mut impl Write,
) -> Result<(), ArchiveError> {
    seal_with(passphrase, manifest, src, dst, KdfParams::DEFAULT)
}

fn seal_with(
    passphrase: &[u8],
    manifest: &[u8],
    src: &mut impl Read,
    dst: &mut impl Write,
    kdf: KdfParams,
) -> Result<(), ArchiveError> {
    if manifest.len() > MAX_MANIFEST {
        return Err(ArchiveError::ManifestTooLarge);
    }
    let salt: [u8; 16] = random().map_err(|e| ArchiveError::Crypto(e.to_string()))?;
    let prefix: [u8; 19] = random().map_err(|e| ArchiveError::Crypto(e.to_string()))?;
    let mut header = [0u8; HEADER_LEN];
    header[..8].copy_from_slice(ARCHIVE_MAGIC);
    header[8] = VERSION;
    header[9..13].copy_from_slice(&kdf.memory_kib.to_le_bytes());
    header[13..17].copy_from_slice(&kdf.iterations.to_le_bytes());
    header[17..21].copy_from_slice(&kdf.lanes.to_le_bytes());
    header[21..37].copy_from_slice(&salt);
    header[37..].copy_from_slice(&prefix);
    let key = derive(passphrase, &salt, kdf).map_err(|e| ArchiveError::Crypto(e.to_string()))?;
    let mut sealer = Sealer {
        cipher: XChaCha20Poly1305::new(key.as_ref().into()),
        prefix,
        header,
        counter: 0,
    };
    dst.write_all(&header)?;
    sealer.frame(dst, manifest, false)?;
    // Read one frame ahead so the last one can be marked.
    let mut current = Zeroizing::new(vec![0u8; FRAME]);
    let mut next = Zeroizing::new(vec![0u8; FRAME]);
    let mut have = fill(src, &mut current)?;
    loop {
        let more = if have == FRAME {
            fill(src, &mut next)?
        } else {
            0
        };
        let last = more == 0;
        sealer.frame(dst, &current[..have], last)?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        have = more;
    }
    dst.flush()?;
    Ok(())
}

/// Opens an archive from `src`, writing the payload to `dst`, and returns the
/// manifest. Fails closed: a wrong passphrase, a damaged or cut-short file and
/// bytes after the last frame are all refused; `dst` may hold a partial
/// payload, which the caller must discard.
pub fn open_archive(
    passphrase: &[u8],
    src: &mut impl Read,
    dst: &mut impl Write,
) -> Result<Zeroizing<Vec<u8>>, ArchiveError> {
    let mut header = [0u8; HEADER_LEN];
    if fill(src, &mut header)? != HEADER_LEN || &header[..8] != ARCHIVE_MAGIC {
        return Err(ArchiveError::NotAnArchive);
    }
    if header[8] != VERSION {
        return Err(ArchiveError::NewerVersion);
    }
    let word = |at: usize| {
        u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    let kdf = KdfParams {
        memory_kib: word(9),
        iterations: word(13),
        lanes: word(17),
    };
    let mut prefix = [0u8; 19];
    prefix.copy_from_slice(&header[37..]);
    let key = derive(passphrase, &header[21..37], kdf).map_err(|_| ArchiveError::Damaged)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let mut counter: u32 = 0;
    let mut manifest: Option<Zeroizing<Vec<u8>>> = None;
    let mut sealed = vec![0u8; FRAME + TAG];
    loop {
        let mut len = [0u8; 4];
        if fill(src, &mut len)? != 4 {
            return Err(ArchiveError::Damaged);
        }
        let len = u32::from_le_bytes(len) as usize;
        let limit = if counter == 0 { MAX_MANIFEST } else { FRAME };
        if !(TAG..=limit + TAG).contains(&len) {
            return Err(ArchiveError::Damaged);
        }
        if fill(src, &mut sealed[..len])? != len {
            return Err(ArchiveError::Damaged);
        }
        let opened = |last: bool| {
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce(&prefix, counter, last)),
                    Payload {
                        msg: &sealed[..len],
                        aad: &header,
                    },
                )
                .map(Zeroizing::new)
        };
        if counter == 0 {
            // The manifest frame is never the last one.
            manifest = Some(opened(false).map_err(|_| ArchiveError::WrongPassphrase)?);
        } else {
            let (plain, last) = match opened(false) {
                Ok(p) => (p, false),
                Err(_) => (opened(true).map_err(|_| ArchiveError::Damaged)?, true),
            };
            dst.write_all(&plain)?;
            if last {
                let mut extra = [0u8; 1];
                if fill(src, &mut extra)? != 0 {
                    return Err(ArchiveError::Damaged);
                }
                break;
            }
        }
        counter = counter.checked_add(1).ok_or(ArchiveError::Damaged)?;
    }
    dst.flush()?;
    manifest.ok_or(ArchiveError::Damaged)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: KdfParams = KdfParams {
        memory_kib: 8,
        iterations: 1,
        lanes: 1,
    };

    fn sealed(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        seal_with(
            b"correct horse",
            b"{\"m\":1}",
            &mut &payload[..],
            &mut out,
            CHEAP,
        )
        .unwrap();
        out
    }

    fn open(archive: &[u8], pass: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ArchiveError> {
        let mut out = Vec::new();
        let manifest = open_archive(pass, &mut &archive[..], &mut out)?;
        Ok((manifest.to_vec(), out))
    }

    #[test]
    fn archives_round_trip_at_frame_boundaries() {
        for size in [0, 1, FRAME - 1, FRAME, FRAME + 1, 2 * FRAME] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let (manifest, back) = open(&sealed(&payload), b"correct horse").unwrap();
            assert_eq!(manifest, b"{\"m\":1}");
            assert_eq!(back, payload, "size {size}");
        }
    }

    #[test]
    fn wrong_passphrase_damage_cuts_and_additions_are_refused() {
        let payload = vec![7u8; FRAME + 10];
        let good = sealed(&payload);
        assert!(matches!(
            open(&good, b"wrong horse"),
            Err(ArchiveError::WrongPassphrase)
        ));
        assert!(matches!(
            open(b"not an archive at all", b"x"),
            Err(ArchiveError::NotAnArchive)
        ));
        let mut newer = good.clone();
        newer[8] = 2;
        assert!(matches!(
            open(&newer, b"correct horse"),
            Err(ArchiveError::NewerVersion)
        ));
        // A flipped bit in the payload.
        let mut flipped = good.clone();
        let at = good.len() - 20;
        flipped[at] ^= 1;
        assert!(matches!(
            open(&flipped, b"correct horse"),
            Err(ArchiveError::Damaged)
        ));
        // Cut after the first full payload frame: no frame is marked last.
        let first = HEADER_LEN + 4 + 7 + TAG + 4 + FRAME + TAG;
        assert!(matches!(
            open(&good[..first], b"correct horse"),
            Err(ArchiveError::Damaged)
        ));
        // Cut anywhere else.
        assert!(matches!(
            open(&good[..good.len() - 1], b"correct horse"),
            Err(ArchiveError::Damaged)
        ));
        // Bytes after the last frame.
        let mut longer = good.clone();
        longer.push(0);
        assert!(matches!(
            open(&longer, b"correct horse"),
            Err(ArchiveError::Damaged)
        ));
        // A changed header (here the salt) breaks every frame.
        let mut header = good;
        header[25] ^= 1;
        assert!(matches!(
            open(&header, b"correct horse"),
            Err(ArchiveError::WrongPassphrase)
        ));
    }

    #[test]
    fn an_absurd_key_cost_is_refused_before_any_work() {
        let mut archive = sealed(b"x");
        archive[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            open(&archive, b"correct horse"),
            Err(ArchiveError::Damaged)
        ));
    }
}
