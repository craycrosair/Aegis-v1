// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Challenge-response for the polling API (ADR-0037 amendment, re-review
//! RR-2). The secret never crosses the connection: the client sends a nonce,
//! the server answers with its own nonce and a proof that it knows the
//! secret, and the client answers with a MAC over both nonces and the exact
//! request target. Each server nonce is used once and expires. The server
//! also MACs every page it sends, so a client can tell its answers from any
//! other program's.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Protocol label, bound into every MAC.
pub const LABEL: &str = "aegis-oob/1";
/// How long a server nonce can be answered.
const CHALLENGE_TTL: Duration = Duration::from_secs(30);
/// Outstanding nonces kept; the oldest goes first.
const MAX_CHALLENGES: usize = 64;

/// HMAC-SHA256 (RFC 2104).
#[must_use]
pub fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Equal in time that does not depend on where the values differ.
#[must_use]
pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// The server's proof for a challenge.
#[must_use]
pub fn server_proof(secret: &str, client: &str, server: &str) -> String {
    hex(&hmac(
        secret.as_bytes(),
        format!("{LABEL} server\n{client}\n{server}").as_bytes(),
    ))
}

/// The client's answer, bound to the request target it is sent with.
#[must_use]
pub fn client_answer(secret: &str, client: &str, server: &str, target: &str) -> String {
    hex(&hmac(
        secret.as_bytes(),
        format!("{LABEL} client\n{client}\n{server}\n{target}").as_bytes(),
    ))
}

/// The MAC over a page body.
#[must_use]
pub fn page_mac(secret: &str, server: &str, body: &[u8]) -> String {
    let mut message = format!("{LABEL} page\n{server}\n").into_bytes();
    message.extend_from_slice(body);
    hex(&hmac(secret.as_bytes(), &message))
}

/// Whether `nonce` is 32 to 64 lower-case hex characters.
#[must_use]
pub fn nonce_ok(nonce: &str) -> bool {
    (32..=64).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Server nonces handed out and not yet answered.
#[derive(Debug, Default)]
pub struct Challenges {
    open: Mutex<VecDeque<(String, String, Instant)>>,
}

impl Challenges {
    /// Records a new server nonce for `client` and returns it.
    pub fn issue(&self, client: &str) -> String {
        let server = uuid::Uuid::new_v4().simple().to_string();
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        open.retain(|(_, _, at)| now.duration_since(*at) < CHALLENGE_TTL);
        while open.len() >= MAX_CHALLENGES {
            open.pop_front();
        }
        open.push_back((server.clone(), client.to_owned(), now));
        server
    }

    /// Takes the client nonce of an open, unexpired server nonce. Each
    /// server nonce can be taken once.
    pub fn take(&self, server: &str) -> Option<String> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let at = open.iter().position(|(s, _, _)| same(s, server))?;
        let (_, client, issued) = open.remove(at)?;
        (issued.elapsed() < CHALLENGE_TTL).then_some(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_4231_case_2() {
        assert_eq!(
            hex(&hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn server_nonces_are_used_once() {
        let c = Challenges::default();
        let s = c.issue("aa");
        assert_eq!(c.take(&s).as_deref(), Some("aa"));
        assert!(c.take(&s).is_none());
        assert!(c.take("unknown").is_none());
    }
}
