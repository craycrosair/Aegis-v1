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

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Protocol label, bound into every MAC.
pub const LABEL: &str = "aegis-oob/1";
/// How long a server nonce can be answered.
const CHALLENGE_TTL: Duration = Duration::from_secs(30);
/// Outstanding nonces kept; the oldest goes first.
const MAX_CHALLENGES: usize = 64;
/// The shortest secret accepted: 32 characters (re-review check C-2), since
/// `/challenge` answers anyone who reaches the poll port and so lets a local
/// program collect MACs to guess a short secret offline.
pub const MIN_SECRET: usize = 32;

fn mac(secret: &str, message: &[u8]) -> Hmac<Sha256> {
    // HMAC takes a key of any length, so this cannot fail.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(message);
    mac
}

fn sign(secret: &str, message: &[u8]) -> String {
    mac(secret, message)
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Checks a hex MAC over `message` in constant time (the crate's check).
fn verify(secret: &str, message: &[u8], hex: &str) -> bool {
    let Some(bytes) = unhex(hex) else {
        return false;
    };
    mac(secret, message).verify_slice(&bytes).is_ok()
}

fn unhex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

fn server_message(client: &str, server: &str) -> Vec<u8> {
    format!("{LABEL} server\n{client}\n{server}").into_bytes()
}

fn client_message(client: &str, server: &str, target: &str) -> Vec<u8> {
    format!("{LABEL} client\n{client}\n{server}\n{target}").into_bytes()
}

fn page_message(server: &str, body: &[u8]) -> Vec<u8> {
    let mut message = format!("{LABEL} page\n{server}\n").into_bytes();
    message.extend_from_slice(body);
    message
}

/// The server's proof for a challenge.
#[must_use]
pub fn server_proof(secret: &str, client: &str, server: &str) -> String {
    sign(secret, &server_message(client, server))
}

/// The client's answer, bound to the request target it is sent with.
#[must_use]
pub fn client_answer(secret: &str, client: &str, server: &str, target: &str) -> String {
    sign(secret, &client_message(client, server, target))
}

/// Whether `answer` is the client's answer for this exchange and target.
#[must_use]
pub fn answer_ok(secret: &str, client: &str, server: &str, target: &str, answer: &str) -> bool {
    verify(secret, &client_message(client, server, target), answer)
}

/// The MAC over a page body.
#[must_use]
pub fn page_mac(secret: &str, server: &str, body: &[u8]) -> String {
    sign(secret, &page_message(server, body))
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
        let at = open.iter().position(|(s, _, _)| s == server)?;
        let (_, client, issued) = open.remove(at)?;
        (issued.elapsed() < CHALLENGE_TTL).then_some(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_4231_cases_2_and_6() {
        assert_eq!(
            sign("Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Case 6 uses a 131-byte key of 0xaa, longer than a block; as text
        // that is not valid UTF-8, so check the crate on bytes directly.
        let mut long = <Hmac<Sha256> as KeyInit>::new_from_slice(&[0xaa; 131]).unwrap();
        long.update(b"Test Using Larger Than Block-Size Key - Hash Key First");
        let out: String = long
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            out,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert!(verify(
            "Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        ));
        assert!(!verify(
            "Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3844"
        ));
        assert!(!verify("Jefe", b"x", "zz"));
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
