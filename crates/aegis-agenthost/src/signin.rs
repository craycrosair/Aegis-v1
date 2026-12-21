// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! An agent's sign-in file, given to it as a private copy and never written
//! back (re-review V-1, W-1).
//!
//! A refresh changes the tokens in the file; a prompt-injected agent could
//! instead put in another account's tokens, which the operator's later use of
//! the agent in a terminal would then run as. Aegis cannot tell the two apart
//! from the file alone (an account named in it can be left as it was while
//! its tokens are swapped), so in this version no sign-in made inside Aegis
//! is kept. When the copy changed, the operator is told in plain words to
//! sign in again in a terminal if the agent asks.

use std::path::{Path, PathBuf};

/// Largest sign-in file copied in.
const MAX_FILE: u64 = 1024 * 1024;

/// One sign-in file of a running session.
#[derive(Debug, Clone)]
pub struct SignIn {
    /// The agent's own name, for what the operator is told.
    pub agent: &'static str,
    /// The private copy the agent uses.
    pub private: PathBuf,
    /// The operator's own file, which Aegis never changes.
    pub real: PathBuf,
    /// The real file's bytes when the session started.
    pub original: Vec<u8>,
}

/// Reads a regular file of at most [`MAX_FILE`] bytes, not through a link.
pub(crate) fn read_plain(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    std::fs::read(path).ok()
}

impl SignIn {
    /// At the end of a session: the copy is dropped with the session folder.
    /// Returns what the operator should be told when the agent changed it.
    #[must_use]
    pub fn finish(&self) -> Option<String> {
        if read_plain(&self.private).is_some_and(|copy| copy == self.original) {
            return None;
        }
        let agent = self.agent;
        Some(format!(
            "{agent} changed its sign-in during the session. Aegis does not keep a sign-in changed inside Aegis, so your own sign-in file is as it was. If {agent} asks you to sign in, run it in a terminal and sign in there."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(before: &[u8]) -> (tempfile::TempDir, SignIn) {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        let private = dir.path().join("private.json");
        std::fs::write(&real, before).unwrap();
        std::fs::write(&private, before).unwrap();
        let s = SignIn {
            agent: "Codex",
            private,
            real,
            original: before.to_vec(),
        };
        (dir, s)
    }

    #[test]
    fn a_changed_sign_in_is_never_written_back() {
        let before =
            br#"{"tokens":{"account_id":"acc-1","access_token":"a1","refresh_token":"r1"}}"#;
        // A refresh of the same account, and tokens swapped under the same
        // account id: neither reaches the operator's file (W-1).
        for after in [
            &br#"{"tokens":{"account_id":"acc-1","access_token":"a2","refresh_token":"r1"}}"#[..],
            &br#"{"tokens":{"account_id":"acc-1","access_token":"theirs","refresh_token":"theirs"}}"#[..],
        ] {
            let (_d, s) = session(before);
            std::fs::write(&s.private, after).unwrap();
            let told = s.finish().unwrap();
            assert!(told.contains("sign in") && told.contains("terminal"), "{told}");
            assert_eq!(std::fs::read(&s.real).unwrap(), before);
        }
    }

    #[test]
    fn an_unchanged_sign_in_needs_no_word() {
        let (_d, s) = session(b"{}");
        assert_eq!(s.finish(), None);
    }

    #[test]
    fn a_copy_the_agent_removed_is_reported_too() {
        let (_d, s) = session(b"{}");
        std::fs::remove_file(&s.private).unwrap();
        assert!(s.finish().is_some());
        assert_eq!(std::fs::read(&s.real).unwrap(), b"{}");
    }
}
