// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! An agent's sign-in file, given to it as a private copy and written back
//! only when it still signs in the same account (review V-1).
//!
//! A refresh changes the tokens in the file and keeps the account. A
//! prompt-injected agent could instead put another account's sign-in there,
//! which the operator's later use of the agent in a terminal would then run
//! as. So at the end of a session the copy is written back only when:
//!
//! - the real file has not changed since the session started;
//! - the file names an account Aegis can read ([`Identity`]), and it names the
//!   same one before and after.
//!
//! Otherwise the copy is dropped, the operator's own file stays as it was, and
//! the operator is told in plain words to sign in again in a terminal if the
//! agent asks. The account names are read from the file, not checked with the
//! provider (that needs the network): they stop a swapped sign-in, not one
//! forged to name the operator's own account.

use std::{
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde_json::Value;

/// Largest sign-in file copied in or written back.
const MAX_FILE: u64 = 1024 * 1024;

/// Where a sign-in file names its account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// It names none Aegis can read: never written back.
    Unreadable,
    /// Google's OAuth file (Gemini CLI): the `sub` and `email` claims of its
    /// `id_token`, and its `refresh_token`, which Google keeps across a
    /// refresh.
    Google,
    /// Codex's `auth.json`: `tokens.account_id`, the `sub` and `email` claims
    /// of `tokens.id_token`, and `OPENAI_API_KEY`.
    Codex,
}

/// One sign-in file of a running session.
#[derive(Debug, Clone)]
pub struct SignIn {
    /// The agent's own name, for what the operator is told.
    pub agent: &'static str,
    /// The private copy the agent uses.
    pub private: PathBuf,
    /// The operator's own file.
    pub real: PathBuf,
    pub identity: Identity,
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

fn base64url(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut bits: u32 = 0;
    let mut count = 0;
    for c in text.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(v);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The `sub` and `email` claims of a JWT, read without checking its
/// signature.
fn jwt_account(token: &str) -> Option<(String, String)> {
    let payload = token.split('.').nth(1)?;
    let claims: Value = serde_json::from_slice(&base64url(payload)?).ok()?;
    let sub = claims.get("sub")?.as_str()?.to_owned();
    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    (!sub.is_empty()).then_some((sub, email))
}

/// What the file says about its account, or `None` when it says nothing
/// Aegis can read.
fn account(identity: Identity, bytes: &[u8]) -> Option<Vec<String>> {
    let file: Value = serde_json::from_slice(bytes).ok()?;
    let text = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_owned);
    match identity {
        Identity::Unreadable => None,
        Identity::Google => {
            let (sub, email) = jwt_account(file.get("id_token")?.as_str()?)?;
            let refresh = text(file.get("refresh_token"))?;
            Some(vec![sub, email, refresh])
        }
        Identity::Codex => {
            let tokens = file.get("tokens")?;
            let id = text(tokens.get("account_id"))?;
            let (sub, email) = jwt_account(tokens.get("id_token")?.as_str()?)?;
            let key = text(file.get("OPENAI_API_KEY")).unwrap_or_default();
            Some(vec![id, sub, email, key])
        }
    }
}

/// Replaces `real` with `bytes`, owner-only, by renaming a new file over it.
fn replace(real: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = real
        .parent()
        .ok_or_else(|| std::io::Error::other("no folder"))?;
    let name = real
        .file_name()
        .ok_or_else(|| std::io::Error::other("no name"))?;
    let temporary = dir.join(format!(".{}.aegis-new", name.to_string_lossy()));
    let _ = std::fs::remove_file(&temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&temporary, real)
}

impl SignIn {
    /// At the end of a session: writes the copy back when it still signs in
    /// the same account, and otherwise leaves the operator's file as it was.
    /// Returns what the operator should be told, if anything.
    #[must_use]
    pub fn finish(&self) -> Option<String> {
        let copy = read_plain(&self.private)?;
        if copy == self.original {
            return None;
        }
        let agent = self.agent;
        let again = format!(
            "Your own sign-in file is as it was; if {agent} asks you to sign in, run it in a terminal and sign in there."
        );
        if read_plain(&self.real).as_deref() != Some(&self.original[..]) {
            return Some(format!(
                "{agent}'s sign-in file changed outside Aegis during the session, so Aegis kept that one and dropped the copy {agent} used here. {again}"
            ));
        }
        if self.identity == Identity::Unreadable {
            return Some(format!(
                "{agent} changed its sign-in during the session. Aegis does not copy a sign-in back when it cannot tell which account it is for, so it dropped the change. {again}"
            ));
        }
        match (
            account(self.identity, &self.original),
            account(self.identity, &copy),
        ) {
            (Some(before), Some(after)) if before == after => match replace(&self.real, &copy) {
                Ok(()) => None,
                Err(_) => Some(format!(
                    "{agent} refreshed its sign-in, but Aegis could not save it. {again}"
                )),
            },
            _ => Some(format!(
                "{agent}'s sign-in changed to another account during the session, or Aegis could not read which account it is for, so Aegis dropped it. {again}"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(bytes: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..=chunk.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            }
        }
        out
    }

    fn jwt(sub: &str, email: &str) -> String {
        format!(
            "e30.{}.sig",
            b64(format!(r#"{{"sub":"{sub}","email":"{email}"}}"#).as_bytes())
        )
    }

    fn google(sub: &str, access: &str, refresh: &str) -> Vec<u8> {
        serde_json::json!({
            "access_token": access, "refresh_token": refresh,
            "id_token": jwt(sub, &format!("{sub}@example.test")), "expiry_date": 1
        })
        .to_string()
        .into_bytes()
    }

    fn session(identity: Identity, before: &[u8]) -> (tempfile::TempDir, SignIn) {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        let private = dir.path().join("private.json");
        std::fs::write(&real, before).unwrap();
        std::fs::write(&private, before).unwrap();
        let s = SignIn {
            agent: "Gemini CLI",
            private,
            real,
            identity,
            original: before.to_vec(),
        };
        (dir, s)
    }

    #[test]
    fn a_refresh_of_the_same_account_is_kept() {
        let (_d, s) = session(Identity::Google, &google("op", "old", "r1"));
        let refreshed = google("op", "new", "r1");
        std::fs::write(&s.private, &refreshed).unwrap();
        assert_eq!(s.finish(), None);
        assert_eq!(std::fs::read(&s.real).unwrap(), refreshed);
        let mode = std::fs::metadata(&s.real).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn another_account_is_dropped_and_the_operator_told() {
        let before = google("op", "old", "r1");
        for swapped in [
            google("someone-else", "theirs", "r9"),
            google("op", "theirs", "r9"),
            b"{\"access_token\":\"x\"}".to_vec(),
            b"not json".to_vec(),
        ] {
            let (_d, s) = session(Identity::Google, &before);
            std::fs::write(&s.private, &swapped).unwrap();
            let told = s.finish().unwrap();
            assert!(
                told.contains("sign in") && told.contains("terminal"),
                "{told}"
            );
            assert_eq!(std::fs::read(&s.real).unwrap(), before);
        }
    }

    #[test]
    fn a_file_with_no_readable_account_is_never_written_back() {
        let before = br#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"r"}}"#;
        let (_d, s) = session(Identity::Unreadable, before);
        std::fs::write(
            &s.private,
            br#"{"claudeAiOauth":{"accessToken":"b","refreshToken":"r2"}}"#,
        )
        .unwrap();
        let told = s.finish().unwrap();
        assert!(told.contains("cannot tell which account"), "{told}");
        assert_eq!(std::fs::read(&s.real).unwrap(), before);
        // Unchanged: nothing to say.
        let (_d, s) = session(Identity::Unreadable, before);
        assert_eq!(s.finish(), None);
    }

    #[test]
    fn a_real_file_changed_meanwhile_wins() {
        let (_d, s) = session(Identity::Google, &google("op", "old", "r1"));
        std::fs::write(&s.real, google("op", "signed-in-again", "r2")).unwrap();
        std::fs::write(&s.private, google("op", "new", "r1")).unwrap();
        assert!(s.finish().unwrap().contains("changed outside Aegis"));
        assert!(
            String::from_utf8(std::fs::read(&s.real).unwrap())
                .unwrap()
                .contains("signed-in-again")
        );
    }

    #[test]
    fn codex_compares_its_account_and_key() {
        let auth = |account: &str, key: &str, access: &str| {
            serde_json::json!({"OPENAI_API_KEY": key, "tokens": {
                "account_id": account, "id_token": jwt("u1", "op@example.test"),
                "access_token": access, "refresh_token": "r"}})
            .to_string()
            .into_bytes()
        };
        let (_d, s) = session(Identity::Codex, &auth("acc-1", "", "a1"));
        std::fs::write(&s.private, auth("acc-1", "", "a2")).unwrap();
        assert_eq!(s.finish(), None);
        let (_d, s) = session(Identity::Codex, &auth("acc-1", "", "a1"));
        std::fs::write(&s.private, auth("acc-2", "", "a2")).unwrap();
        assert!(s.finish().is_some());
        let (_d, s) = session(Identity::Codex, &auth("acc-1", "", "a1"));
        std::fs::write(&s.private, auth("acc-1", "sk-other", "a1")).unwrap();
        assert!(s.finish().is_some());
    }

    #[test]
    fn base64url_reads_what_jwts_use() {
        assert_eq!(base64url("aGk").unwrap(), b"hi");
        assert_eq!(base64url("aGk_Pz8=").unwrap(), b"hi???");
        assert!(base64url("a b").is_none());
    }
}
