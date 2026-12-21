// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The agents Aegis knows how to start, and finding them on `PATH`.
//!
//! The catalogue is fixed: a program name, the arguments that start its
//! Agent Client Protocol mode, where it keeps its settings and its sign-in,
//! and the API-key variables it reads. Nothing else can be started.

use crate::signin::Identity;
use std::{
    ffi::OsStr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// An agent in the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentId {
    ClaudeCode,
    Antigravity,
    GeminiCli,
    Codex,
}

/// What Aegis knows about one agent.
#[derive(Debug)]
pub struct Known {
    pub id: AgentId,
    /// Stable identifier for settings, such as `claude-code`.
    pub key: &'static str,
    /// The agent's own name, as the picker shows it.
    pub name: &'static str,
    /// The program looked up on `PATH`.
    pub program: &'static str,
    /// The fixed arguments that start its ACP mode.
    pub args: &'static [&'static str],
    /// Folders under the home folder where it keeps its settings and state.
    /// Inside the sandbox each is a private folder Aegis owns and empties
    /// when the session starts and ends; the real one is never shown.
    pub settings_dirs: &'static [&'static str],
    /// Settings files copied into the private folders when the session
    /// starts, as (real place, place inside), both under the home folder.
    /// Never written back.
    pub copied: &'static [(&'static str, &'static str)],
    /// Its sign-in files, given to it as private copies and written back
    /// at the end of a session only when they still sign in the same account
    /// ([`crate::signin`]), with where the file names that account.
    pub credentials: &'static [(&'static str, crate::signin::Identity)],
    /// Variables set to a place under the home folder, so the agent looks
    /// for its settings where Aegis puts them.
    pub home_env: &'static [(&'static str, &'static str)],
    /// Variables passed through from Aegis's environment when set.
    pub env_keys: &'static [&'static str],
    /// How to install it and sign in, in the operator's words.
    pub setup: &'static str,
    /// A real handshake with this agent is recorded in
    /// `tests/transcripts/<transcript>.jsonl` and replayed by the conformance
    /// tests. `None`: not yet verified with Aegis, and the picker says so.
    pub transcript: Option<&'static str>,
}

pub const CATALOGUE: &[Known] = &[
    Known {
        id: AgentId::ClaudeCode,
        key: "claude-code",
        name: "Claude Code",
        program: "claude-agent-acp",
        args: &[],
        settings_dirs: &[".claude"],
        // With CLAUDE_CONFIG_DIR set, Claude Code keeps `.claude.json` inside
        // that folder, so it is private too.
        copied: &[
            (".claude.json", ".claude/.claude.json"),
            (".claude/settings.json", ".claude/settings.json"),
        ],
        // Claude Code's file names no account: never written back.
        credentials: &[(".claude/.credentials.json", Identity::Unreadable)],
        home_env: &[("CLAUDE_CONFIG_DIR", ".claude")],
        env_keys: &["ANTHROPIC_API_KEY"],
        setup: "Install Claude Code and its ACP adapter (npm package @agentclientprotocol/claude-agent-acp), run `claude` once in a terminal and sign in, then start the session again.",
        transcript: Some("claude-agent-acp"),
    },
    Known {
        id: AgentId::Antigravity,
        key: "antigravity",
        name: "Antigravity",
        program: "agy",
        args: &["acp"],
        settings_dirs: &[".gemini/antigravity-cli"],
        copied: &[(
            ".gemini/antigravity-cli/settings.json",
            ".gemini/antigravity-cli/settings.json",
        )],
        credentials: &[],
        home_env: &[],
        env_keys: &["GEMINI_API_KEY"],
        setup: "Antigravity keeps a Google sign-in in the desktop keyring, which the sandbox does not open. Inside Aegis, set modelProvider to gemini in ~/.gemini/antigravity-cli/settings.json and start Aegis with GEMINI_API_KEY set.",
        transcript: None,
    },
    Known {
        id: AgentId::GeminiCli,
        key: "gemini-cli",
        name: "Gemini CLI",
        program: "gemini",
        args: &["--acp"],
        settings_dirs: &[".gemini"],
        copied: &[
            (".gemini/settings.json", ".gemini/settings.json"),
            (
                ".gemini/google_accounts.json",
                ".gemini/google_accounts.json",
            ),
            (".gemini/installation_id", ".gemini/installation_id"),
        ],
        credentials: &[(".gemini/oauth_creds.json", Identity::Google)],
        home_env: &[],
        env_keys: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        setup: "Install Gemini CLI, run `gemini` once in a terminal and sign in (or set GEMINI_API_KEY), then start the session again.",
        transcript: Some("gemini-cli"),
    },
    Known {
        id: AgentId::Codex,
        key: "codex",
        name: "Codex",
        program: "codex-acp",
        args: &[],
        settings_dirs: &[".codex"],
        copied: &[(".codex/config.toml", ".codex/config.toml")],
        credentials: &[(".codex/auth.json", Identity::Codex)],
        home_env: &[("CODEX_HOME", ".codex")],
        env_keys: &["OPENAI_API_KEY", "CODEX_API_KEY"],
        setup: "Install Codex and its ACP adapter (codex-acp), run `codex login` once in a terminal, then start the session again.",
        transcript: None,
    },
];

#[must_use]
pub fn known(id: AgentId) -> &'static Known {
    CATALOGUE
        .iter()
        .find(|k| k.id == id)
        .unwrap_or(&CATALOGUE[0])
}

#[must_use]
pub fn by_key(key: &str) -> Option<&'static Known> {
    CATALOGUE.iter().find(|k| k.key == key)
}

/// One catalogue entry and where its program was found.
#[derive(Debug, Clone)]
pub struct Found {
    pub id: AgentId,
    /// The absolute path on `PATH`, before links are followed.
    pub path: Option<PathBuf>,
}

fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The first executable `program` in the absolute directories of `path_var`.
/// Relative entries (including an empty one, meaning the current folder) are
/// skipped.
#[must_use]
pub fn find(program: &str, path_var: &OsStr) -> Option<PathBuf> {
    std::env::split_paths(path_var)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(program))
        .find(|candidate| is_executable(candidate))
}

/// Every catalogue entry, found or not.
#[must_use]
pub fn detect(path_var: &OsStr) -> Vec<Found> {
    CATALOGUE
        .iter()
        .map(|k| Found {
            id: k.id,
            path: find(k.program, path_var),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_are_found_only_in_absolute_executable_places() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("agy");
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = std::env::join_paths([dir.path(), Path::new("relative")]).unwrap();
        assert!(find("agy", &path).is_none(), "not executable");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(find("agy", &path).unwrap(), bin);
        let found = detect(&path);
        assert_eq!(found.len(), CATALOGUE.len());
        assert!(
            found
                .iter()
                .any(|f| f.id == AgentId::Antigravity && f.path.is_some())
        );
        assert!(
            found
                .iter()
                .any(|f| f.id == AgentId::ClaudeCode && f.path.is_none())
        );
    }

    #[test]
    fn keys_are_unique_and_arguments_fixed() {
        for (i, a) in CATALOGUE.iter().enumerate() {
            assert!(
                CATALOGUE
                    .iter()
                    .skip(i + 1)
                    .all(|b| a.key != b.key && a.id != b.id)
            );
            assert!(a.args.iter().all(|arg| !arg.contains(char::is_whitespace)));
            let plain = |p: &str| !p.is_empty() && !p.starts_with('/') && !p.contains("..");
            let inside = |p: &str| {
                a.settings_dirs
                    .iter()
                    .any(|d| Path::new(p).starts_with(d) && Path::new(p) != Path::new(d))
            };
            assert!(a.settings_dirs.iter().all(|d| plain(d)));
            // Every copy and sign-in file sits inside a private folder, so
            // nothing is bound on its own at the top of the home folder.
            for (from, to) in a.copied {
                assert!(plain(from) && plain(to) && inside(to), "{to}");
            }
            for (c, _) in a.credentials {
                assert!(plain(c) && inside(c), "{c}");
            }
            for (_, place) in a.home_env {
                assert!(a.settings_dirs.contains(place));
            }
        }
        assert_eq!(by_key("claude-code").unwrap().id, AgentId::ClaudeCode);
        assert!(by_key("/bin/sh").is_none());
    }
}
