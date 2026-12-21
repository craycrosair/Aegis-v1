// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The agents Aegis knows how to start, and finding them on `PATH`.
//!
//! The catalogue is fixed: a program name, the arguments that start its
//! Agent Client Protocol mode, the folders where it keeps its own sign-in,
//! and the API-key variables it reads. Nothing else can be started.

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
    /// Folders under the home folder where it keeps its own settings and
    /// sign-in, bound read-write into the sandbox.
    pub state_dirs: &'static [&'static str],
    /// Single files under the home folder, bound when they exist.
    pub state_files: &'static [&'static str],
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
        state_dirs: &[".claude"],
        state_files: &[".claude.json"],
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
        state_dirs: &[".gemini/antigravity-cli"],
        state_files: &[],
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
        state_dirs: &[".gemini"],
        state_files: &[],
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
        state_dirs: &[".codex"],
        state_files: &[],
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
            assert!(
                a.state_dirs
                    .iter()
                    .chain(a.state_files)
                    .all(|p| !p.starts_with('/') && !p.contains(".."))
            );
        }
        assert_eq!(by_key("claude-code").unwrap().id, AgentId::ClaudeCode);
        assert!(by_key("/bin/sh").is_none());
    }
}
