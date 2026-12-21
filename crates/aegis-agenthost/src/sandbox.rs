// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The bubblewrap sandbox an agent runs in (ADR-0043), and the one place in
//! this crate that starts a program.
//!
//! The agent sees: read-only system folders (`/usr`, `/etc` and the usual
//! links), fresh `/proc`, `/dev` and `/tmp`, an empty home folder with only its
//! own settings and sign-in folders bound in, its own install read-only, a
//! private working folder, and the folder holding Aegis's agent socket so that
//! `aegis-mcp` can reach Aegis. It does not see the rest of the home folder,
//! Aegis's databases, the CA, the keyring, D-Bus, the display or an SSH agent.
//! Its network is shared, because it must reach its model provider.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
};

/// Where Debian and Kali install bubblewrap.
pub const BWRAP: &str = "/usr/bin/bwrap";

/// Variables passed from Aegis's environment when set. Everything else is
/// dropped: `AEGIS_*`, proxy and CA settings, D-Bus, keyring, display and SSH
/// agent variables never reach the agent.
const ENV_ALLOWED: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TZ",
    "USER",
    "LOGNAME",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SandboxError {
    #[error(
        "bubblewrap is not installed ({BWRAP} is missing). Install the bubblewrap package; Aegis does not start agents without it."
    )]
    Missing,
    #[error("{0}")]
    Refused(String),
    #[error("the agent could not be started: {0}")]
    Spawn(String),
    #[error("{0}")]
    Layout(String),
}

/// What one agent needs, decided by the host from the catalogue.
#[derive(Debug, Clone)]
pub struct Launch {
    /// Absolute path found on `PATH`.
    pub program: PathBuf,
    pub args: Vec<String>,
    /// The operator's real home folder; inside, it is empty but for `state`.
    pub home: PathBuf,
    /// The agent's own folders and files under `home`, bound read-write.
    pub state: Vec<PathBuf>,
    /// The private working folder, bound read-write and used as the cwd.
    pub workdir: PathBuf,
    /// Folders bound read-only (the agent's install, `aegis-mcp`'s folder).
    pub read_only: Vec<PathBuf>,
    /// Aegis's agent socket folder, bound so `aegis-mcp` can connect.
    pub socket_dir: Option<PathBuf>,
    /// API-key variables to pass through, by name.
    pub env_keys: Vec<String>,
}

/// The folder an agent's program really lives in: for an npm package, the
/// prefix above `lib/node_modules` (so its `node` and modules come too);
/// otherwise the program's own folder.
#[must_use]
pub fn install_root(real: &Path) -> PathBuf {
    let text = real.to_string_lossy();
    if let Some(at) = text.find("/lib/node_modules/") {
        return PathBuf::from(&text[..at]);
    }
    real.parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
}

fn under(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

impl Launch {
    /// The folders the agent's program needs: where the link on `PATH` is and
    /// where it really points.
    #[must_use]
    pub fn program_folders(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(parent) = self.program.parent() {
            out.push(parent.to_path_buf());
        }
        if let Ok(real) = std::fs::canonicalize(&self.program) {
            out.push(install_root(&real));
        }
        out.retain(|p| !under(p, Path::new("/usr")));
        out.dedup();
        out
    }

    /// `PATH` inside: the agent's own folders first, then the system's.
    fn path_var(&self) -> OsString {
        let mut dirs: Vec<PathBuf> = Vec::new();
        for folder in self.program_folders() {
            dirs.push(folder.join("bin"));
            dirs.push(folder);
        }
        if let Some(parent) = self.program.parent() {
            dirs.insert(0, parent.to_path_buf());
        }
        dirs.extend(["/usr/local/bin", "/usr/bin", "/bin"].map(PathBuf::from));
        dirs.dedup();
        std::env::join_paths(dirs).unwrap_or_else(|_| OsString::from("/usr/bin:/bin"))
    }

    /// The bubblewrap arguments, then `--` and the program with its arguments.
    pub fn argv(&self) -> Result<Vec<OsString>, SandboxError> {
        for p in [&self.program, &self.home, &self.workdir] {
            if !p.is_absolute() {
                return Err(SandboxError::Layout(format!(
                    "{} is not an absolute path",
                    p.display()
                )));
            }
        }
        if !under(&self.workdir, &self.home) {
            return Err(SandboxError::Layout(
                "the working folder must be under the home folder".to_owned(),
            ));
        }
        let mut a: Vec<OsString> = Vec::new();
        let mut push = |items: &[&str]| a.extend(items.iter().map(OsString::from));
        push(&[
            "--die-with-parent",
            "--new-session",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--share-net",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/etc",
            "/etc",
        ]);
        // /bin, /lib and friends are links into /usr on merged-/usr systems.
        for top in ["/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"] {
            match std::fs::read_link(top) {
                Ok(target) => {
                    a.push("--symlink".into());
                    a.push(target.into_os_string());
                    a.push(top.into());
                }
                Err(_) if Path::new(top).is_dir() => {
                    a.extend(["--ro-bind", top, top].map(OsString::from));
                }
                Err(_) => {}
            }
        }
        a.extend(
            [
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
            ]
            .map(OsString::from),
        );
        // An empty home, then only what the agent needs inside it.
        a.push("--tmpfs".into());
        a.push(self.home.clone().into_os_string());
        for folder in self
            .program_folders()
            .into_iter()
            .chain(self.read_only.iter().cloned())
        {
            a.push("--ro-bind-try".into());
            a.push(folder.clone().into_os_string());
            a.push(folder.into_os_string());
        }
        for path in &self.state {
            a.push("--bind-try".into());
            a.push(path.clone().into_os_string());
            a.push(path.clone().into_os_string());
        }
        a.push("--bind".into());
        a.push(self.workdir.clone().into_os_string());
        a.push(self.workdir.clone().into_os_string());
        if let Some(socket) = &self.socket_dir {
            a.push("--bind".into());
            a.push(socket.clone().into_os_string());
            a.push(socket.clone().into_os_string());
        }
        a.push("--chdir".into());
        a.push(self.workdir.clone().into_os_string());
        a.push("--".into());
        a.push(self.program.clone().into_os_string());
        a.extend(self.args.iter().map(OsString::from));
        Ok(a)
    }

    /// The whole environment the agent gets.
    #[must_use]
    pub fn env(&self) -> Vec<(OsString, OsString)> {
        let mut env: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), self.home.clone().into_os_string()),
            ("PATH".into(), self.path_var()),
            ("TERM".into(), "dumb".into()),
            ("NO_COLOR".into(), "1".into()),
        ];
        for key in ENV_ALLOWED
            .iter()
            .copied()
            .chain(self.env_keys.iter().map(String::as_str))
        {
            if let Some(value) = std::env::var_os(key) {
                env.push((key.into(), value));
            }
        }
        env
    }
}

/// Starts the agent inside the sandbox, in its own process group, with
/// stdin and stdout piped for the protocol. stderr is discarded: it can hold
/// anything, and the protocol carries what Aegis shows.
// ADR-0043: the second documented exception to the process ban, after
// ADR-0017. Only `Launch` values the host builds from the catalogue reach it.
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn(launch: &Launch) -> Result<tokio::process::Child, SandboxError> {
    if !Path::new(BWRAP).is_file() {
        return Err(SandboxError::Missing);
    }
    let argv = launch.argv()?;
    tokio::process::Command::new(BWRAP)
        .args(argv)
        .env_clear()
        .envs(launch.env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| SandboxError::Spawn(e.to_string()))
}

/// Checks once that bubblewrap can make its namespaces here, so a refusal is
/// explained before any agent is started.
// ADR-0043: runs bubblewrap itself with `/usr/bin/true`, nothing else.
#[allow(clippy::disallowed_methods)]
pub async fn preflight() -> Result<(), SandboxError> {
    if !Path::new(BWRAP).is_file() {
        return Err(SandboxError::Missing);
    }
    let output = tokio::process::Command::new(BWRAP)
        .args([
            "--die-with-parent",
            "--unshare-user",
            "--unshare-pid",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "/usr/bin/true",
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| SandboxError::Spawn(e.to_string()))?;
    if output.status.success() {
        return Ok(());
    }
    Err(SandboxError::Refused(explain(&String::from_utf8_lossy(
        &output.stderr,
    ))))
}

/// bubblewrap's refusal in words the operator can act on.
#[must_use]
pub fn explain(stderr: &str) -> String {
    let said: String = stderr.trim().chars().take(200).collect();
    let lower = said.to_ascii_lowercase();
    if lower.contains("namespace")
        || lower.contains("uid map")
        || lower.contains("permission denied")
    {
        format!(
            "The sandbox could not start: the kernel refused an unprivileged user namespace ({said}). \
             On Debian and Kali this is the kernel.unprivileged_userns_clone setting; on Ubuntu 24.04 \
             and later, AppArmor's kernel.apparmor_restrict_unprivileged_userns. Aegis does not start \
             agents without the sandbox."
        )
    } else {
        format!("The sandbox could not start ({said}). Aegis does not start agents without it.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch(home: &Path) -> Launch {
        Launch {
            program: PathBuf::from("/opt/agent/bin/claude-agent-acp"),
            args: vec![],
            home: home.to_path_buf(),
            state: vec![home.join(".claude")],
            workdir: home.join(".local/share/aegis/agent-work/p1"),
            read_only: vec![],
            socket_dir: Some(PathBuf::from("/run/user/1000/aegis")),
            env_keys: vec!["ANTHROPIC_API_KEY".into()],
        }
    }

    fn strings(argv: &[OsString]) -> Vec<String> {
        argv.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn the_home_folder_is_empty_but_for_what_the_agent_needs() {
        let home = PathBuf::from("/home/op");
        let argv = strings(&launch(&home).argv().unwrap());
        let tmpfs_home = argv
            .windows(2)
            .position(|w| w == ["--tmpfs", "/home/op"])
            .unwrap();
        let state = argv.iter().position(|a| a == "/home/op/.claude").unwrap();
        let work = argv
            .iter()
            .position(|a| a == "/home/op/.local/share/aegis/agent-work/p1")
            .unwrap();
        assert!(
            tmpfs_home < state && tmpfs_home < work,
            "binds come after the empty home"
        );
        for flag in [
            "--unshare-user",
            "--unshare-pid",
            "--die-with-parent",
            "--new-session",
        ] {
            assert!(argv.contains(&flag.to_owned()), "{flag}");
        }
        // The program and its fixed arguments come last, after `--`.
        let dash = argv.iter().position(|a| a == "--").unwrap();
        assert_eq!(argv[dash + 1], "/opt/agent/bin/claude-agent-acp");
        assert_eq!(argv.len(), dash + 2);
        // No part of the home folder is bound whole.
        assert!(
            !argv
                .windows(2)
                .any(|w| (w[0] == "--bind" || w[0] == "--ro-bind") && w[1] == "/home/op")
        );
    }

    #[test]
    fn the_environment_is_rebuilt_from_an_allowlist() {
        let env = launch(Path::new("/home/op")).env();
        let names: Vec<String> = env
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for banned in [
            "AEGIS_DATA_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_RUNTIME_DIR",
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "SSH_AUTH_SOCK",
            "HTTPS_PROXY",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
        ] {
            assert!(!names.contains(&banned.to_owned()), "{banned}");
        }
        assert!(names.contains(&"HOME".to_owned()) && names.contains(&"PATH".to_owned()));
    }

    #[test]
    fn relative_paths_and_a_workdir_outside_home_are_refused() {
        let mut l = launch(Path::new("/home/op"));
        l.program = PathBuf::from("claude-agent-acp");
        assert!(l.argv().is_err());
        let mut l = launch(Path::new("/home/op"));
        l.workdir = PathBuf::from("/srv/x");
        assert!(l.argv().is_err());
    }

    #[test]
    fn npm_installs_bind_their_prefix() {
        assert_eq!(
            install_root(Path::new(
                "/home/op/.nvm/versions/node/v22/lib/node_modules/@agentclientprotocol/claude-agent-acp/dist/index.js"
            )),
            PathBuf::from("/home/op/.nvm/versions/node/v22")
        );
        assert_eq!(
            install_root(Path::new("/opt/agy/bin/agy")),
            PathBuf::from("/opt/agy/bin")
        );
    }

    #[test]
    fn refusals_are_explained() {
        let text = explain("bwrap: setting up uid map: Permission denied");
        assert!(
            text.contains("unprivileged user namespace") && text.contains("does not start agents")
        );
    }
}
