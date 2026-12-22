// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The bubblewrap sandbox an agent runs in (ADR-0043), and the one place in
//! this crate that starts a program.
//!
//! The agent sees: read-only system folders (`/usr`, `/etc` and the usual
//! links), fresh `/proc`, `/dev` and `/tmp`, and an empty home folder into
//! which only these are bound:
//!
//! - its own install, read-only, narrowed to the package or program folder
//!   (never the home folder or a folder above Aegis's data or the operator's
//!   keys; such an install is refused, review H-2);
//! - private copies of its settings folders and files, in a folder Aegis owns
//!   and empties when a session starts and ends, so nothing it writes there
//!   reaches its real settings (review H-1);
//! - its real sign-in files only, read-write, so a token refresh is kept;
//! - a private working folder;
//! - the `aegis-mcp` program and Aegis's agent socket folder, read-only
//!   (connecting needs no write access; review M-1).
//!
//! It has its own network namespace (review M-2): `pasta`, from the `passt`
//! package, gives it outbound connections and DNS through the host, but not
//! the host's loopback interface or abstract Unix sockets (Aegis's proxy
//! listener, the X server, local databases). Without bubblewrap or pasta, no
//! agent starts.
//!
//! bubblewrap runs twice, one inside the other. The outer one only makes a
//! user and a network namespace, and holds there until pasta has set the
//! network up; the inner one is the sandbox. In one step this fails for a
//! normal user: to give the sandbox its own `/dev/pts` bubblewrap moves on
//! into a second user namespace, which does not own the network namespace, so
//! pasta may not join it ("Couldn't switch to pasta namespaces: Operation not
//! permitted", owner test 0.12.0 F2).

use std::{
    ffi::OsString,
    io::Read,
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};

/// Where Debian and Kali install bubblewrap.
pub const BWRAP: &str = "/usr/bin/bwrap";
/// Where Debian and Kali install pasta (package `passt`).
pub const PASTA: &str = "/usr/bin/pasta";
/// The address inside the sandbox that pasta answers DNS on, forwarding to
/// the host's own resolver.
pub const DNS_ADDRESS: &str = "169.254.1.53";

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

/// Folders under the home folder that no bind may be, contain or sit above:
/// keys and credentials of other programs.
const SENSITIVE: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".pki",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".local/share/keyrings",
    ".password-store",
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    ".config/gcloud",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SandboxError {
    #[error(
        "bubblewrap is not installed ({BWRAP} is missing). Install the bubblewrap package; Aegis does not start agents without it."
    )]
    Missing,
    #[error(
        "pasta is not installed ({PASTA} is missing). Install the passt package; Aegis does not start agents without their own network."
    )]
    NoNetwork,
    #[error("{0}")]
    Refused(String),
    #[error(
        "The agent's network could not be set up (pasta: {0}). Aegis does not start agents without their own network."
    )]
    NetworkFailed(String),
    #[error("the agent could not be started: {0}")]
    Spawn(String),
    #[error("{0}")]
    Layout(String),
}

impl SandboxError {
    /// What went wrong, in fixed words for the log. The full text can name
    /// paths or quote another program, so it is only shown to the operator.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Missing => "bubblewrap is not installed",
            Self::NoNetwork => "pasta is not installed",
            Self::Refused(_) => "bubblewrap could not start a sandbox",
            Self::NetworkFailed(_) => "pasta could not set up the network",
            Self::Spawn(_) => "the sandbox could not be started",
            Self::Layout(_) => "a folder it needs was refused",
        }
    }
}

/// What one agent needs, decided by the host from the catalogue.
#[derive(Debug, Clone)]
pub struct Launch {
    /// Absolute path found on the search path (often a link).
    pub program: PathBuf,
    pub args: Vec<String>,
    /// The operator's real home folder; inside, it is empty but for what is
    /// bound below.
    pub home: PathBuf,
    /// Aegis's data folder. Nothing above it is bound; only the working folder
    /// and the session folder inside it are.
    pub data: PathBuf,
    /// A folder Aegis owns for this session, emptied at start and stop. Holds
    /// the private settings copies, the sandbox's resolver file and pasta's
    /// process id.
    pub session_dir: PathBuf,
    /// Private copies, bound read-write: (source in `session_dir`, place).
    pub private: Vec<(PathBuf, PathBuf)>,
    /// The agent's sign-in files: private copies (inside `private`), finished
    /// when the session ends.
    pub sign_ins: Vec<crate::signin::SignIn>,
    /// The private working folder, bound read-write and used as the cwd.
    pub workdir: PathBuf,
    /// Single files bound read-only at the same place (`aegis-mcp`).
    pub read_only: Vec<PathBuf>,
    /// Aegis's agent socket folder, bound read-only so `aegis-mcp` can
    /// connect.
    pub socket_dir: Option<PathBuf>,
    /// API-key variables to pass through, by name.
    pub env_keys: Vec<String>,
    /// Variables Aegis sets, such as where the agent keeps its settings.
    pub env_set: Vec<(String, OsString)>,
    /// Where an interpreter named by the program (`#!/usr/bin/env node`) is
    /// looked for.
    pub search_path: OsString,
}

/// The agent's install, narrowed to what it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    /// What is run inside: the program's real path.
    pub exec: PathBuf,
    /// Bound read-only at the same place.
    pub ro: Vec<PathBuf>,
    /// `PATH` folders inside, before the system's.
    pub path_dirs: Vec<PathBuf>,
}

fn under(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

/// A path as named, and with its links followed where it exists.
fn both_ways(path: &Path) -> Vec<PathBuf> {
    let mut ways = vec![path.to_path_buf()];
    if let Ok(real) = std::fs::canonicalize(path)
        && real != path
    {
        ways.push(real);
    }
    ways
}

/// A path with `.` and `..` worked out, without following links.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// The package folder an npm program belongs to:
/// `…/node_modules/<name>` or `…/node_modules/@scope/<name>`. A package pnpm
/// installed reads its dependencies through links to their own folders in the
/// same `.pnpm` folder, so for one that whole folder, which holds packages and
/// nothing else, is needed (T-17).
fn npm_package(real: &Path) -> Option<PathBuf> {
    let parts: Vec<Component<'_>> = real.components().collect();
    if let Some(store) = parts.iter().position(|c| c.as_os_str() == ".pnpm")
        && parts
            .iter()
            .skip(store)
            .any(|c| c.as_os_str() == "node_modules")
    {
        return Some(parts[..=store].iter().collect());
    }
    let at = parts
        .iter()
        .rposition(|c| c.as_os_str() == "node_modules")?;
    let first = parts.get(at + 1)?;
    let take = if first.as_os_str().to_string_lossy().starts_with('@') {
        at + 3
    } else {
        at + 2
    };
    (take <= parts.len()).then(|| parts[..take].iter().collect())
}

/// What is bound for the program: its npm package folder, or the file by
/// itself. Never the folder a loose program happens to be in, which may hold
/// anything, such as `~/Downloads` (T-10).
fn program_bind(real: &Path) -> PathBuf {
    npm_package(real)
        .or_else(|| own_package(real))
        .unwrap_or_else(|| real.to_path_buf())
}

/// The folder of an npm package outside `node_modules` (a checkout installed
/// with `npm link`): the nearest one whose `package.json` names this program
/// in its `bin`.
fn own_package(real: &Path) -> Option<PathBuf> {
    let folder = real
        .ancestors()
        .skip(1)
        .take(6)
        .find(|dir| dir.join("package.json").is_file())?;
    let text = std::fs::read(folder.join("package.json")).ok()?;
    let package: serde_json::Value = serde_json::from_slice(&text).ok()?;
    let named = |path: &serde_json::Value| {
        path.as_str()
            .is_some_and(|p| lexical(&folder.join(p)) == real)
    };
    let bin = package.get("bin")?;
    (named(bin) || bin.as_object().is_some_and(|all| all.values().any(named)))
        .then(|| folder.to_path_buf())
}

/// The program a pnpm command starts. pnpm puts a small shell script on `PATH`
/// that starts `"$basedir/…/node_modules/…"`, where `$basedir` is the script's
/// own folder. Only a program inside a `node_modules` folder counts.
fn pnpm_target(real: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let mut text = String::new();
    std::fs::File::open(real)
        .ok()?
        .take(64 * 1024)
        .read_to_string(&mut text)
        .ok()?;
    if !text.starts_with("#!/bin/sh") {
        return None;
    }
    let named = text
        .lines()
        .rev()
        .filter(|l| l.trim_start().starts_with("exec "))
        .find_map(|l| l.split("\"$basedir/").nth(1)?.split('"').next())?;
    let target = std::fs::canonicalize(real.parent()?.join(named)).ok()?;
    let runs = std::fs::metadata(&target)
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    (runs && npm_package(&target).is_some()).then_some(target)
}

/// The interpreter a script names on its first line, if it names one.
fn interpreter(real: &Path, search_path: &OsString) -> Option<PathBuf> {
    let mut head = [0_u8; 256];
    let n = std::fs::File::open(real).ok()?.read(&mut head).ok()?;
    let line = std::str::from_utf8(&head[..n]).ok()?.lines().next()?;
    let rest = line.strip_prefix("#!")?.trim();
    let mut words = rest.split_whitespace();
    let first = words.next()?;
    if Path::new(first).file_name().is_some_and(|n| n == "env") {
        let name = words.find(|w| !w.starts_with('-') && !w.contains('='))?;
        crate::catalog::find(name, search_path)
    } else {
        Some(PathBuf::from(first))
    }
}

impl Launch {
    /// Refuses a bind that would show the agent the home folder, anything
    /// above Aegis's data, or the operator's keys (review H-2).
    fn check_bind(&self, path: &Path) -> Result<(), SandboxError> {
        let refuse = |why: &str| {
            Err(SandboxError::Layout(format!(
                "Aegis will not show the agent {} ({why}). Install the agent somewhere of its own (for example with npm's default prefix, or in a folder of its own under ~/.local) and start it again.",
                path.display()
            )))
        };
        if !path.is_absolute() || path == Path::new("/") {
            return refuse("not a narrow install folder");
        }
        // Compared as named and with links worked out: the program's path has
        // none left, while the home folder's may go through one
        // (`/home` as a link to `/var/home`).
        let paths = both_ways(path);
        let meets = |guarded: &Path, inside_too: bool| {
            both_ways(guarded).iter().any(|g| {
                paths
                    .iter()
                    .any(|p| under(g, p) || (inside_too && under(p, g)))
            })
        };
        if meets(&self.home, false) {
            return refuse("it is the home folder or holds it");
        }
        if meets(&self.data, true) {
            return refuse("it holds Aegis's own data");
        }
        for s in SENSITIVE {
            if meets(&self.home.join(s), true) {
                return refuse("it holds keys or credentials of other programs");
            }
        }
        Ok(())
    }

    /// The agent's install, narrowed: its package or program folder and its
    /// interpreter's folder, each checked.
    pub fn install(&self) -> Result<Install, SandboxError> {
        let real = std::fs::canonicalize(&self.program).map_err(|e| {
            SandboxError::Layout(format!("{} cannot be read: {e}", self.program.display()))
        })?;
        let real = pnpm_target(&real).unwrap_or(real);
        let mut ro = Vec::new();
        let mut path_dirs = Vec::new();
        let program = program_bind(&real);
        if !under(&program, Path::new("/usr")) {
            self.check_bind(&program)?;
            ro.push(program);
        }
        if let Some(found) = interpreter(&real, &self.search_path) {
            let found = std::fs::canonicalize(&found).unwrap_or(found);
            if let Some(dir) = found.parent() {
                path_dirs.push(dir.to_path_buf());
            }
            if !under(&found, Path::new("/usr")) {
                // `…/bin/node` comes with the rest of its install.
                let root = match found.parent() {
                    Some(bin) if bin.file_name().is_some_and(|n| n == "bin") => bin
                        .parent()
                        .map_or_else(|| bin.to_path_buf(), Path::to_path_buf),
                    Some(dir) => dir.to_path_buf(),
                    None => found.clone(),
                };
                self.check_bind(&root)?;
                ro.push(root);
            }
        }
        for file in &self.read_only {
            self.check_bind(file)?;
            ro.push(file.clone());
        }
        ro.sort();
        ro.dedup();
        Ok(Install {
            exec: real,
            ro,
            path_dirs,
        })
    }

    /// `PATH` inside: the interpreter's folder, then the system's.
    fn path_var(install: &Install) -> OsString {
        let mut dirs = install.path_dirs.clone();
        dirs.extend(["/usr/local/bin", "/usr/bin", "/bin"].map(PathBuf::from));
        dirs.dedup();
        std::env::join_paths(dirs).unwrap_or_else(|_| OsString::from("/usr/bin:/bin"))
    }

    /// The sandbox's bubblewrap arguments, then `--` and the program with its
    /// arguments. Its network namespace comes from [`network_layer`], which
    /// [`run_held`] and [`sandbox_runs`] always put in front.
    pub fn argv(&self) -> Result<Vec<OsString>, SandboxError> {
        for p in [
            &self.program,
            &self.home,
            &self.workdir,
            &self.data,
            &self.session_dir,
        ] {
            if !p.is_absolute() {
                return Err(SandboxError::Layout(format!(
                    "{} is not an absolute path",
                    p.display()
                )));
            }
        }
        for dir in [&self.workdir, &self.session_dir] {
            if !under(dir, &self.data) || dir == &self.data {
                return Err(SandboxError::Layout(
                    "the working and session folders must be inside Aegis's data folder".to_owned(),
                ));
            }
        }
        if !under(&self.workdir, &self.home) {
            return Err(SandboxError::Layout(
                "the working folder must be under the home folder".to_owned(),
            ));
        }
        for (source, place) in &self.private {
            if !under(source, &self.session_dir) || !under(place, &self.home) {
                return Err(SandboxError::Layout(
                    "a private copy must come from the session folder and go under the home folder"
                        .to_owned(),
                ));
            }
        }
        for sign_in in &self.sign_ins {
            if !under(&sign_in.private, &self.session_dir) {
                return Err(SandboxError::Layout(
                    "a sign-in copy must be in the session folder".to_owned(),
                ));
            }
        }
        let install = self.install()?;
        let mut a = system_layout();
        // DNS goes to pasta's address; /etc/resolv.conf may be a link into /run.
        let resolv_place = match std::fs::read_link("/etc/resolv.conf") {
            Ok(target) => lexical(&Path::new("/etc").join(target)),
            Err(_) => PathBuf::from("/etc/resolv.conf"),
        };
        if let Some(parent) = resolv_place
            .parent()
            .filter(|p| under(p, Path::new("/run")))
        {
            a.push("--dir".into());
            a.push(parent.as_os_str().to_owned());
        }
        a.push("--ro-bind".into());
        a.push(self.session_dir.join("resolv.conf").into_os_string());
        a.push(resolv_place.into_os_string());
        // An empty home, then only what the agent needs inside it.
        a.push("--tmpfs".into());
        a.push(self.home.clone().into_os_string());
        for path in &install.ro {
            a.push("--ro-bind".into());
            a.push(path.clone().into_os_string());
            a.push(path.clone().into_os_string());
        }
        for (source, place) in &self.private {
            a.push("--bind".into());
            a.push(source.clone().into_os_string());
            a.push(place.clone().into_os_string());
        }
        a.push("--bind".into());
        a.push(self.workdir.clone().into_os_string());
        a.push(self.workdir.clone().into_os_string());
        if let Some(socket) = &self.socket_dir {
            a.push("--ro-bind".into());
            a.push(socket.clone().into_os_string());
            a.push(socket.clone().into_os_string());
        }
        a.push("--chdir".into());
        a.push(self.workdir.clone().into_os_string());
        a.push("--".into());
        a.push(install.exec.into_os_string());
        a.extend(self.args.iter().map(OsString::from));
        Ok(a)
    }

    /// The whole environment the agent gets.
    pub fn env(&self) -> Result<Vec<(OsString, OsString)>, SandboxError> {
        let install = self.install()?;
        let mut env: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), self.home.clone().into_os_string()),
            ("PATH".into(), Self::path_var(&install)),
            ("TERM".into(), "dumb".into()),
            ("NO_COLOR".into(), "1".into()),
        ];
        for (key, value) in &self.env_set {
            env.push((key.into(), value.clone()));
        }
        for key in ENV_ALLOWED
            .iter()
            .copied()
            .chain(self.env_keys.iter().map(String::as_str))
        {
            if let Some(value) = std::env::var_os(key) {
                env.push((key.into(), value));
            }
        }
        Ok(env)
    }
}

/// The outer bubblewrap: makes the user and network namespaces and starts the
/// sandbox in them. It must not ask for a new `/dev` (`--dev`): that is what
/// makes bubblewrap add the second user namespace that pasta cannot join
/// through. `hold` is the descriptor it waits on for one byte before it
/// starts the sandbox.
fn network_layer(hold: Option<i32>) -> Vec<OsString> {
    let mut a: Vec<OsString> = [
        "--die-with-parent",
        "--unshare-user",
        "--unshare-net",
        "--dev-bind",
        "/",
        "/",
    ]
    .map(OsString::from)
    .to_vec();
    if let Some(fd) = hold {
        a.push("--block-fd".into());
        a.push(fd.to_string().into());
    }
    a.extend(["--", BWRAP].map(OsString::from));
    a
}

/// What every sandbox starts from, the check's included: own namespaces, the
/// system folders read-only, and fresh `/proc`, `/dev`, `/tmp` and `/run`.
pub(crate) fn system_layout() -> Vec<OsString> {
    let mut a: Vec<OsString> = [
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/etc",
        "/etc",
    ]
    .map(OsString::from)
    .to_vec();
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
    a
}

/// Whether bubblewrap has finished with this process's new namespaces: its
/// user is mapped and its loopback interface is up. pasta joins only then,
/// since both set up the loopback interface.
fn namespaces_ready(pid: u32) -> bool {
    let mapped =
        std::fs::read_to_string(format!("/proc/{pid}/uid_map")).is_ok_and(|t| !t.trim().is_empty());
    let loopback = match std::fs::read_to_string(format!("/proc/{pid}/net/fib_trie")) {
        Ok(table) => table.contains("127.0.0.1"),
        // Not every kernel has the file; it is not worth refusing to start.
        Err(_) => true,
    };
    mapped && loopback
}

/// The held process: the child the outer bubblewrap made, whose user and
/// network namespaces pasta joins.
async fn sandbox_pid(bwrap: u32) -> Result<u32, SandboxError> {
    let file = format!("/proc/{bwrap}/task/{bwrap}/children");
    for _ in 0..250 {
        if let Ok(text) = std::fs::read_to_string(&file)
            && let Some(pid) = text.split_whitespace().next().and_then(|p| p.parse().ok())
            && namespaces_ready(pid)
        {
            return Ok(pid);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(SandboxError::Refused(
        "The sandbox did not start in time, so its network could not be set up. Aegis does not start agents without it."
            .to_owned(),
    ))
}

/// pasta's arguments: join the sandbox's network namespace, outbound
/// connections and DNS only, no port forwarded either way, and the host's
/// loopback not mapped.
fn pasta_args(sandbox: u32, pid_file: &Path) -> Vec<OsString> {
    let mut a: Vec<OsString> = [
        "--quiet",
        "--config-net",
        "--no-map-gw",
        "--dns-forward",
        DNS_ADDRESS,
        "-t",
        "none",
        "-u",
        "none",
        "-T",
        "none",
        "-U",
        "none",
        "--pid",
    ]
    .map(OsString::from)
    .to_vec();
    a.push(pid_file.as_os_str().to_owned());
    // pasta drops root to `nobody`, which cannot join a namespace root made.
    if rustix::process::geteuid().is_root() {
        a.extend(["--runas", "0"].map(OsString::from));
    }
    a.push(sandbox.to_string().into());
    a
}

/// Starts the agent inside the sandbox, in its own process group, with
/// stdin and stdout piped for the protocol, then gives it its network and
/// lets it run. stderr is discarded: it can hold anything, and the protocol
/// carries what Aegis shows. Returns the agent and pasta's process id.
// ADR-0043: the second documented exception to the process ban, after
// ADR-0017. Only `Launch` values the host builds from the catalogue reach
// it, and it starts bubblewrap and pasta only.
#[allow(clippy::disallowed_methods)]
pub(crate) async fn spawn(
    launch: &Launch,
) -> Result<(tokio::process::Child, Option<u32>), SandboxError> {
    if !Path::new(BWRAP).is_file() {
        return Err(SandboxError::Missing);
    }
    if !Path::new(PASTA).is_file() {
        return Err(SandboxError::NoNetwork);
    }
    let argv = launch.argv()?;
    let env = launch.env()?;
    std::fs::write(
        launch.session_dir.join("resolv.conf"),
        format!("nameserver {DNS_ADDRESS}\n"),
    )
    .map_err(|e| SandboxError::Spawn(format!("the sandbox's resolver file: {e}")))?;
    run_held(
        argv,
        env,
        &launch.session_dir.join("pasta.pid"),
        Stdio::piped(),
        Stdio::piped(),
    )
    .await
}

/// Starts a sandbox with bubblewrap's arguments `argv`: makes its network
/// namespace, holds there while pasta sets the network up, then lets the
/// sandbox start. If pasta fails, nothing in `argv` has run. stdin is piped,
/// stdout and stderr as given. Returns the sandbox and pasta's process
/// id.
// ADR-0043: starts bubblewrap and pasta only.
#[allow(clippy::disallowed_methods)]
pub(crate) async fn run_held(
    argv: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    pid_file: &Path,
    stdout: Stdio,
    stderr: Stdio,
) -> Result<(tokio::process::Child, Option<u32>), SandboxError> {
    // The read end is the one descriptor bubblewrap inherits besides its
    // stdio; it closes it before the sandbox starts.
    let (hold, release) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
        .map_err(|e| SandboxError::Spawn(format!("a pipe: {e}")))?;
    rustix::io::fcntl_setfd(&hold, rustix::io::FdFlags::empty())
        .map_err(|e| SandboxError::Spawn(format!("a pipe: {e}")))?;
    let spawned = tokio::process::Command::new(BWRAP)
        .args(network_layer(Some(std::os::fd::AsRawFd::as_raw_fd(&hold))))
        .args(argv)
        .env_clear()
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(stderr)
        .process_group(0)
        .kill_on_drop(true)
        .spawn();
    drop(hold);
    let mut child = spawned.map_err(|e| SandboxError::Spawn(e.to_string()))?;
    let fail = |child: &mut tokio::process::Child, e: SandboxError| {
        let _ = child.start_kill();
        e
    };
    let Some(bwrap) = child.id() else {
        return Err(SandboxError::Spawn("the sandbox ended at once".to_owned()));
    };
    let sandbox = match sandbox_pid(bwrap).await {
        Ok(pid) => pid,
        Err(e) => return Err(fail(&mut child, e)),
    };
    let network = tokio::process::Command::new(PASTA)
        .args(pasta_args(sandbox, pid_file))
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await;
    match network {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let said: String = String::from_utf8_lossy(&out.stderr)
                .lines()
                .filter(|l| !l.contains("syslog"))
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(200)
                .collect();
            return Err(fail(&mut child, SandboxError::NetworkFailed(said)));
        }
        Err(e) => {
            return Err(fail(&mut child, SandboxError::Spawn(format!("pasta: {e}"))));
        }
    }
    let pasta = std::fs::read_to_string(pid_file)
        .ok()
        .and_then(|t| t.trim().parse().ok());
    // The byte bubblewrap waits for: the sandboxed program starts now.
    let released = std::io::Write::write_all(&mut std::fs::File::from(release), b"\n").is_ok();
    if !released {
        end_network(pasta);
        return Err(fail(
            &mut child,
            SandboxError::Spawn("the sandbox stopped before the agent started".to_owned()),
        ));
    }
    Ok((child, pasta))
}

/// Ends pasta, if the process with that id is still pasta.
pub(crate) fn end_network(pasta: Option<u32>) {
    let Some(pid) = pasta else { return };
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    if matches!(comm.trim(), "pasta" | "passt" | "pasta.avx2" | "passt.avx2")
        && let Some(pid) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    }
}

/// A program's error output, cut to a sentence or two.
fn trimmed(stderr: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(stderr)
        .trim()
        .chars()
        .take(300)
        .collect();
    if text.is_empty() {
        "It ended with no message.".to_owned()
    } else {
        text
    }
}

/// Starts a sandbox that runs `/usr/bin/true`, with no network but its own
/// empty one.
// ADR-0043: runs bubblewrap itself, with a fixed trivial command.
#[allow(clippy::disallowed_methods)]
pub(crate) async fn sandbox_runs() -> Result<(), String> {
    let mut argv = system_layout();
    argv.push("/usr/bin/true".into());
    let run = tokio::process::Command::new(BWRAP)
        .args(network_layer(None))
        .args(argv)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_secs(10), run).await {
        Ok(Ok(out)) if out.status.success() => Ok(()),
        Ok(Ok(out)) => Err(trimmed(&out.stderr)),
        Ok(Err(e)) => Err(format!("bubblewrap could not be run: {e}")),
        Err(_) => Err("bubblewrap did not finish within 10 seconds.".to_owned()),
    }
}

/// Checks once that bubblewrap can make its namespaces here and that pasta
/// is installed, so a refusal is explained before any agent is started.
pub async fn preflight() -> Result<(), SandboxError> {
    if !Path::new(BWRAP).is_file() {
        return Err(SandboxError::Missing);
    }
    if !Path::new(PASTA).is_file() {
        return Err(SandboxError::NoNetwork);
    }
    sandbox_runs()
        .await
        .map_err(|said| SandboxError::Refused(explain(&said)))
}

/// Largest settings file copied into the private folders.
const MAX_COPIED: u64 = 1024 * 1024;

/// The private side of one session's home folder.
#[derive(Debug, Clone, Default)]
pub struct Private {
    /// (private folder in the session folder, place under the home folder).
    pub binds: Vec<(PathBuf, PathBuf)>,
    /// Sign-in files that exist, as private copies to finish at the end.
    pub sign_ins: Vec<crate::signin::SignIn>,
    /// Variables pointing the agent at its settings.
    pub env: Vec<(String, OsString)>,
}

fn regular(path: &Path) -> Option<std::fs::Metadata> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
}

/// Builds the agent's private settings folders in `session_dir` (which
/// [`session_dir`] has just emptied): an empty folder for each of its
/// settings folders, copies of its settings files, and a place for each of
/// its real sign-in files. Links are not followed: a settings or sign-in
/// file that is a link is left out (review H-1).
pub fn private_state(
    known: &crate::catalog::Known,
    home: &Path,
    session_dir: &Path,
) -> std::io::Result<Private> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let root = session_dir.join("home");
    let mut private = Private::default();
    let mut dirs = std::fs::DirBuilder::new();
    dirs.recursive(true).mode(0o700);
    for dir in known.settings_dirs {
        dirs.create(root.join(dir))?;
        private.binds.push((root.join(dir), home.join(dir)));
    }
    for (from, to) in known.copied {
        let source = home.join(from);
        if regular(&source).is_some_and(|m| m.len() <= MAX_COPIED) {
            let place = root.join(to);
            if let Some(parent) = place.parent() {
                dirs.create(parent)?;
            }
            std::fs::copy(&source, &place)?;
        }
    }
    for file in known.credentials {
        let real = home.join(file);
        if let Some(original) = crate::signin::read_plain(&real) {
            let place = root.join(file);
            if let Some(parent) = place.parent() {
                dirs.create(parent)?;
            }
            // The agent signs in from a copy (review V-1).
            let mut copy = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&place)?;
            std::io::Write::write_all(&mut copy, &original)?;
            private.sign_ins.push(crate::signin::SignIn {
                agent: known.name,
                private: place,
                real,
                original,
            });
        }
    }
    for (key, place) in known.home_env {
        private
            .env
            .push(((*key).to_owned(), home.join(place).into_os_string()));
    }
    Ok(private)
}

/// A folder Aegis owns for one agent session of one project:
/// `<data>/agent-state/<project>/<agent>`, emptied and made again with mode
/// 0700. `project` and `agent` must be plain names.
pub fn session_dir(data_dir: &Path, project: &str, agent: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let plain = |s: &str| {
        !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if !plain(project) || !plain(agent) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a plain name",
        ));
    }
    let dir = data_dir.join("agent-state").join(project).join(agent);
    wipe(&dir)?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    Ok(dir)
}

/// Empties and removes a session folder that [`session_dir`] made.
pub fn wipe(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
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
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// A home folder with an agent installed the usual way: npm's own prefix
    /// under `~/.npm-global`, run by the system's node.
    struct Home {
        _dir: tempfile::TempDir,
        home: PathBuf,
        program: PathBuf,
    }

    fn executable(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn npm_install(home: &Path, prefix: &str, node: &str) -> PathBuf {
        let package = home
            .join(prefix)
            .join("lib/node_modules/@agentclientprotocol/claude-agent-acp");
        let script = package.join("dist/index.js");
        executable(&script, &format!("#!/usr/bin/env {node}\n"));
        let bin = home.join(prefix).join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let link = bin.join("claude-agent-acp");
        std::os::unix::fs::symlink(&script, &link).unwrap();
        link
    }

    fn home() -> Home {
        let dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap().join("op");
        std::fs::create_dir_all(&home).unwrap();
        let program = npm_install(&home, ".npm-global", "sh");
        Home {
            _dir: dir,
            home,
            program,
        }
    }

    fn launch(h: &Home) -> Launch {
        let data = h.home.join(".local/share/aegis");
        let session_dir = data.join("agent-state/p1/claude-code");
        Launch {
            program: h.program.clone(),
            args: vec![],
            home: h.home.clone(),
            data: data.clone(),
            session_dir: session_dir.clone(),
            private: vec![(session_dir.join("home/.claude"), h.home.join(".claude"))],
            sign_ins: vec![],
            workdir: data.join("agent-work/p1"),
            read_only: vec![],
            socket_dir: Some(PathBuf::from("/run/user/1000/aegis")),
            env_keys: vec!["ANTHROPIC_API_KEY".into()],
            env_set: vec![(
                "CLAUDE_CONFIG_DIR".into(),
                h.home.join(".claude").into_os_string(),
            )],
            search_path: OsString::from("/usr/bin:/bin"),
        }
    }

    fn strings(argv: &[OsString]) -> Vec<String> {
        argv.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn bound(argv: &[String], flag: &str, place: &str) -> bool {
        argv.windows(3).any(|w| w[0] == flag && w[2] == place)
    }

    #[test]
    fn the_home_folder_is_empty_but_for_what_the_agent_needs() {
        let h = home();
        let l = launch(&h);
        let argv = strings(&l.argv().unwrap());
        let home = h.home.to_string_lossy().into_owned();
        let tmpfs_home = argv
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == home)
            .unwrap();
        // The first bind whose place inside is under the home folder.
        let first_bind = argv
            .windows(3)
            .position(|w| w[0].contains("bind") && w[2].starts_with(&format!("{home}/")))
            .unwrap();
        assert!(tmpfs_home < first_bind, "binds come after the empty home");
        for flag in [
            "--unshare-user",
            "--unshare-pid",
            "--die-with-parent",
            "--new-session",
        ] {
            assert!(argv.contains(&flag.to_owned()), "{flag}");
        }
        // The program's real path and its fixed arguments come last.
        let dash = argv.iter().position(|a| a == "--").unwrap();
        assert!(argv[dash + 1].ends_with("claude-agent-acp/dist/index.js"));
        assert_eq!(argv.len(), dash + 2);
        // Nothing at or above the home folder is bound.
        for (i, a) in argv.iter().enumerate() {
            if matches!(
                a.as_str(),
                "--bind" | "--ro-bind" | "--bind-try" | "--ro-bind-try"
            ) {
                assert!(
                    !h.home.starts_with(&argv[i + 1]),
                    "{} would show the home folder",
                    argv[i + 1]
                );
            }
        }
    }

    #[test]
    fn the_network_layer_is_one_pasta_can_join() {
        // Held until its network is ready (review M-2).
        let argv = strings(&network_layer(Some(7)));
        assert!(argv.windows(2).any(|w| w == ["--block-fd", "7"]));
        assert!(argv.contains(&"--unshare-net".to_owned()));
        // `--dev` and another user inside each make bubblewrap add a second
        // user namespace (owner test 0.12.0, F2).
        for flag in ["--dev", "--uid", "--gid", "--disable-userns"] {
            assert!(!argv.contains(&flag.to_owned()), "{flag}");
        }
        assert_eq!(argv[argv.len() - 2..], ["--", BWRAP]);
    }

    #[test]
    fn settings_and_sign_in_are_private_copies() {
        let h = home();
        let l = launch(&h);
        let argv = strings(&l.argv().unwrap());
        let real_settings = h.home.join(".claude").to_string_lossy().into_owned();
        // The settings folder seen inside comes from Aegis's session folder
        // (review H-1).
        let i = argv
            .windows(3)
            .position(|w| w[0] == "--bind" && w[2] == real_settings)
            .unwrap();
        assert!(Path::new(&argv[i + 1]).starts_with(&l.session_dir));
        // No real file under the home folder is bound read-write (V-1).
        for (k, a) in argv.iter().enumerate() {
            if a.starts_with("--bind") {
                assert!(
                    Path::new(&argv[k + 1]).starts_with(&l.data),
                    "{} is bound read-write",
                    argv[k + 1]
                );
            }
        }
    }

    #[test]
    fn the_socket_folder_and_bridge_are_read_only() {
        let h = home();
        let mut l = launch(&h);
        let mcp = h.home.join("tools/aegis-mcp");
        executable(&mcp, "");
        l.read_only = vec![mcp.clone()];
        let argv = strings(&l.argv().unwrap());
        assert!(bound(&argv, "--ro-bind", "/run/user/1000/aegis"));
        assert!(!bound(&argv, "--bind", "/run/user/1000/aegis"));
        assert!(bound(&argv, "--ro-bind", &mcp.to_string_lossy()));
        // The file alone, not its folder.
        assert!(!bound(
            &argv,
            "--ro-bind",
            &h.home.join("tools").to_string_lossy()
        ));
    }

    #[test]
    fn the_install_is_narrowed_to_the_package() {
        let h = home();
        let install = launch(&h).install().unwrap();
        assert_eq!(
            install.ro,
            vec![
                h.home
                    .join(".npm-global/lib/node_modules/@agentclientprotocol/claude-agent-acp")
            ]
        );
    }

    #[test]
    fn an_npm_prefix_of_home_binds_only_the_package() {
        // `npm config set prefix ~`: the program sits in ~/lib/node_modules.
        let h = home();
        let mut l = launch(&h);
        l.program = npm_install(&h.home, "", "sh");
        let argv = strings(&l.argv().unwrap());
        let package = h
            .home
            .join("lib/node_modules/@agentclientprotocol/claude-agent-acp");
        assert!(bound(&argv, "--ro-bind", &package.to_string_lossy()));
        assert!(
            !argv
                .iter()
                .any(|a| *a == h.home.join("lib").to_string_lossy())
        );
    }

    /// pnpm's own layout, recorded from pnpm 10: a shell script on `PATH`
    /// that names the program in `.pnpm`, whose dependencies are links there.
    #[test]
    fn a_pnpm_install_starts_with_its_dependencies() {
        let h = home();
        let bin = h.home.join(".local/share/pnpm");
        let inside = "global/5/.pnpm/@agentclientprotocol+claude-agent-acp@1.0.0/node_modules/@agentclientprotocol/claude-agent-acp/dist/index.js";
        executable(&bin.join(inside), "#!/usr/bin/env sh\n");
        let program = bin.join("claude-agent-acp");
        executable(
            &program,
            &format!(
                "#!/bin/sh\nbasedir=$(dirname \"$0\")\nif [ -x \"$basedir/node\" ]; then\n  exec \"$basedir/node\"  \"$basedir/{inside}\" \"$@\"\nelse\n  exec node  \"$basedir/{inside}\" \"$@\"\nfi\n"
            ),
        );
        let mut l = launch(&h);
        l.program = program.clone();
        let argv = strings(&l.argv().unwrap());
        let store = bin.join("global/5/.pnpm");
        assert!(
            bound(&argv, "--ro-bind", &store.to_string_lossy()),
            "{argv:?}"
        );
        assert!(!argv.iter().any(|a| *a == bin.to_string_lossy()));
        assert_eq!(
            argv.last().map(String::as_str),
            Some(&*bin.join(inside).to_string_lossy())
        );
        // A script that names something outside a package is only itself.
        executable(&h.home.join("notes/run.sh"), "#!/bin/sh\n");
        executable(
            &program,
            "#!/bin/sh\nexec \"$basedir/../../../notes/run.sh\" \"$@\"\n",
        );
        let argv = strings(&l.argv().unwrap());
        assert!(bound(&argv, "--ro-bind", &program.to_string_lossy()));
        assert!(!argv.iter().any(|a| a.contains("notes")), "{argv:?}");
    }

    #[test]
    fn an_install_that_cannot_be_narrowed_is_refused() {
        // node in ~/bin: its install folder would be the home folder.
        let h = home();
        executable(&h.home.join("bin/node"), "");
        let mut l = launch(&h);
        l.program = npm_install(&h.home, "", "node");
        l.search_path = h.home.join("bin").into_os_string();
        let e = l.argv().unwrap_err().to_string();
        assert!(
            e.contains("home folder") && e.contains("Install the agent"),
            "{e}"
        );

        // The home folder is a package of its own that names the program, and
        // is reached through a link or not.
        let h = home();
        let program = h.home.join("tools/agent.js");
        executable(&program, "#!/bin/sh\n");
        std::fs::write(
            h.home.join("package.json"),
            r#"{"bin": {"claude-agent-acp": "tools/agent.js"}}"#,
        )
        .unwrap();
        let link = h.home.with_file_name("linked");
        std::os::unix::fs::symlink(&h.home, &link).unwrap();
        for at in [&h.home, &link] {
            let named = Home {
                _dir: tempfile::tempdir().unwrap(),
                home: at.clone(),
                program: at.join("tools/agent.js"),
            };
            let e = launch(&named).argv().unwrap_err().to_string();
            assert!(
                e.contains("home folder") && e.contains("Install the agent"),
                "{e}"
            );
        }
        // A folder above the home folder that does the same.
        let h = home();
        let above = h.home.parent().unwrap();
        executable(&above.join("agent.js"), "#!/bin/sh\n");
        std::fs::write(above.join("package.json"), r#"{"bin": "agent.js"}"#).unwrap();
        let mut l = launch(&h);
        l.program = above.join("agent.js");
        assert!(l.argv().unwrap_err().to_string().contains("home folder"));

        // A program kept loose in a folder that holds keys.
        let h = home();
        let mut l = launch(&h);
        l.program = h.home.join(".ssh/tools/agent");
        executable(&l.program, "");
        let e = l.argv().unwrap_err().to_string();
        assert!(e.contains("keys"), "{e}");

        // A program inside Aegis's own data.
        let h = home();
        let mut l = launch(&h);
        l.program = l.data.join("plugins/agent");
        executable(&l.program, "");
        assert!(
            l.argv()
                .unwrap_err()
                .to_string()
                .contains("Aegis's own data")
        );
    }

    #[test]
    fn a_loose_program_is_bound_without_its_folder() {
        let h = home();
        let mut l = launch(&h);
        // ~/.local/bin/codex-acp -> ~/Downloads/codex-acp, beside a report.
        let real = h.home.join("Downloads/codex-acp");
        executable(&real, "\u{7f}ELF");
        std::fs::write(h.home.join("Downloads/client-report.pdf"), "x").unwrap();
        // Another program's package.json does not make the folder an install.
        std::fs::write(
            h.home.join("Downloads/package.json"),
            r#"{"bin":{"other":"other.js"}}"#,
        )
        .unwrap();
        let link = h.home.join(".local/bin/codex-acp");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        l.program = link;
        assert_eq!(l.install().unwrap().ro, vec![real]);

        // A checkout installed with `npm link` is bound whole.
        let checkout = h.home.join("src/claude-agent-acp");
        let script = checkout.join("dist/index.js");
        executable(&script, "#!/usr/bin/env sh\n");
        std::fs::write(
            checkout.join("package.json"),
            r#"{"bin":{"claude-agent-acp":"./dist/index.js"}}"#,
        )
        .unwrap();
        l.program = script;
        assert_eq!(l.install().unwrap().ro, vec![checkout]);
    }

    #[test]
    fn the_environment_is_rebuilt_from_an_allowlist() {
        let h = home();
        let env = launch(&h).env().unwrap();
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
        for set in ["HOME", "PATH", "CLAUDE_CONFIG_DIR"] {
            assert!(names.contains(&set.to_owned()), "{set}");
        }
    }

    #[test]
    fn relative_paths_and_folders_outside_aegis_data_are_refused() {
        let h = home();
        let mut l = launch(&h);
        l.program = PathBuf::from("claude-agent-acp");
        assert!(l.argv().is_err());
        let mut l = launch(&h);
        l.workdir = PathBuf::from("/srv/x");
        assert!(l.argv().is_err());
        let mut l = launch(&h);
        l.private = vec![(h.home.join(".claude"), h.home.join(".claude"))];
        assert!(
            l.argv().is_err(),
            "a real settings folder cannot be a private copy"
        );
    }

    #[test]
    fn private_state_copies_settings_and_leaves_links_out() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(&session).unwrap();
        std::fs::write(home.join(".claude/settings.json"), "{}").unwrap();
        std::fs::write(home.join(".claude.json"), "{\"a\":1}").unwrap();
        std::fs::write(home.join("secret"), "key").unwrap();
        std::os::unix::fs::symlink(home.join("secret"), home.join(".claude/.credentials.json"))
            .unwrap();
        let known = crate::catalog::by_key("claude-code").unwrap();
        let p = private_state(known, &home, &session).unwrap();
        assert_eq!(
            p.binds,
            vec![(session.join("home/.claude"), home.join(".claude"))]
        );
        assert_eq!(
            std::fs::read_to_string(session.join("home/.claude/.claude.json")).unwrap(),
            "{\"a\":1}"
        );
        assert!(session.join("home/.claude/settings.json").is_file());
        assert!(p.sign_ins.is_empty(), "a link is not a sign-in file");

        std::fs::remove_file(home.join(".claude/.credentials.json")).unwrap();
        std::fs::write(home.join(".claude/.credentials.json"), "{}").unwrap();
        let session = dir.path().join("session2");
        std::fs::create_dir_all(&session).unwrap();
        let p = private_state(known, &home, &session).unwrap();
        assert_eq!(p.sign_ins.len(), 1);
        assert_eq!(p.sign_ins[0].real, home.join(".claude/.credentials.json"));
        assert_eq!(
            std::fs::read_to_string(session.join("home/.claude/.credentials.json")).unwrap(),
            "{}",
            "the agent signs in from a copy"
        );
    }

    #[test]
    fn session_folders_take_plain_names_and_start_empty() {
        let dir = tempfile::tempdir().unwrap();
        let first = session_dir(dir.path(), "p1", "claude-code").unwrap();
        std::fs::write(first.join("left"), "x").unwrap();
        let again = session_dir(dir.path(), "p1", "claude-code").unwrap();
        assert!(!again.join("left").exists());
        assert!(session_dir(dir.path(), "../x", "claude-code").is_err());
        assert!(session_dir(dir.path(), "p1", "a/b").is_err());
    }

    #[test]
    fn refusals_are_explained() {
        let text = explain("bwrap: setting up uid map: Permission denied");
        assert!(
            text.contains("unprivileged user namespace") && text.contains("does not start agents")
        );
    }
}
