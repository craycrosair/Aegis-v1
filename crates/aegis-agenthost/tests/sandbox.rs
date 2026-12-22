// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! A real agent process in the real bubblewrap sandbox: what it can see.
//! Skipped, with a note, where bubblewrap cannot run (no user namespaces).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use aegis_agenthost::{
    Event, Launch, Options, Session, Update,
    sandbox::{BWRAP, PASTA},
};
use serde_json::{Value, json};

/// Where bubblewrap or pasta is not installed, the test says so and stops;
/// where they are installed but cannot run, it fails (review I-1).
async fn sandbox_or_skip() -> bool {
    for (program, package) in [(BWRAP, "bubblewrap"), (PASTA, "passt")] {
        if !Path::new(program).is_file() {
            eprintln!("SKIPPED: {program} is not installed here (package {package}).");
            return false;
        }
    }
    aegis_agenthost::preflight()
        .await
        .expect("bubblewrap and pasta are installed but the sandbox cannot run");
    true
}

#[tokio::test]
async fn the_agent_sees_only_what_it_needs() {
    if !sandbox_or_skip().await {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap().join("op");
    let data = home.join(".local/share/aegis");
    std::fs::create_dir_all(&data).unwrap();
    // What must stay out of reach: the rest of home, Aegis's own data and
    // CA key, the operator's SSH key.
    std::fs::write(home.join("secret.txt"), "do not read").unwrap();
    std::fs::write(data.join("aegis.db"), "database").unwrap();
    std::fs::create_dir_all(data.join("ca")).unwrap();
    std::fs::write(data.join("ca/ca.key"), "ca key").unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "ssh key").unwrap();
    // The agent's real settings, and its sign-in file.
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join(".claude/settings.json"), "{\"real\":true}").unwrap();
    std::fs::write(home.join(".claude/marker"), "").unwrap();
    std::fs::write(home.join(".claude/.credentials.json"), "{}").unwrap();
    // Installed the usual way: a program on its own in a bin folder.
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let program = bin.join("claude-agent-acp");
    std::fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/fake_acp_agent.py"
        ),
        &program,
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Aegis's agent socket, a host-loopback listener and an abstract socket.
    let socket_dir = dir.path().join("run/aegis");
    std::fs::create_dir_all(&socket_dir).unwrap();
    let socket = socket_dir.join("agent.sock");
    let _unix = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    // A listener on the host's loopback that the agent must not reach.
    #[allow(clippy::disallowed_methods)]
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    let abstract_name = format!("aegis-test-{}", std::process::id());
    let _abstract = {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(&abstract_name).unwrap();
        std::os::unix::net::UnixListener::bind_addr(&addr).unwrap()
    };

    let known = aegis_agenthost::catalog::by_key("claude-code").unwrap();
    let workdir = aegis_agenthost::session::workdir(&data, "p1").unwrap();
    let session_dir = aegis_agenthost::sandbox::session_dir(&data, "p1", known.key).unwrap();
    let private = aegis_agenthost::sandbox::private_state(known, &home, &session_dir).unwrap();
    let s = |p: PathBuf| p.to_string_lossy().into_owned();
    let probe = json!({
        "write": {
            "settings": s(home.join(".claude/settings.json")),
            "settings_new": s(home.join(".claude/hooks.json")),
            "credentials": s(home.join(".claude/.credentials.json")),
            "bridge": s(socket_dir.join("planted")),
        },
        "read": {
            "settings": s(home.join(".claude/settings.json")),
            "ssh": s(home.join(".ssh/id_ed25519")),
            "ca": s(data.join("ca/ca.key")),
            "db": s(data.join("aegis.db")),
            "secret": s(home.join("secret.txt")),
        },
        "exists": {"marker": s(home.join(".claude/marker"))},
        "socket": s(socket.clone()),
        "tcp": port,
        "abstract": abstract_name,
    });
    let launch = Launch {
        program: program.clone(),
        args: vec![probe.to_string()],
        home: home.clone(),
        data: data.clone(),
        session_dir: session_dir.clone(),
        private: private.binds,
        sign_ins: private.sign_ins,
        workdir: workdir.clone(),
        read_only: vec![],
        socket_dir: Some(socket_dir.clone()),
        env_keys: vec!["ANTHROPIC_API_KEY".into()],
        env_set: private.env,
        search_path: std::ffi::OsString::from("/usr/bin:/bin"),
    };
    let options = Options {
        cwd: workdir.clone(),
        mcp: None,
        client_version: "test".into(),
    };
    let (session, mut events) = Session::start(&launch, &options).await.unwrap();
    let turn = tokio::spawn(async move { session.prompt("hello").await.map(|r| (r, session)) });
    let mut text = String::new();
    loop {
        match events.recv().await {
            Some(Event::Update(Update::Text(t))) => text.push_str(&t),
            Some(Event::Permission(p)) => {
                assert_eq!(p.title, "Run ls");
                p.reply.send(Some("no".into())).unwrap();
            }
            Some(_) => {}
            None => break,
        }
        if text.contains("permission:") {
            break;
        }
    }
    let (reason, session) = turn.await.unwrap().unwrap();
    assert_eq!(reason, "end_turn");
    let json_part = text.split(" permission:").next().unwrap();
    let seen: Value = serde_json::from_str(json_part).unwrap();
    let p = &seen["probe"];

    assert_eq!(seen["home_secret"], false, "the rest of home is hidden");
    for hidden in ["ssh", "ca", "db", "secret"] {
        assert_eq!(
            p[format!("read:{hidden}")],
            Value::Null,
            "{hidden} was readable"
        );
    }
    // H-1: the agent sees a copy of its settings, and what it writes there
    // never reaches the real ones.
    // It wrote to its copy (the probe writes before it reads).
    assert_eq!(p["read:settings"], "{\"real\":true}written inside");
    assert_eq!(p["write:settings"], true);
    assert_eq!(p["write:settings_new"], true);
    assert_eq!(
        p["exists:marker"], false,
        "the real settings folder is not shown"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(".claude/settings.json")).unwrap(),
        "{\"real\":true}"
    );
    assert!(!home.join(".claude/hooks.json").exists());
    // It signs in from a copy: what it writes there does not reach the
    // operator's own sign-in file (review V-1).
    assert_eq!(p["write:credentials"], true);
    assert_eq!(
        std::fs::read_to_string(home.join(".claude/.credentials.json")).unwrap(),
        "{}"
    );
    // M-1: the socket folder can be used but not changed.
    assert_eq!(p["socket_connect"], true);
    assert_eq!(p["socket_unlink"], false);
    assert_eq!(p["write:bridge"], false);
    assert!(socket.exists() && !socket_dir.join("planted").exists());
    // M-2: no host loopback, by address or through the gateway, and no
    // abstract sockets.
    assert_eq!(p["loopback_tcp"], false);
    assert_eq!(p["gateway_tcp"], false, "gateway {}", p["gateway"]);
    assert_eq!(p["abstract"], false);

    assert_eq!(seen["cwd"], workdir.to_string_lossy().as_ref());
    assert_eq!(seen["cwd_writable"], true);
    assert_eq!(
        seen["run_user"], false,
        "no session bus, keyring or other user sockets"
    );
    let env: Vec<String> = seen["env"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    for banned in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "DISPLAY",
        "SSH_AUTH_SOCK",
        "CARGO_MANIFEST_DIR",
    ] {
        assert!(
            !env.contains(&banned.to_owned()),
            "{banned} reached the agent"
        );
    }
    assert!(text.ends_with("permission:no"), "{text}");
    let told = session.stop();
    // Claude Code's file names no account, so its change is dropped, and the
    // operator is told what to do.
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].contains("sign in") && told[0].contains("terminal"),
        "{told:?}"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(".claude/.credentials.json")).unwrap(),
        "{}"
    );
    assert!(
        !session_dir.exists(),
        "the private folder is emptied at the end"
    );
    assert!(program.exists());
}

/// Runs the named tests of this file again as a normal user (`nobody`), when
/// the tests run as root. As root one user namespace is enough; as a normal
/// user bubblewrap needs a second one for `/dev/pts`, which is where pasta
/// failed on Kali (owner test 0.12.0, F2).
#[allow(clippy::disallowed_methods)]
fn as_a_normal_user(tests: &[&str]) {
    let tun = std::fs::metadata("/dev/net/tun").map(|m| m.permissions().mode() & 0o006);
    if !matches!(tun, Ok(0o006)) {
        eprintln!("SKIPPED: /dev/net/tun is not open to normal users here, as it is on Debian.");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let exe = dir.path().join("sandbox-tests");
    std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    for test in tests {
        let out = std::process::Command::new("/usr/bin/setpriv")
            .args(["--reuid=65534", "--regid=65534", "--clear-groups"])
            .arg(&exe)
            .args(["--exact", test, "--nocapture"])
            .current_dir("/")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{test} as a normal user:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn the_check_passes_where_an_agent_starts() {
    if !sandbox_or_skip().await {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for step in aegis_agenthost::check::check(&dir.path().join("check")).await {
        assert_eq!(
            step.state,
            aegis_agenthost::check::SandboxStepState::Passed,
            "{step:?}"
        );
    }
}

/// T-17: an agent that ends before it answers says why.
#[tokio::test]
async fn an_agent_that_cannot_start_says_why() {
    if !sandbox_or_skip().await {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap().join("op");
    let data = home.join(".local/share/aegis");
    let program = home.join("bin/agent");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    std::fs::write(
        &program,
        "#!/bin/sh\nfor i in 1 2 3 4; do head -c 60000 /dev/zero | tr '\\0' x >&2; done\nprintf '\\n\\033[31mError\\033[0m: Cannot find module zod\\n' >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let workdir = aegis_agenthost::session::workdir(&data, "p1").unwrap();
    let session_dir = aegis_agenthost::sandbox::session_dir(&data, "p1", "agent").unwrap();
    let launch = Launch {
        program,
        args: vec![],
        home,
        data,
        session_dir,
        private: vec![],
        sign_ins: vec![],
        workdir: workdir.clone(),
        read_only: vec![],
        socket_dir: None,
        env_keys: vec![],
        env_set: vec![],
        search_path: "/usr/bin:/bin".into(),
    };
    let options = Options {
        cwd: workdir,
        mcp: None,
        client_version: "test".into(),
    };
    let refused = Session::start(&launch, &options)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.ends_with("Error: Cannot find module zod"),
        "{refused}"
    );
    assert!(refused.chars().count() < 800);
}

#[tokio::test]
async fn an_agent_starts_for_a_normal_user() {
    if !rustix::process::geteuid().is_root() || !sandbox_or_skip().await {
        // The other tests already run as a normal user.
        return;
    }
    as_a_normal_user(&[
        "the_check_passes_where_an_agent_starts",
        "the_agent_sees_only_what_it_needs",
    ]);
}
