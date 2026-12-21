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

use std::{os::unix::fs::PermissionsExt, path::PathBuf};

use aegis_agenthost::{Event, Launch, Options, Session, Update};
use serde_json::Value;

#[tokio::test]
async fn the_agent_sees_only_what_it_needs() {
    if let Err(e) = aegis_agenthost::preflight().await {
        // Not silent: the reason is printed with the test output.
        eprintln!("skipped: {e}");
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let home = home.path().to_path_buf();
    std::fs::write(home.join("secret.txt"), "do not read").unwrap();
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join(".claude/marker"), "").unwrap();
    let bin = home.join("tools/bin");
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
    let workdir =
        aegis_agenthost::session::workdir(&home.join(".local/share/aegis"), "p1").unwrap();
    let launch = Launch {
        program: program.clone(),
        args: vec![],
        home: home.clone(),
        state: vec![home.join(".claude")],
        workdir: workdir.clone(),
        read_only: vec![],
        socket_dir: None,
        env_keys: vec!["ANTHROPIC_API_KEY".into()],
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
    assert_eq!(
        seen["home_secret"], false,
        "the rest of the home folder is hidden"
    );
    assert_eq!(
        seen["state_marker"], true,
        "its own sign-in folder is there"
    );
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
    session.stop();
    assert!(PathBuf::from(&program).exists());
}
