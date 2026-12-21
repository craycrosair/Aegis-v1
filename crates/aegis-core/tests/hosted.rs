// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! A hosted agent through the engine (ADR-0043): a stand-in agent program,
//! found by its catalogue name, runs in the real bubblewrap sandbox. Its own
//! tool use waits for a card the operator approves once; Stop ends it and
//! puts agent sharing back. Skipped, with a note, where bubblewrap cannot run.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use aegis_ca::MemoryKeyring;
use aegis_core::Aegis;
use aegis_model::{AiActionKind, AiActionState, ChatRole};

#[tokio::test]
async fn a_hosted_agent_asks_before_its_own_tools_and_stop_puts_sharing_back() {
    if let Err(e) = aegis_agenthost::preflight().await {
        eprintln!("skipped: {e}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    // As on a real machine, Aegis's data is under the home folder.
    let aegis = Aegis::open_with(
        &home.join(".local/share/aegis"),
        Arc::new(MemoryKeyring::default()),
        Err("no network in this test".into()),
    );
    let id = aegis.create_project("Hosted").unwrap().id;
    let other = aegis.create_project("Other").unwrap().id;
    aegis.agent_share(Some(other.clone())).unwrap();

    // A home with the agent's own folder and a file it must not see, and the
    // stand-in agent under the catalogue name for Claude Code.
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join(".claude/marker"), "").unwrap();
    std::fs::write(home.join("secret.txt"), "private").unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let program = bin.join("claude-agent-acp");
    std::fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../aegis-agenthost/tests/fixtures/fake_acp_agent.py"
        ),
        &program,
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    aegis.set_agent_environment(bin.into_os_string(), home);

    let settings = aegis.ai_settings().unwrap();
    let claude = settings
        .agents
        .iter()
        .find(|a| a.key == "claude-code")
        .unwrap();
    assert_eq!(claude.name, "Claude Code");
    assert!(claude.path.is_some(), "found by its catalogue name");
    assert!(claude.verified, "a real handshake is recorded");
    let agy = settings
        .agents
        .iter()
        .find(|a| a.key == "antigravity")
        .unwrap();
    assert!(!agy.verified, "not yet recorded, so not yet verified");
    aegis.ai_set_active("agent:claude-code").unwrap();

    let sending = {
        let aegis = aegis.clone();
        let id = id.clone();
        tokio::spawn(async move { aegis.ai_chat_send(&id, "hello".into(), None).await })
    };
    // The agent asks to run a tool: a card waits, and the agent waits with it.
    let card = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let view = aegis.ai_chat(&id).unwrap();
            if let Some(action) = view.entries.iter().find_map(|e| {
                e.action
                    .clone()
                    .filter(|a| a.kind == AiActionKind::AgentTool)
            }) {
                return action;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no card: {:?}", aegis.ai_chat(&id).unwrap().entries));
    assert_eq!(card.state, AiActionState::Pending);
    assert!(card.detail.contains("Run ls"), "{}", card.detail);
    assert!(!sending.is_finished(), "the agent waits for the operator");
    // While it runs, the project is shared with agents.
    assert_eq!(aegis.agent_shared(), Some(id.clone()));

    aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), sending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // The reply's last words can land just after the turn ends; the window
    // hears of them through the watch.
    let agent_text = |aegis: &Aegis| -> String {
        aegis
            .ai_chat(&id)
            .unwrap()
            .entries
            .iter()
            .filter(|e| e.role == ChatRole::Agent && e.action.is_none())
            .map(|e| e.text.clone())
            .collect()
    };
    let reply = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let text = agent_text(&aegis);
            if text.contains("permission:") {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(reply.ends_with("permission:yes"), "{reply}");
    assert!(reply.contains("\"home_secret\": false"), "{reply}");
    assert!(reply.contains("\"state_marker\": true"), "{reply}");
    let view = aegis.ai_chat(&id).unwrap();
    let by = view
        .entries
        .iter()
        .find(|e| e.role == ChatRole::Agent && e.action.is_none())
        .unwrap();
    assert_eq!(by.author.as_deref(), Some("Claude Code"));

    // A second approval of the same card does nothing more.
    assert!(
        aegis
            .ai_action_decide(&id, card.id, &card.digest, true)
            .await
            .is_err()
    );

    // Stop ends the agent and gives the sharing back to the other project.
    let stopped = aegis.ai_agent_stop(&id).unwrap();
    assert!(
        stopped
            .entries
            .iter()
            .any(|e| e.text == "Claude Code stopped."),
        "{:?}",
        stopped.entries
    );
    assert_eq!(aegis.agent_shared(), Some(other));
}
