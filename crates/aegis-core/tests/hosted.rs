// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! A hosted agent through the engine (ADR-0043): a stand-in agent program,
//! found by its catalogue name, runs in the real bubblewrap sandbox. Its own
//! tool use waits for a card the operator approves once; Stop ends it and its
//! access to the project. Skipped, with a note, where bubblewrap cannot run.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc, time::Duration};

use aegis_ca::MemoryKeyring;
use aegis_core::Aegis;
use aegis_model::{AiAction, AiActionKind, AiActionState, ChatRole, ProjectId};

struct Setup {
    _dir: tempfile::TempDir,
    aegis: Aegis,
    id: ProjectId,
    other: ProjectId,
}

/// Where bubblewrap or pasta is not installed, says so and returns `None`;
/// where they are installed but the sandbox cannot run, fails (review I-1).
async fn setup() -> Option<Setup> {
    for (program, package) in [
        (aegis_agenthost::sandbox::BWRAP, "bubblewrap"),
        (aegis_agenthost::sandbox::PASTA, "passt"),
    ] {
        if !Path::new(program).is_file() {
            eprintln!("SKIPPED: {program} is not installed here (package {package}).");
            return None;
        }
    }
    aegis_agenthost::preflight()
        .await
        .expect("bubblewrap and pasta are installed but the sandbox cannot run");
    let dir = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap().join("home");
    // As on a real machine, Aegis's data is under the home folder.
    let aegis = Aegis::open_with(
        &home.join(".local/share/aegis"),
        Arc::new(MemoryKeyring::default()),
        Err("no network in this test".into()),
    );
    let id = aegis.create_project("Hosted").unwrap().id;
    let other = aegis.create_project("Other").unwrap().id;
    aegis.agent_share(Some(other.clone())).unwrap();
    for project in [&id, &other] {
        aegis.ai_set_cloud_allowed(project, true).unwrap();
    }

    // A home with the agent's own folder and a file it must not see, and the
    // stand-in agent under the catalogue name for Claude Code.
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join(".claude/marker"), "").unwrap();
    std::fs::write(home.join("secret.txt"), "private").unwrap();
    std::fs::write(home.join(".claude/.credentials.json"), "{}").unwrap();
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
    // The bridge program and the socket folder, as the window gives them.
    let mcp = dir.path().join("tools/aegis-mcp");
    std::fs::create_dir_all(mcp.parent().unwrap()).unwrap();
    std::fs::write(&mcp, "").unwrap();
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(runtime.join("aegis")).unwrap();
    aegis.set_agent_bridge(mcp, runtime.clone().into_os_string(), runtime.join("aegis"));
    aegis.set_agent_environment(bin.into_os_string(), home);
    aegis.ai_set_active("agent:claude-code").unwrap();
    Some(Setup {
        _dir: dir,
        aegis,
        id,
        other,
    })
}

async fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(found) = f() {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

fn pending_card(aegis: &Aegis, id: &ProjectId) -> Option<AiAction> {
    aegis.ai_chat(id).unwrap().entries.iter().find_map(|e| {
        e.action
            .clone()
            .filter(|a| a.kind == AiActionKind::AgentTool && a.state == AiActionState::Pending)
    })
}

fn agent_text(aegis: &Aegis, id: &ProjectId) -> String {
    aegis
        .ai_chat(id)
        .unwrap()
        .entries
        .iter()
        .filter(|e| e.role == ChatRole::Agent && e.action.is_none())
        .map(|e| e.text.clone())
        .collect()
}

fn said(aegis: &Aegis, id: &ProjectId, part: &str) -> bool {
    aegis
        .ai_chat(id)
        .unwrap()
        .entries
        .iter()
        .any(|e| e.text.contains(part))
}

fn send(
    s: &Setup,
    text: &str,
) -> tokio::task::JoinHandle<Result<aegis_model::ChatView, aegis_model::AegisError>> {
    let aegis = s.aegis.clone();
    let id = s.id.clone();
    let text = text.to_owned();
    tokio::spawn(async move { aegis.ai_chat_send(&id, text, None).await })
}

#[tokio::test]
async fn a_hosted_agent_asks_before_its_own_tools_and_stop_ends_its_access() {
    let Some(s) = setup().await else { return };
    let (aegis, id) = (&s.aegis, &s.id);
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

    let sending = send(&s, "hello, refresh sign-in");
    // The agent asks to run a tool: a card waits, and the agent waits with it.
    let card = wait_for("a card", || pending_card(aegis, id)).await;
    assert!(card.detail.contains("Run ls"), "{}", card.detail);
    assert!(!sending.is_finished(), "the agent waits for the operator");
    // It reads this project; what is shared with other agents stays as set.
    let grant = grant_of(&s, id);
    assert_eq!(reads(aegis, &grant).await.as_deref(), Ok("Hosted"));
    assert_eq!(aegis.agent_shared(), Some(s.other.clone()));
    // The stand-in has no modes, and the panel says what that means (M-3).
    assert!(said(aegis, id, "has no modes Aegis can set"));

    aegis
        .ai_action_decide(id, card.id, &card.digest, true)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), sending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // The reply's last words can land just after the turn ends; the window
    // hears of them through the watch.
    let reply = wait_for("the reply", || {
        let text = agent_text(aegis, id);
        text.contains("permission:").then_some(text)
    })
    .await;
    assert!(reply.ends_with("permission:yes"), "{reply}");
    assert!(reply.contains("\"home_secret\": false"), "{reply}");
    assert!(
        reply.contains("\"state_marker\": false"),
        "its real settings folder is not shown (H-1): {reply}"
    );
    let view = aegis.ai_chat(id).unwrap();
    let by = view
        .entries
        .iter()
        .find(|e| e.role == ChatRole::Agent && e.action.is_none())
        .unwrap();
    assert_eq!(by.author.as_deref(), Some("Claude Code"));

    // A second approval of the same card does nothing more.
    assert!(
        aegis
            .ai_action_decide(id, card.id, &card.digest, true)
            .await
            .is_err()
    );

    // Stop ends the agent and its access.
    let stopped = aegis.ai_agent_stop(id).unwrap();
    assert!(
        stopped
            .entries
            .iter()
            .any(|e| e.text == "Claude Code stopped."),
        "{:?}",
        stopped.entries
    );
    assert!(reads(aegis, &grant).await.is_err());
    assert_eq!(aegis.agent_shared(), Some(s.other.clone()));
    // Its sign-in changed inside; no sign-in changed inside Aegis is kept,
    // and the operator is told (reviews V-1, W-1).
    assert!(said(
        aegis,
        id,
        "does not keep a sign-in changed inside Aegis"
    ));
    let home = std::fs::canonicalize(s._dir.path()).unwrap().join("home");
    assert_eq!(
        std::fs::read_to_string(home.join(".claude/.credentials.json")).unwrap(),
        "{}"
    );
}

/// The project the token reads, by its name.
async fn reads(aegis: &Aegis, grant: &str) -> Result<String, String> {
    let agent = aegis.agent(Some(grant.to_owned()));
    let text = agent.project().await.map_err(|e| e.message)?;
    let name = agent.status().shared_project.unwrap();
    assert!(text.contains(&name), "{text}");
    Ok(name)
}

/// The token the running agent's `aegis-mcp` was given.
fn grant_of(s: &Setup, project: &ProjectId) -> String {
    let file = s
        .data()
        .join("agent-work")
        .join(project.as_str())
        .join("mcp.json");
    let servers: serde_json::Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    servers[0]["env"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == aegis_model::AGENT_GRANT_VARIABLE)
        .and_then(|v| v["value"].as_str())
        .unwrap()
        .to_owned()
}

impl Setup {
    fn data(&self) -> std::path::PathBuf {
        std::fs::canonicalize(self._dir.path())
            .unwrap()
            .join("home/.local/share/aegis")
    }

    /// One whole turn in `project`, its permission card approved.
    async fn turn(&self, project: &ProjectId) {
        let (aegis, id) = (self.aegis.clone(), project.clone());
        let sending = tokio::spawn(async move { aegis.ai_chat_send(&id, "hi".into(), None).await });
        let card = wait_for("a card", || pending_card(&self.aegis, project)).await;
        self.aegis
            .ai_action_decide(project, card.id, &card.digest, true)
            .await
            .unwrap();
        sending.await.unwrap().unwrap();
    }

    /// Sandboxes of this test that still run.
    fn sandboxes(&self) -> usize {
        let marker = self.data().to_string_lossy().into_owned();
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter(|e| {
                std::fs::read(e.path().join("cmdline"))
                    .is_ok_and(|c| String::from_utf8_lossy(&c).contains(&marker))
            })
            .count()
    }
}

/// T-1: agents running in two projects each read their own, and neither
/// changes what is shared with other agents.
#[tokio::test]
async fn agents_in_two_projects_do_not_see_each_others() {
    let Some(s) = setup().await else { return };
    let a = &s.aegis;
    a.agent_share(None).unwrap();
    s.turn(&s.id).await;
    s.turn(&s.other).await;
    let (first, second) = (grant_of(&s, &s.id), grant_of(&s, &s.other));
    assert_ne!(first, second);
    assert_eq!(reads(a, &first).await.as_deref(), Ok("Hosted"));
    assert_eq!(reads(a, &second).await.as_deref(), Ok("Other"));
    // Starting them shared nothing with outside agents.
    assert!(a.agent(None).project().await.is_err());
    assert!(a.agent(Some("made-up".into())).project().await.is_err());
    a.ai_agent_stop(&s.id).unwrap();
    assert!(reads(a, &first).await.is_err());
    assert_eq!(reads(a, &second).await.as_deref(), Ok("Other"));
    a.ai_agent_stop(&s.other).unwrap();
    assert_eq!(a.agent_shared(), None);
}

/// T-15: an agent sends what it reads to its provider, so it starts only in a
/// project that allows cloud models, and ends when that is taken back.
#[tokio::test]
async fn an_agent_waits_for_the_project_to_allow_cloud_models() {
    let Some(s) = setup().await else { return };
    let a = &s.aegis;
    let id = a.create_project("Quiet").unwrap().id;
    // Started, it would wait for a card.
    let asked = a.ai_chat_send(&id, "hello".into(), None);
    let view = tokio::time::timeout(Duration::from_secs(10), asked)
        .await
        .expect("the agent was started")
        .unwrap();
    assert!(view.agent.is_none() && !view.busy);
    let last = view.entries.last().unwrap();
    assert_eq!(last.role, ChatRole::Notice);
    assert!(
        last.text
            .contains("Claude Code sends what it reads from this project to its provider")
            && last.text.contains("turn on Allow cloud models"),
        "{}",
        last.text
    );
    assert!(!s.data().join("agent-state").join(id.as_str()).exists());

    a.ai_set_cloud_allowed(&id, true).unwrap();
    s.turn(&id).await;
    assert!(a.ai_chat(&id).unwrap().agent.is_some());
    let grant = grant_of(&s, &id);
    assert_eq!(reads(a, &grant).await.as_deref(), Ok("Quiet"));
    let view = a.ai_set_cloud_allowed(&id, false).unwrap();
    assert!(view.agent.is_none() && !view.cloud_allowed);
    assert!(reads(a, &grant).await.is_err());
}

/// T-16: an agent that leaves the asking mode while it is talking is put back
/// at once, not ended after a minute of silence.
#[tokio::test]
async fn an_agent_that_changes_mode_while_talking_is_put_back() {
    let Some(s) = setup().await else { return };
    let (a, id) = (&s.aegis, &s.id);
    let work = s.data().join("agent-work").join(id.as_str());
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("modes"), "").unwrap();
    tokio::time::timeout(Duration::from_secs(30), send(&s, "change mode"))
        .await
        .expect("the turn ends without waiting for the mode")
        .unwrap()
        .unwrap();
    wait_for("the mode", || {
        said(a, id, "Aegis switched it back to asking first").then_some(())
    })
    .await;
    assert!(a.ai_chat(id).unwrap().agent.is_some(), "it still runs");
    wait_for("all it said", || {
        (agent_text(a, id).matches('.').count() >= 2000).then_some(())
    })
    .await;
}

/// T-9: an archived project's agent ends and it is no longer shared; a
/// deleted one leaves no agent folder behind.
#[tokio::test]
async fn archiving_ends_the_agent_and_deleting_removes_its_folders() {
    let Some(s) = setup().await else { return };
    let a = &s.aegis;
    s.turn(&s.id).await;
    a.agent_share(Some(s.id.clone())).unwrap();
    assert!(s.sandboxes() > 0);
    let work = s.data().join("agent-work").join(s.id.as_str());
    std::fs::write(work.join("notes.txt"), "what the agent wrote").unwrap();

    a.set_archived(&s.id, true).unwrap();
    wait_for("the sandbox's end", || (s.sandboxes() == 0).then_some(())).await;
    assert_eq!(a.agent_shared(), None);
    assert!(
        work.join("notes.txt").exists(),
        "an archived project is kept"
    );

    a.delete_project(&s.id, "Hosted").unwrap();
    assert!(!work.exists());
    assert!(!s.data().join("agent-state").join(s.id.as_str()).exists());
}

#[tokio::test]
async fn the_card_shows_the_whole_tool_input_and_refuses_one_too_large_to_show() {
    let Some(s) = setup().await else { return };
    let (aegis, id) = (&s.aegis, &s.id);
    // Over 4,000 characters: the old card cut it off (review L-1).
    let sending = send(&s, "long input");
    let card = wait_for("a card", || pending_card(aegis, id)).await;
    assert!(card.detail.len() > 8_000, "{}", card.detail.len());
    assert!(
        card.detail.contains("END-OF-INPUT"),
        "the end of the input is shown"
    );
    aegis
        .ai_action_decide(id, card.id, &card.digest, false)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), sending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Too large to show whole: refused, with no card to approve.
    let sending = send(&s, "huge input");
    tokio::time::timeout(Duration::from_secs(30), sending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    wait_for("the refusal", || {
        said(aegis, id, "too large to show whole").then_some(())
    })
    .await;
    assert!(pending_card(aegis, id).is_none());
    wait_for("the agent's answer", || {
        agent_text(aegis, id)
            .ends_with("permission:no")
            .then_some(())
    })
    .await;
    aegis.ai_agent_stop(id).unwrap();
}

#[tokio::test]
async fn an_agent_that_ends_on_its_own_loses_its_access() {
    let Some(s) = setup().await else { return };
    let (aegis, id) = (&s.aegis, &s.id);
    let sending = send(&s, "hello, then exit");
    let card = wait_for("a card", || pending_card(aegis, id)).await;
    let grant = grant_of(&s, id);
    assert!(reads(aegis, &grant).await.is_ok());
    aegis
        .ai_action_decide(id, card.id, &card.digest, true)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), sending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // The agent exits after its turn: its access ends without a Stop (I-1).
    wait_for("the end", || {
        said(aegis, id, "Claude Code ended on its own.").then_some(())
    })
    .await;
    assert!(reads(aegis, &grant).await.is_err());
    assert_eq!(aegis.agent_shared(), Some(s.other.clone()));
    let state = s.aegis.ai_settings().unwrap();
    assert!(state.agents.iter().any(|a| a.key == "claude-code"));
}

/// The sandbox check really runs: on a machine where the sandbox works,
/// every step passes, and it changes nothing it was not given.
#[tokio::test]
async fn the_sandbox_check_runs_every_step() {
    let Some(s) = setup().await else { return };
    let steps = s.aegis.ai_agent_sandbox_check().await.unwrap();
    let labels: Vec<&str> = steps.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(
        labels,
        [
            "bubblewrap is installed",
            "pasta is installed",
            "A sandbox starts",
            "The sandbox gets its own network"
        ]
    );
    for step in &steps {
        assert_eq!(
            step.state,
            aegis_model::SandboxStepState::Passed,
            "{step:?}"
        );
        assert!(step.fix.is_none());
    }
    // Two checks at once run one after the other and both pass (review C-1).
    let (a, b) = tokio::join!(
        s.aegis.ai_agent_sandbox_check(),
        s.aegis.ai_agent_sandbox_check()
    );
    for steps in [a.unwrap(), b.unwrap()] {
        assert!(
            steps
                .iter()
                .all(|s| s.state == aegis_model::SandboxStepState::Passed),
            "{steps:?}"
        );
    }
}
