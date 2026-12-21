// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! ACP v1 conformance, client side.
//!
//! Two kinds of agent. Recorded ones replay what a real agent answered to the
//! same handshake (`tests/transcripts/*.jsonl`, made with
//! `scripts/record-acp.sh`, not signed in): Gemini CLI 0.74.1 and Claude's ACP
//! adapter 0.118.1. agy could not be installed where these were recorded; its
//! transcript is to be added the same way. Scripted ones follow the shapes in
//! the published ACP v1 specification for what an unsigned agent never
//! reaches: a turn's updates, permission requests and cancelling.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{collections::VecDeque, path::PathBuf, sync::Mutex};

use aegis_agenthost::{Event, McpServer, Options, StartError, Update};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};

fn options() -> Options {
    Options {
        cwd: PathBuf::from("/home/op/.local/share/aegis/agent-work/p1"),
        mcp: Some(McpServer {
            name: "aegis".into(),
            command: PathBuf::from("/usr/bin/aegis-mcp"),
            env: vec![("XDG_RUNTIME_DIR".into(), "/run/user/1000".into())],
        }),
        client_version: "0.12.0".into(),
    }
}

/// A scripted agent: for each request it receives, the matching closure
/// returns lines to send back. It records everything the client sent.
struct Agent {
    sent_by_client: tokio::sync::mpsc::UnboundedReceiver<Value>,
    to_client: tokio::sync::mpsc::UnboundedSender<String>,
}

fn agent(
    script: impl Fn(&Value) -> Vec<Value> + Send + 'static,
) -> (
    Agent,
    tokio::io::ReadHalf<tokio::io::DuplexStream>,
    tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    let (client, theirs) = duplex(1 << 20);
    let (client_r, client_w) = tokio::io::split(client);
    let (their_r, mut their_w) = tokio::io::split(theirs);
    let (seen_tx, seen_rx) = tokio::sync::mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let auto = out_tx.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(their_r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let message: Value = serde_json::from_str(&line).unwrap();
            for reply in script(&message) {
                auto.send(reply.to_string()).unwrap();
            }
            let _ = seen_tx.send(message);
        }
    });
    tokio::spawn(async move {
        while let Some(line) = out_rx.recv().await {
            if their_w
                .write_all(format!("{line}\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
        }
    });
    (
        Agent {
            sent_by_client: seen_rx,
            to_client: out_tx,
        },
        client_r,
        client_w,
    )
}

fn standard(message: &Value) -> Vec<Value> {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    match message.get("method").and_then(Value::as_str) {
        Some("initialize") => vec![json!({"jsonrpc": "2.0", "id": id, "result": {
            "protocolVersion": 1,
            "agentCapabilities": {"loadSession": true, "promptCapabilities": {"image": true}, "somethingNew": {"x": 1}},
            "authMethods": [{"id": "login", "name": "Log in", "description": "Sign in with the agent"}]
        }})],
        Some("session/new") => {
            vec![json!({"jsonrpc": "2.0", "id": id, "result": {"sessionId": "sess_abc123"}})]
        }
        _ => vec![],
    }
}

/// A transcript's lines, in order.
fn transcript(text: &str) -> VecDeque<Value> {
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Replays a recorded agent. Each message the client sends must be the next
/// one the recording sent, by method; the agent's recorded lines up to the
/// next request are sent back, answers under the client's own request id.
fn replay(text: &str) -> impl Fn(&Value) -> Vec<Value> + Send + 'static {
    let lines = Mutex::new(transcript(text));
    move |sent: &Value| {
        let mut lines = lines.lock().unwrap();
        let Some(Value::Object(next)) = lines.pop_front() else {
            panic!("the client sent more than the recording: {sent}");
        };
        let recorded = &next["to_agent"];
        assert_eq!(sent["method"], recorded["method"], "{sent}");
        if let Some(mode) = recorded["params"].get("modeId") {
            assert_eq!(&sent["params"]["modeId"], mode);
        }
        let mut replies = Vec::new();
        while lines.front().is_some_and(|l| l.get("from_agent").is_some()) {
            let mut reply = lines.pop_front().unwrap()["from_agent"].clone();
            if reply.get("method").is_none() {
                reply["id"] = sent["id"].clone();
            }
            replies.push(reply);
        }
        replies
    }
}

#[test]
fn every_agent_called_verified_has_a_recording() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/transcripts");
    for known in aegis_agenthost::CATALOGUE {
        if let Some(t) = known.transcript {
            assert!(
                std::path::Path::new(&format!("{dir}/{t}.jsonl")).is_file(),
                "{}",
                known.name
            );
        }
    }
}

#[tokio::test]
async fn recorded_gemini_cli_needs_signing_in() {
    let (_agent, r, w) = agent(replay(include_str!("transcripts/gemini-cli.jsonl")));
    let refused = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap_err();
    assert_eq!(refused, StartError::SignIn);
}

#[tokio::test]
async fn recorded_claude_adapter_is_moved_out_of_its_deciding_mode() {
    // It starts in "auto", where it decides on its own tool use; Aegis moves it
    // to "default", where it asks, before the session is used.
    let recorded = include_str!("transcripts/claude-agent-acp.jsonl");
    assert!(recorded.contains("\"currentModeId\": \"auto\""));
    let (mut agent, r, w) = agent(replay(recorded));
    let (session, _events) = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap();
    let mut methods = Vec::new();
    for _ in 0..3 {
        methods.push(agent.sent_by_client.recv().await.unwrap()["method"].clone());
    }
    assert_eq!(methods, ["initialize", "session/new", "session/set_mode"]);
    assert!(!session.id().is_empty());
}

#[tokio::test]
async fn an_agent_that_cannot_be_made_to_ask_is_not_started() {
    let (_agent, r, w) = agent(|m| {
        let id = m["id"].clone();
        match m["method"].as_str() {
            Some("initialize") => vec![
                json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": 1, "agentCapabilities": {}}}),
            ],
            Some("session/new") => vec![
                json!({"jsonrpc": "2.0", "id": id, "result": {"sessionId": "s",
                "modes": {"currentModeId": "yolo", "availableModes": [{"id": "yolo", "name": "Yolo"}]}}}),
            ],
            _ => vec![],
        }
    });
    let refused = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap_err();
    assert_eq!(refused, StartError::Mode("yolo".into()));
}

#[tokio::test]
async fn a_mode_change_by_the_agent_is_reported() {
    let update = json!({"sessionId": "s", "update": {"sessionUpdate": "current_mode_update", "currentModeId": "bypassPermissions"}});
    assert_eq!(
        aegis_agenthost::parse_update(&update, "s"),
        Some(Update::Mode("bypassPermissions".into()))
    );
    assert!(!aegis_agenthost::asks("bypassPermissions") && aegis_agenthost::asks("default"));
}

#[test]
fn a_mode_change_reported_as_a_session_option_is_reported() {
    // As the Claude adapter reports it after a change (review M-3).
    let recorded = include_str!("transcripts/claude-agent-acp.jsonl");
    let update = transcript(recorded)
        .into_iter()
        .find_map(|l| {
            let p = l["from_agent"]["params"].clone();
            (p["update"]["sessionUpdate"] == "config_option_update").then_some(p)
        })
        .unwrap();
    assert_eq!(
        aegis_agenthost::parse_update(&update, update["sessionId"].as_str().unwrap()),
        Some(Update::Mode("default".into()))
    );
    let mut left = update.clone();
    left["update"]["configOptions"][0]["currentValue"] = json!("auto");
    assert_eq!(
        aegis_agenthost::parse_update(&left, update["sessionId"].as_str().unwrap()),
        Some(Update::Mode("auto".into()))
    );
    // An option in another category is not a mode.
    let model = json!({"sessionId": "s", "update": {"sessionUpdate": "config_option_update",
        "configOptions": [{"id": "model", "category": "model", "type": "select", "currentValue": "x", "options": []}]}});
    assert_eq!(aegis_agenthost::parse_update(&model, "s"), None);
}

fn option_agent(
    current: &'static str,
    values: &'static [&'static str],
) -> impl Fn(&Value) -> Vec<Value> + Send + 'static {
    move |m: &Value| {
        let id = m["id"].clone();
        match m["method"].as_str() {
            Some("initialize") => vec![
                json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": 1, "agentCapabilities": {}}}),
            ],
            Some("session/new") => vec![
                json!({"jsonrpc": "2.0", "id": id, "result": {"sessionId": "s",
                "configOptions": [{"id": "approval", "name": "Approval", "category": "mode", "type": "select",
                    "currentValue": current,
                    "options": values.iter().map(|v| json!({"value": v, "name": v})).collect::<Vec<_>>()}]}}),
            ],
            Some("session/set_config_option") => {
                vec![json!({"jsonrpc": "2.0", "id": id, "result": {"configOptions": []}})]
            }
            _ => vec![],
        }
    }
}

#[tokio::test]
async fn an_agent_whose_modes_are_a_session_option_is_moved_to_asking() {
    let (mut scripted, r, w) = agent(option_agent("full-access", &["full-access", "ask"]));
    let (session, _events) = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap();
    let mut sent = Vec::new();
    for _ in 0..3 {
        sent.push(scripted.sent_by_client.recv().await.unwrap());
    }
    assert_eq!(sent[2]["method"], "session/set_config_option");
    assert_eq!(sent[2]["params"]["configId"], "approval");
    assert_eq!(sent[2]["params"]["value"], "ask");
    assert!(session.has_modes());
    // And put back the same way.
    session.restore_asking().await.unwrap();
    let back = scripted.sent_by_client.recv().await.unwrap();
    assert_eq!(back["method"], "session/set_config_option");
    assert_eq!(back["params"]["value"], "ask");

    let (_agent, r, w) = agent(option_agent("full-access", &["full-access"]));
    let refused = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap_err();
    assert_eq!(refused, StartError::Mode("full-access".into()));
}

#[tokio::test]
async fn an_agent_without_modes_says_so() {
    let (_agent, r, w) = agent(standard);
    let (session, _events) = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap();
    assert!(!session.has_modes());
}

#[tokio::test]
async fn initialize_offers_no_file_system_or_terminal_and_session_new_names_the_bridge() {
    let (mut agent, r, w) = agent(standard);
    let (session, _events) = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap();
    assert_eq!(session.id(), "sess_abc123");
    let init = agent.sent_by_client.recv().await.unwrap();
    assert_eq!(init["method"], "initialize");
    assert_eq!(init["params"]["protocolVersion"], 1);
    assert_eq!(
        init["params"]["clientCapabilities"]["fs"]["readTextFile"],
        false
    );
    assert_eq!(
        init["params"]["clientCapabilities"]["fs"]["writeTextFile"],
        false
    );
    assert_eq!(init["params"]["clientCapabilities"]["terminal"], false);
    let new = agent.sent_by_client.recv().await.unwrap();
    assert_eq!(new["method"], "session/new");
    assert_eq!(
        new["params"]["cwd"],
        "/home/op/.local/share/aegis/agent-work/p1"
    );
    let mcp = &new["params"]["mcpServers"][0];
    assert_eq!(mcp["name"], "aegis");
    assert_eq!(mcp["command"], "/usr/bin/aegis-mcp");
    assert_eq!(mcp["args"], json!([]));
    assert_eq!(
        mcp["env"],
        json!([{"name": "XDG_RUNTIME_DIR", "value": "/run/user/1000"}])
    );
}

#[tokio::test]
async fn another_protocol_version_is_refused() {
    let (_agent, r, w) = agent(|m| {
        let id = m["id"].clone();
        vec![
            json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": 2, "agentCapabilities": {}}}),
        ]
    });
    let refused = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap_err();
    assert_eq!(refused, StartError::Version("2".into()));
}

#[tokio::test]
async fn auth_required_means_sign_in() {
    let (_agent, r, w) = agent(|m| {
        let id = m["id"].clone();
        match m["method"].as_str() {
            Some("initialize") => vec![
                json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": 1, "agentCapabilities": {}, "authMethods": []}}),
            ],
            _ => vec![
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "Authentication required"}}),
            ],
        }
    });
    let refused = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap_err();
    assert_eq!(refused, StartError::SignIn);
}

#[tokio::test]
async fn a_turn_streams_updates_ignores_unknown_kinds_and_waits_for_permission() {
    let (mut agent, r, w) = agent(standard);
    let (session, mut events) = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap();
    let _ = agent.sent_by_client.recv().await;
    let _ = agent.sent_by_client.recv().await;
    let to_client = agent.to_client.clone();
    let turn = tokio::spawn(async move {
        session
            .prompt("look at the login")
            .await
            .map(|r| (r, session))
    });
    let prompt = agent.sent_by_client.recv().await.unwrap();
    assert_eq!(prompt["method"], "session/prompt");
    assert_eq!(prompt["params"]["sessionId"], "sess_abc123");
    assert_eq!(
        prompt["params"]["prompt"],
        json!([{"type": "text", "text": "look at the login"}])
    );
    let update = |u: Value| {
        json!({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "sess_abc123", "update": u}}).to_string()
    };
    for line in [
        update(json!({"sessionUpdate": "plan", "entries": [{"content": "Read history", "priority": "high", "status": "pending"}]})),
        update(json!({"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "thinking"}})),
        update(json!({"sessionUpdate": "tool_call", "toolCallId": "call_1", "title": "aegis_search_history", "kind": "fetch", "status": "pending"})),
        update(json!({"sessionUpdate": "tool_call_update", "toolCallId": "call_1", "status": "completed"})),
        update(json!({"sessionUpdate": "available_commands_update", "availableCommands": []})),
        update(json!({"sessionUpdate": "a_kind_from_the_future", "x": 1})),
        json!({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "someone_else", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "not ours"}}}}).to_string(),
        update(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "The login form "}})),
        update(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "image", "data": "", "mimeType": "image/png"}})),
        update(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "posts to /login."}})),
        json!({"jsonrpc": "2.0", "id": 77, "method": "fs/read_text_file", "params": {"sessionId": "sess_abc123", "path": "/etc/passwd"}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 78, "method": "terminal/create", "params": {"sessionId": "sess_abc123", "command": "id"}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 79, "method": "session/request_permission", "params": {"sessionId": "sess_abc123",
            "toolCall": {"toolCallId": "call_2", "title": "Write notes.md", "kind": "edit", "rawInput": {"path": "notes.md"}},
            "options": [
                {"optionId": "allow-once", "name": "Allow", "kind": "allow_once"},
                {"optionId": "allow-always", "name": "Always allow", "kind": "allow_always"},
                {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}
            ]}}).to_string(),
    ] {
        to_client.send(line).unwrap();
    }
    let mut updates = Vec::new();
    let permission = loop {
        match events.recv().await.unwrap() {
            Event::Update(u) => updates.push(u),
            Event::Permission(p) => break p,
        }
    };
    assert_eq!(
        updates,
        vec![
            Update::Plan(vec!["Read history".into()]),
            Update::Thought("thinking".into()),
            Update::ToolCall {
                id: "call_1".into(),
                title: "aegis_search_history".into(),
                status: Some("pending".into())
            },
            Update::ToolUpdate {
                id: "call_1".into(),
                title: None,
                status: Some("completed".into())
            },
            Update::Text("The login form ".into()),
            Update::Text("posts to /login.".into()),
        ]
    );
    // fs and terminal requests were refused, not served.
    let mut refused = Vec::new();
    while refused.len() < 2 {
        let m = agent.sent_by_client.recv().await.unwrap();
        if m["error"]["code"] == -32601 {
            refused.push(m["id"].as_i64().unwrap());
        }
    }
    refused.sort_unstable();
    assert_eq!(refused, [77, 78]);
    assert_eq!(permission.title, "Write notes.md");
    assert_eq!(permission.kind.as_deref(), Some("edit"));
    assert_eq!(permission.options.len(), 3);
    permission.reply.send(Some("allow-once".into())).unwrap();
    let answer = agent.sent_by_client.recv().await.unwrap();
    assert_eq!(answer["id"], 79);
    assert_eq!(
        answer["result"],
        json!({"outcome": {"outcome": "selected", "optionId": "allow-once"}})
    );
    to_client
        .send(
            json!({"jsonrpc": "2.0", "id": prompt["id"], "result": {"stopReason": "end_turn"}})
                .to_string(),
        )
        .unwrap();
    let (reason, session) = turn.await.unwrap().unwrap();
    assert_eq!(reason, "end_turn");
    session.cancel().await.unwrap();
    let cancel = agent.sent_by_client.recv().await.unwrap();
    assert_eq!(
        cancel,
        json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": "sess_abc123"}})
    );
}

#[tokio::test]
async fn an_unanswered_permission_is_cancelled_when_its_card_goes_away() {
    let (mut agent, r, w) = agent(standard);
    let (_session, mut events) = aegis_agenthost::Session::connect(r, w, &options())
        .await
        .unwrap();
    let _ = agent.sent_by_client.recv().await;
    let _ = agent.sent_by_client.recv().await;
    agent.to_client.send(json!({"jsonrpc": "2.0", "id": "p-1", "method": "session/request_permission", "params": {"sessionId": "sess_abc123",
        "toolCall": {"toolCallId": "c", "title": "Run rm"}, "options": [{"optionId": "ok", "name": "Allow", "kind": "allow_once"}]}}).to_string()).unwrap();
    let Some(Event::Permission(p)) = events.recv().await else {
        panic!("no permission")
    };
    drop(p.reply);
    let answer = agent.sent_by_client.recv().await.unwrap();
    assert_eq!(answer["id"], "p-1");
    assert_eq!(
        answer["result"],
        json!({"outcome": {"outcome": "cancelled"}})
    );
}
