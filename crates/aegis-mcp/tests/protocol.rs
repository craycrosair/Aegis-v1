// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Drives the real `aegis-mcp` binary over stdio with hand-written JSON-RPC, for
//! both supported protocol revisions (acceptance criteria AC-04, AC-05).

// Test code: a failed assumption should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use aegis_ipc::{Request, Response, SOCKET_NAME, read_frame, write_frame};
use aegis_model::{AGENT_GRANT_VARIABLE, AgentStatus};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    net::UnixListener,
    process::{Child, ChildStdin, ChildStdout, Command},
};

const STABLE: &str = "2025-11-25";
const STATELESS: &str = "2026-07-28";

struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: Lines<BufReader<ChildStdout>>,
    version: &'static str,
    next_id: u64,
}

impl Client {
    // Runs the bridge under test, the only program a test may start.
    #[allow(clippy::disallowed_methods)]
    async fn start(runtime_dir: &Path, version: &'static str) -> Self {
        Self::start_as(runtime_dir, version, None).await
    }

    /// As [`Client::start`], with the token of an agent Aegis hosts.
    #[allow(clippy::disallowed_methods)]
    async fn start_as(runtime_dir: &Path, version: &'static str, grant: Option<&str>) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aegis-mcp"))
            .env_clear()
            .env("XDG_RUNTIME_DIR", runtime_dir)
            .envs(grant.map(|g| (AGENT_GRANT_VARIABLE, g)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut client = Self {
            child,
            stdin,
            stdout,
            version,
            next_id: 0,
        };
        if version == STABLE {
            let reply = client
                .request(
                    "initialize",
                    json!({
                        "protocolVersion": STABLE,
                        "capabilities": {},
                        "clientInfo": { "name": "test", "version": "0" }
                    }),
                )
                .await;
            assert_eq!(reply["result"]["protocolVersion"], STABLE, "{reply}");
            client
                .send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .await;
        } else {
            let reply = client.request("server/discover", json!({})).await;
            let versions = reply["result"]["supportedVersions"].clone();
            assert_eq!(versions, json!([STABLE, STATELESS]), "{reply}");
        }
        client
    }

    async fn send(&mut self, message: &Value) {
        let line = format!("{message}\n");
        self.stdin.write_all(line.as_bytes()).await.unwrap();
        self.stdin.flush().await.unwrap();
    }

    async fn request(&mut self, method: &str, mut params: Value) -> Value {
        self.next_id += 1;
        if self.version == STATELESS {
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": STATELESS,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "0" }
            });
        }
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        let line = tokio::time::timeout(Duration::from_secs(10), self.stdout.next_line())
            .await
            .expect("no reply within 10 s")
            .unwrap()
            .expect("bridge closed stdout");
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], id, "{reply}");
        reply
    }

    async fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
            .await
    }

    async fn stop(mut self) {
        drop(self.stdin);
        let status = tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .expect("bridge did not exit when stdin closed")
            .unwrap();
        assert!(status.success());
    }
}

/// A stand-in for the app: answers status requests on the real socket path.
fn fake_app(runtime_dir: &Path) -> tokio::task::JoinHandle<()> {
    let dir = runtime_dir.join("aegis");
    std::fs::create_dir_all(&dir).unwrap();
    let listener = UnixListener::bind(dir.join(SOCKET_NAME)).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            // A caller that sends nothing and leaves is not the end of the app.
            let Ok(request) = read_frame::<_, Request>(&mut stream).await else {
                continue;
            };
            let reply = match request {
                Request::Status { .. } => Response::Status {
                    status: AgentStatus {
                        app_version: "9.9.9-test".to_owned(),
                        contract_version: 0,
                        shared_project: None,
                    },
                },
                other => Response::Text {
                    text: format!("seen: {other:?}"),
                },
            };
            write_frame(&mut stream, &reply).await.unwrap();
        }
    })
}

fn error_code(reply: &Value) -> String {
    assert_eq!(reply["result"]["isError"], true, "{reply}");
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str::<Value>(text).unwrap()["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn lists_the_shared_project_tools_in_both_revisions() {
    let runtime = tempfile::tempdir().unwrap();
    for version in [STABLE, STATELESS] {
        let mut client = Client::start(runtime.path(), version).await;
        let reply = client.request("tools/list", json!({})).await;
        let tools = reply["result"]["tools"].as_array().unwrap();
        let names: Vec<_> = tools.iter().map(|t| t["name"].clone()).collect();
        assert_eq!(
            names,
            [
                json!("aegis_status"),
                json!("aegis_project"),
                json!("aegis_search_history"),
                json!("aegis_get_exchange"),
                json!("aegis_check_scope"),
                json!("aegis_propose_request"),
                json!("aegis_action_status"),
            ],
            "{version}: {reply}"
        );
        for tool in tools {
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            // Only the proposal is not read-only, and it sends nothing.
            let read_only = tool["name"] != "aegis_propose_request";
            assert_eq!(tool["annotations"]["readOnlyHint"], read_only, "{tool}");
            assert_eq!(tool["annotations"]["destructiveHint"], false, "{tool}");
        }
        assert!(reply["result"]["nextCursor"].is_null());
        if version == STATELESS {
            assert_eq!(reply["result"]["resultType"], "complete", "{reply}");
            assert_eq!(reply["result"]["cacheScope"], "private", "{reply}");
            assert_eq!(reply["result"]["ttlMs"], 0, "{reply}");
        }
        client.stop().await;
    }
}

#[tokio::test]
async fn offers_no_resources_or_prompts() {
    let runtime = tempfile::tempdir().unwrap();
    let mut client = Client::start(runtime.path(), STABLE).await;
    for method in ["resources/list", "prompts/list"] {
        let reply = client.request(method, json!({})).await;
        let empty = |key: &str| {
            reply["result"][key]
                .as_array()
                .is_none_or(|items| items.is_empty())
        };
        assert!(
            reply["error"].is_object() || (empty("resources") && empty("prompts")),
            "{reply}"
        );
    }
    client.stop().await;
}

#[tokio::test]
async fn app_closed_reports_app_not_running_within_two_seconds() {
    let runtime = tempfile::tempdir().unwrap();
    for version in [STABLE, STATELESS] {
        let mut client = Client::start(runtime.path(), version).await;
        let started = Instant::now();
        let reply = client.call("aegis_status", json!({})).await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(error_code(&reply), "app_not_running");
        client.stop().await;
    }
}

#[tokio::test]
async fn silent_app_times_out_as_not_running() {
    let runtime = tempfile::tempdir().unwrap();
    let dir = runtime.path().join("aegis");
    std::fs::create_dir_all(&dir).unwrap();
    // Bound but never accepting or answering.
    let _listener = UnixListener::bind(dir.join(SOCKET_NAME)).unwrap();
    let mut client = Client::start(runtime.path(), STABLE).await;
    let started = Instant::now();
    let reply = client.call("aegis_status", json!({})).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(error_code(&reply), "app_not_running");
    client.stop().await;
}

#[tokio::test]
async fn app_hanging_up_is_not_an_internal_error() {
    let runtime = tempfile::tempdir().unwrap();
    let dir = runtime.path().join("aegis");
    std::fs::create_dir_all(&dir).unwrap();
    let listener = UnixListener::bind(dir.join(SOCKET_NAME)).unwrap();
    let app = tokio::spawn(async move {
        loop {
            drop(listener.accept().await.unwrap());
        }
    });
    let mut client = Client::start(runtime.path(), STABLE).await;
    let reply = client.call("aegis_status", json!({})).await;
    assert_eq!(error_code(&reply), "app_not_running");
    client.stop().await;
    app.abort();
}

#[tokio::test]
async fn app_open_returns_exactly_the_status_fields() {
    let runtime = tempfile::tempdir().unwrap();
    let app = fake_app(runtime.path());
    for version in [STABLE, STATELESS] {
        let mut client = Client::start(runtime.path(), version).await;
        let reply = client.call("aegis_status", json!({})).await;
        assert_ne!(reply["result"]["isError"], true, "{reply}");
        assert_eq!(
            reply["result"]["structuredContent"],
            json!({
                "app_version": "9.9.9-test",
                "contract_version": 0,
                "shared_project": null
            })
        );
        client.stop().await;
    }
    app.abort();
}

/// An agent Aegis hosts sends its token with every request, the status
/// included (T-1); one started elsewhere has none.
#[tokio::test]
async fn a_hosted_agents_requests_carry_its_grant() {
    let runtime = tempfile::tempdir().unwrap();
    let app = fake_app(runtime.path());
    for name in ["aegis_status", "aegis_project"] {
        let mut hosted = Client::start_as(runtime.path(), STABLE, Some("t0ken")).await;
        let reply = hosted.call(name, json!({})).await.to_string();
        // The stand-in app answers text to a grant; the token is not printed.
        assert!(
            (reply.contains("Granted") && reply.contains("Grant(..)")) || name == "aegis_status",
            "{reply}"
        );
        assert!(!reply.contains("t0ken"), "{reply}");
        assert!(!reply.contains("9.9.9-test"), "status without its grant");
        hosted.stop().await;
    }
    let mut outside = Client::start(runtime.path(), STABLE).await;
    let reply = outside.call("aegis_project", json!({})).await.to_string();
    assert!(!reply.contains("Granted"), "{reply}");
    outside.stop().await;
    app.abort();
}

#[tokio::test]
async fn refuses_arguments_and_unknown_tools() {
    let runtime = tempfile::tempdir().unwrap();
    let app = fake_app(runtime.path());
    let mut client = Client::start(runtime.path(), STABLE).await;
    let reply = client.call("aegis_status", json!({"path": "/etc"})).await;
    assert_eq!(error_code(&reply), "invalid_input");
    for name in ["aegis_approve", "aegis_request_execution", "shell"] {
        let reply = client.call(name, json!({})).await;
        assert!(reply["error"].is_object(), "{name}: {reply}");
    }
    let reply = client
        .call("aegis_search_history", json!({"approve": true}))
        .await;
    assert_eq!(error_code(&reply), "invalid_input");
    let reply = client.call("aegis_get_exchange", json!({"id": "x"})).await;
    assert_eq!(error_code(&reply), "invalid_input");
    // One too long for the channel is refused with the limit (T-20).
    let reply = client
        .call(
            "aegis_propose_request",
            json!({"target": "https://a.test", "request": "x".repeat(70 * 1024)}),
        )
        .await;
    assert_eq!(error_code(&reply), "limit_exceeded");
    assert!(reply.to_string().contains("at most 64 KiB"), "{reply}");
    // A proposal travels to the app as a proposal and nothing else.
    let reply = client
        .call(
            "aegis_propose_request",
            json!({"target": "https://app.test", "request": "GET / HTTP/1.1\r\nHost: app.test\r\n\r\n"}),
        )
        .await;
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("seen: ProposeRequest"), "{reply}");
    client.stop().await;
    app.abort();
}
