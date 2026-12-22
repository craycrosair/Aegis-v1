// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! One Agent Client Protocol session, version 1, from the client's side.
//!
//! Aegis advertises no file system and no terminal: the agent cannot ask
//! Aegis to read or write files or run commands. It reaches Aegis only through
//! the MCP server given in `session/new` (`aegis-mcp`). Every permission
//! request becomes an [`Event::Permission`] the engine turns into an approval
//! card; until the operator answers, the agent waits. Unknown update kinds are
//! ignored and unknown requests answered "method not found".
//!
//! An agent that has session modes, as `modes` or as a session option in the
//! `mode` category, is put in one where it asks before using its own tools
//! ([`ASKING_MODES`]), and put back if it leaves it, whichever way it reports
//! the change. Claude's ACP adapter, for one, starts in a mode that decides on
//! its own (recorded in `tests/transcripts/claude-agent-acp.jsonl`). An agent
//! that cannot be made to ask is not started. An agent with no modes at all
//! is started, and [`Session::has_modes`] says so for the panel: what it does
//! inside its sandbox is contained there, and whatever touches Aegis goes
//! through `aegis-mcp` and its approvals.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
};

use crate::{
    rpc::{Incoming, Rpc, RpcError},
    sandbox::{Launch, SandboxError},
};

/// The only protocol version Aegis speaks.
pub const PROTOCOL_VERSION: u64 = 1;
/// ACP's error code for "sign in first".
pub const AUTH_REQUIRED: i64 = -32000;
const METHOD_NOT_FOUND: i64 = -32601;
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// Session modes in which an agent asks before it uses one of its own tools
/// (or, in `plan`, uses none that change anything). The first three are
/// preferred in this order when Aegis picks one.
pub const ASKING_MODES: &[&str] = &["default", "ask", "manual", "plan"];

/// Whether an agent in this session mode asks before acting.
#[must_use]
pub fn asks(mode: &str) -> bool {
    ASKING_MODES.contains(&mode)
}

/// Something the agent reported during a turn.
#[derive(Debug, Clone, PartialEq)]
pub enum Update {
    /// Part of the agent's reply.
    Text(String),
    /// Part of the agent's reasoning, when it shares it.
    Thought(String),
    ToolCall {
        id: String,
        title: String,
        status: Option<String>,
    },
    ToolUpdate {
        id: String,
        title: Option<String>,
        status: Option<String>,
    },
    Plan(Vec<String>),
    /// The agent changed its session mode.
    Mode(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionOption {
    pub id: String,
    pub name: String,
    /// `allow_once`, `allow_always`, `reject_once` or `reject_always`.
    pub kind: String,
}

/// The agent asks before running one of its own tools.
#[derive(Debug)]
pub struct PermissionRequest {
    pub title: String,
    pub kind: Option<String>,
    pub raw_input: Option<Value>,
    pub options: Vec<PermissionOption>,
    /// The chosen option's id, or `None` for "cancelled".
    pub reply: oneshot::Sender<Option<String>>,
}

#[derive(Debug)]
pub enum Event {
    Update(Update),
    Permission(PermissionRequest),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    #[error("the agent is not signed in")]
    SignIn,
    #[error("the agent speaks protocol version {0}; Aegis speaks version 1")]
    Version(String),
    #[error("the agent did not start a session: {0}")]
    Protocol(String),
    #[error("the agent decides on its own tool use (mode {0}) and could not be set to ask first")]
    Mode(String),
}

/// The MCP server the agent is told to use: Aegis's bridge.
#[derive(Debug, Clone)]
pub struct McpServer {
    pub name: String,
    pub command: PathBuf,
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub cwd: PathBuf,
    pub mcp: Option<McpServer>,
    pub client_version: String,
}

pub struct Session {
    rpc: Arc<Rpc>,
    id: String,
    /// The mode Aegis put the agent in, when it has modes.
    asking: Option<Asking>,
    child: std::sync::Mutex<Option<tokio::process::Child>>,
    /// The sandbox's network helper and the session's private folder, ended
    /// and emptied with the agent.
    sandbox: std::sync::Mutex<Option<Cleanup>>,
}

/// What ending a sandboxed session tidies up.
struct Cleanup {
    pasta: Option<u32>,
    dir: PathBuf,
    sign_ins: Vec<crate::signin::SignIn>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn text_of(content: &Value) -> Option<String> {
    (content.get("type").and_then(Value::as_str) == Some("text"))
        .then(|| content.get("text").and_then(Value::as_str))
        .flatten()
        .map(str::to_owned)
}

/// A `session/update` notification as an [`Update`], or `None` for kinds
/// Aegis does not show (and for another session's updates).
#[must_use]
pub fn parse_update(params: &Value, session: &str) -> Option<Update> {
    if params.get("sessionId").and_then(Value::as_str) != Some(session) {
        return None;
    }
    let update = params.get("update")?;
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    match update.get("sessionUpdate").and_then(Value::as_str)? {
        "agent_message_chunk" => text_of(update.get("content")?).map(Update::Text),
        "agent_thought_chunk" => text_of(update.get("content")?).map(Update::Thought),
        "tool_call" => Some(Update::ToolCall {
            id: s(update, "toolCallId")?,
            title: s(update, "title").unwrap_or_else(|| "a tool".to_owned()),
            status: s(update, "status"),
        }),
        "tool_call_update" => Some(Update::ToolUpdate {
            id: s(update, "toolCallId")?,
            title: s(update, "title"),
            status: s(update, "status"),
        }),
        "plan" => Some(Update::Plan(
            update
                .get("entries")?
                .as_array()?
                .iter()
                .filter_map(|e| s(e, "content"))
                .collect(),
        )),
        "current_mode_update" => s(update, "currentModeId").map(Update::Mode),
        // A mode reported as a session option is a mode change too.
        "config_option_update" => {
            mode_option(update.get("configOptions")).map(|(_, current, _)| Update::Mode(current))
        }
        _ => None,
    }
}

/// Puts a new session in a mode where the agent asks before it acts. `None`
/// when the agent has no modes.
/// The mode Aegis keeps an agent in, and how it is set.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asking {
    /// `session/set_mode`.
    Mode(String),
    /// `session/set_config_option` on the option with this id.
    Option { id: String, value: String },
}

/// A session option in the `mode` category: (id, current value, values).
fn mode_option(options: Option<&Value>) -> Option<(String, String, Vec<String>)> {
    let option = options?.as_array()?.iter().find(|o| {
        o.get("category").and_then(Value::as_str) == Some("mode")
            && o.get("type").and_then(Value::as_str).unwrap_or("select") == "select"
    })?;
    let id = option.get("id")?.as_str()?.to_owned();
    let current = option
        .get("currentValue")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let values = option
        .get("options")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|v| Some(v.get("value")?.as_str()?.to_owned()))
                .collect()
        })
        .unwrap_or_default();
    Some((id, current, values))
}

async fn ensure_asking(
    rpc: &Rpc,
    session: &str,
    created: &Value,
) -> Result<Option<Asking>, StartError> {
    let shown = |m: &str| m.chars().take(40).collect::<String>();
    if let Some(modes) = created.get("modes").filter(|m| m.is_object()) {
        let current = modes
            .get("currentModeId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if asks(current) {
            return Ok(Some(Asking::Mode(current.to_owned())));
        }
        let available: Vec<&str> = modes
            .get("availableModes")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(|m| m.get("id")?.as_str()).collect())
            .unwrap_or_default();
        let target = ASKING_MODES[..3]
            .iter()
            .find(|want| available.contains(want))
            .ok_or_else(|| StartError::Mode(shown(current)))?;
        rpc.call(
            "session/set_mode",
            json!({"sessionId": session, "modeId": target}),
            Some(START_TIMEOUT),
        )
        .await
        .map_err(|_| StartError::Mode(shown(current)))?;
        return Ok(Some(Asking::Mode((*target).to_owned())));
    }
    let Some((id, current, values)) = mode_option(created.get("configOptions")) else {
        return Ok(None);
    };
    if asks(&current) {
        return Ok(Some(Asking::Option { id, value: current }));
    }
    let target = ASKING_MODES[..3]
        .iter()
        .find(|want| values.iter().any(|v| v == *want))
        .ok_or_else(|| StartError::Mode(shown(&current)))?;
    rpc.call(
        "session/set_config_option",
        json!({"sessionId": session, "configId": id, "value": target}),
        Some(START_TIMEOUT),
    )
    .await
    .map_err(|_| StartError::Mode(shown(&current)))?;
    Ok(Some(Asking::Option {
        id,
        value: (*target).to_owned(),
    }))
}

async fn dispatch(
    rpc: Arc<Rpc>,
    mut incoming: mpsc::Receiver<Incoming>,
    session: String,
    events: mpsc::Sender<Event>,
) {
    while let Some(message) = incoming.recv().await {
        match message {
            Incoming::Notification { method, params } if method == "session/update" => {
                if let Some(update) = parse_update(&params, &session)
                    && events.send(Event::Update(update)).await.is_err()
                {
                    return;
                }
            }
            Incoming::Notification { .. } => {}
            Incoming::Request { id, method, params } if method == "session/request_permission" => {
                if params.get("sessionId").and_then(Value::as_str) != Some(session.as_str()) {
                    let _ = rpc.respond(id, Err((-32602, "unknown session"))).await;
                    continue;
                }
                let tool = params.get("toolCall").cloned().unwrap_or(Value::Null);
                let options = params
                    .get("options")
                    .and_then(Value::as_array)
                    .map(|list| {
                        list.iter()
                            .filter_map(|o| {
                                Some(PermissionOption {
                                    id: o.get("optionId")?.as_str()?.to_owned(),
                                    name: o
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_owned(),
                                    kind: o
                                        .get("kind")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_owned(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let (reply, answer) = oneshot::channel();
                let request = PermissionRequest {
                    title: tool
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("a tool")
                        .to_owned(),
                    kind: tool.get("kind").and_then(Value::as_str).map(str::to_owned),
                    raw_input: tool.get("rawInput").cloned(),
                    options,
                    reply,
                };
                if events.send(Event::Permission(request)).await.is_err() {
                    let _ = rpc
                        .respond(id, Ok(json!({"outcome": {"outcome": "cancelled"}})))
                        .await;
                    return;
                }
                let rpc = rpc.clone();
                tokio::spawn(async move {
                    let outcome = match answer.await {
                        Ok(Some(option)) => {
                            json!({"outcome": {"outcome": "selected", "optionId": option}})
                        }
                        _ => json!({"outcome": {"outcome": "cancelled"}}),
                    };
                    let _ = rpc.respond(id, Ok(outcome)).await;
                });
            }
            // fs/*, terminal/* and anything else: not offered.
            Incoming::Request { id, .. } => {
                let _ = rpc
                    .respond(id, Err((METHOD_NOT_FOUND, "method not found")))
                    .await;
            }
        }
    }
}

impl Session {
    /// Starts the agent in its sandbox and opens a session.
    pub async fn start(
        launch: &Launch,
        options: &Options,
    ) -> Result<(Self, mpsc::Receiver<Event>), StartError> {
        let (mut child, pasta) = match crate::sandbox::spawn(launch).await {
            Ok(started) => started,
            Err(e) => {
                let _ = crate::sandbox::wipe(&launch.session_dir);
                return Err(e.into());
            }
        };
        let ended = |mut child: tokio::process::Child| end(&mut child, pasta, &launch.session_dir);
        let last_words = child.stderr.take().map(LastWords::of);
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            ended(child);
            return Err(StartError::Protocol("no pipes to the agent".to_owned()));
        };
        let (session, events) = match Self::connect(stdout, stdin, options).await {
            Ok(connected) => connected,
            Err(e) => {
                ended(child);
                return Err(match (e, last_words) {
                    (StartError::Protocol(why), Some(words)) => match words.heard().await {
                        Some(said) => StartError::Protocol(format!("{why}. It said: {said}")),
                        None => StartError::Protocol(why),
                    },
                    (e, _) => e,
                });
            }
        };
        *session
            .child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(child);
        *session
            .sandbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Cleanup {
            pasta,
            dir: launch.session_dir.clone(),
            sign_ins: launch.sign_ins.clone(),
        });
        Ok((session, events))
    }

    /// Opens a session over any byte streams; `start` uses the agent's pipes.
    pub async fn connect<R, W>(
        reader: R,
        writer: W,
        options: &Options,
    ) -> Result<(Self, mpsc::Receiver<Event>), StartError>
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (rpc, incoming) = Rpc::start(reader, writer);
        let init = rpc
            .call(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "clientCapabilities": {
                        "fs": {"readTextFile": false, "writeTextFile": false},
                        "terminal": false
                    },
                    "clientInfo": {"name": "aegis", "title": "Aegis", "version": options.client_version}
                }),
                Some(START_TIMEOUT),
            )
            .await
            .map_err(|e| StartError::Protocol(e.to_string()))?;
        match init.get("protocolVersion") {
            Some(v) if v.as_u64() == Some(PROTOCOL_VERSION) => {}
            Some(v) => {
                return Err(StartError::Version(
                    v.to_string().chars().take(40).collect(),
                ));
            }
            None => return Err(StartError::Version("none".to_owned())),
        }
        let mcp_servers: Vec<Value> = options
            .mcp
            .iter()
            .map(|m| {
                json!({
                    "name": m.name,
                    "command": m.command,
                    "args": [],
                    "env": m.env.iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>(),
                })
            })
            .collect();
        let created = rpc
            .call(
                "session/new",
                json!({"cwd": options.cwd, "mcpServers": mcp_servers}),
                Some(START_TIMEOUT),
            )
            .await;
        let created = match created {
            Ok(v) => v,
            Err(RpcError::Remote { code, .. }) if code == AUTH_REQUIRED => {
                return Err(StartError::SignIn);
            }
            Err(e) => return Err(StartError::Protocol(e.to_string())),
        };
        let id = created
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or_else(|| StartError::Protocol("no session id".to_owned()))?
            .to_owned();
        let (tx, rx) = mpsc::channel(crate::rpc::QUEUE);
        tokio::spawn(dispatch(rpc.clone(), incoming, id.clone(), tx));
        let asking = ensure_asking(&rpc, &id, &created).await?;
        Ok((
            Self {
                rpc,
                id,
                asking,
                child: std::sync::Mutex::new(None),
                sandbox: std::sync::Mutex::new(None),
            },
            rx,
        ))
    }

    /// Sends the operator's message and waits for the turn to end. Returns the
    /// stop reason, such as `end_turn` or `cancelled`.
    pub async fn prompt(&self, text: &str) -> Result<String, RpcError> {
        let answer = self
            .rpc
            .call(
                "session/prompt",
                json!({"sessionId": self.id, "prompt": [{"type": "text", "text": text}]}),
                None,
            )
            .await?;
        Ok(answer
            .get("stopReason")
            .and_then(Value::as_str)
            .unwrap_or("end_turn")
            .to_owned())
    }

    /// Puts the agent back in the mode where it asks, after it left it.
    pub async fn restore_asking(&self) -> Result<(), RpcError> {
        let (method, params) = match &self.asking {
            None => return Ok(()),
            Some(Asking::Mode(mode)) => (
                "session/set_mode",
                json!({"sessionId": self.id, "modeId": mode}),
            ),
            Some(Asking::Option { id, value }) => (
                "session/set_config_option",
                json!({"sessionId": self.id, "configId": id, "value": value}),
            ),
        };
        self.rpc
            .call(method, params, Some(START_TIMEOUT))
            .await
            .map(|_| ())
    }

    /// Whether the agent has modes Aegis can keep it asking in. Without them
    /// it asks only when it chooses to; the panel says so.
    #[must_use]
    pub fn has_modes(&self) -> bool {
        self.asking.is_some()
    }

    /// Asks the agent to stop the current turn.
    pub async fn cancel(&self) -> Result<(), RpcError> {
        self.rpc
            .notify("session/cancel", json!({"sessionId": self.id}))
            .await
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.rpc.is_closed()
    }

    /// Ends the agent: its whole process group, sandbox included, then its
    /// network helper; finishes its sign-in copies ([`crate::signin`]) and
    /// empties its private folder. Returns what the operator should be told.
    pub fn stop(&self) -> Vec<String> {
        let child = self
            .child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let sandbox = self
            .sandbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut child) = child {
            kill_group(&mut child);
            // Let it go before its sign-in copy is read.
            for _ in 0..50 {
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let mut told = Vec::new();
        if let Some(cleanup) = sandbox {
            crate::sandbox::end_network(cleanup.pasta);
            told.extend(
                cleanup
                    .sign_ins
                    .iter()
                    .filter_map(crate::signin::SignIn::finish),
            );
            let _ = crate::sandbox::wipe(&cleanup.dir);
        }
        told
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// The end of what the agent wrote to its error output, kept only to say why
/// one did not start (T-17). It is read for the agent's whole life, so the
/// agent never waits on a full pipe.
struct LastWords {
    kept: Arc<std::sync::Mutex<Vec<u8>>>,
    reader: tokio::task::JoinHandle<()>,
}

/// Most of an agent's error output that is kept, and shown.
const LAST_WORDS: usize = 2 * 1024;
const LAST_WORDS_SHOWN: usize = 600;

impl LastWords {
    fn of(mut stderr: tokio::process::ChildStderr) -> Self {
        use tokio::io::AsyncReadExt;
        let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = kept.clone();
        let reader = tokio::spawn(async move {
            let mut part = [0_u8; 1024];
            while let Ok(n @ 1..) = stderr.read(&mut part).await {
                let mut kept = into
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                kept.extend_from_slice(&part[..n]);
                let over = kept.len().saturating_sub(LAST_WORDS);
                kept.drain(..over);
            }
        });
        Self { kept, reader }
    }

    /// The last lines, once the agent has ended, as plain text on one line.
    async fn heard(self) -> Option<String> {
        let _ = tokio::time::timeout(Duration::from_secs(1), self.reader).await;
        let kept = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        readable(&String::from_utf8_lossy(&kept))
    }
}

/// Terminal text as one plain line, its last [`LAST_WORDS_SHOWN`] characters.
fn readable(text: &str) -> Option<String> {
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // A colour or cursor code: up to its final letter.
            if chars.next() == Some('[') {
                let _ = chars.find(|c| ('@'..='~').contains(c));
            }
        } else if c.is_control() || c.is_whitespace() {
            plain.push(' ');
        } else {
            plain.push(c);
        }
    }
    let line = plain.split_whitespace().collect::<Vec<_>>().join(" ");
    let from = line.chars().count().saturating_sub(LAST_WORDS_SHOWN);
    let shown: String = line.chars().skip(from).collect();
    (!shown.is_empty()).then_some(shown)
}

fn kill_group(child: &mut tokio::process::Child) {
    if let Some(pid) = child
        .id()
        .and_then(|p| i32::try_from(p).ok())
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    let _ = child.start_kill();
}

fn end(child: &mut tokio::process::Child, pasta: Option<u32>, session_dir: &Path) {
    kill_group(child);
    crate::sandbox::end_network(pasta);
    let _ = crate::sandbox::wipe(session_dir);
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// The working folder for a project's agent: `<data>/agent-work/<project>`,
/// created with mode 0700.
pub fn workdir(data_dir: &Path, project: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = data_dir.join("agent-work").join(project);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    Ok(dir)
}
