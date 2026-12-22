// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The operator's own agents in the assistant panel (ADR-0043).
//!
//! An agent from the catalogue runs in its bubblewrap sandbox for one project
//! and talks the Agent Client Protocol. It reaches Aegis only through
//! `aegis-mcp`, so it reads through the redaction boundary and can only
//! propose; its own tool use (shell, edits) waits for a card the operator
//! approves once. It reads the project it was started in and no other, by a
//! token its `aegis-mcp` sends with every request; the token ends with the
//! session. What the operator shares with other agents is not touched.

use std::{
    collections::HashMap,
    ffi::OsString,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use aegis_agenthost::{
    Event, Known, Launch, McpServer, Options, PermissionRequest, Session, StartError, Update,
    catalog,
};
use aegis_model::{
    AiActionKind, ChatEntry, ChatRole, ChatView, ErrorCode, HostedAgent, ProjectId, SandboxStep,
    SandboxStepState,
};
use serde_json::Value;
use tokio::sync::oneshot;

use super::{AiState, Plan, clip, now_ms};
use crate::{Aegis, Result, error};

/// Where Aegis's agent bridge is, told by the window when the socket opens.
#[derive(Debug, Clone)]
pub(crate) struct Bridge {
    /// `aegis-mcp`, by absolute path.
    pub mcp: PathBuf,
    /// `$XDG_RUNTIME_DIR`, given to `aegis-mcp` so it finds the socket.
    pub runtime_dir: OsString,
    /// The socket's folder, bound into the sandbox.
    pub socket_dir: PathBuf,
}

/// One running agent.
pub(crate) struct Hosted {
    known: &'static Known,
    session: Arc<Session>,
    /// What its `aegis-mcp` sends so its requests reach this project.
    grant: String,
    /// The chat entry the current reply streams into.
    streaming: Arc<Mutex<Option<u32>>>,
}

/// A permission request waiting on its card.
pub(crate) struct Waiting {
    pub reply: oneshot::Sender<Option<String>>,
    pub allow_once: Option<String>,
    pub reject_once: Option<String>,
}

pub(crate) const PREFIX: &str = "agent:";

/// Where the catalogue's programs are looked for, and the home folder the
/// sandbox is laid out from.
#[derive(Debug, Clone)]
pub(crate) struct AgentEnv {
    pub path: OsString,
    pub home: Option<PathBuf>,
}

impl AgentEnv {
    /// The process's own `PATH` and `HOME`.
    pub(crate) fn from_process() -> Self {
        Self {
            path: std::env::var_os("PATH").unwrap_or_default(),
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|h| h.is_absolute()),
        }
    }

    /// `PATH`, then the folders a user's own installs usually go to, which a
    /// window started from the desktop menu often lacks on its `PATH`.
    pub(crate) fn search(&self) -> OsString {
        let mut dirs: Vec<PathBuf> = std::env::split_paths(&self.path).collect();
        if let Some(home) = &self.home {
            for dir in [".local/bin", ".npm-global/bin", "bin"] {
                dirs.push(home.join(dir));
            }
        }
        dirs.push(PathBuf::from("/usr/local/bin"));
        std::env::join_paths(dirs).unwrap_or_else(|_| self.path.clone())
    }

    /// A catalogue program, by absolute path.
    pub(crate) fn find(&self, program: &str) -> Option<PathBuf> {
        catalog::find(program, &self.search())
    }
}

/// Empties what agents of an earlier run left in `agent-state`: after a crash
/// their private copies are still there, a sign-in among them (T-18). Not while
/// another Aegis uses the same data folder, whose agents may be running: each
/// one holds the returned file, locked, until it ends, however it ends.
pub(super) fn claim_agent_files(data_dir: &std::path::Path) -> Option<std::fs::File> {
    let claim = || -> std::io::Result<std::fs::File> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(data_dir.join("agent-state.lock"))?;
        if file.try_lock().is_ok() {
            aegis_agenthost::sandbox::wipe(&data_dir.join("agent-state"))?;
            file.unlock()?;
        }
        file.lock_shared()?;
        Ok(file)
    };
    claim()
        .inspect_err(|e| {
            tracing::warn!(error = %e, "agent files from an earlier run may still be on disk");
        })
        .ok()
}

impl AiState {
    pub(crate) fn agent_env(&self) -> AgentEnv {
        self.agent_env
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(AgentEnv::from_process)
    }
}

/// The catalogue as the settings show it, found or not.
pub(crate) fn agents_view(env: &AgentEnv) -> Vec<HostedAgent> {
    catalog::detect(&env.search())
        .into_iter()
        .map(|found| {
            let known = catalog::known(found.id);
            HostedAgent {
                key: known.key.to_owned(),
                name: known.name.to_owned(),
                path: found.path.map(|p| p.to_string_lossy().into_owned()),
                setup: known.setup.to_owned(),
                verified: known.transcript.is_some(),
            }
        })
        .collect()
}

/// The catalogue entry an `agent:<key>` setting names.
pub(crate) fn from_active(active: &str) -> Option<&'static Known> {
    active.strip_prefix(PREFIX).and_then(catalog::by_key)
}

/// What the operator reads when a project does not allow an agent yet.
pub(super) fn cloud_ask(known: &Known) -> String {
    format!(
        "{} sends what it reads from this project to its provider, so it has not been started. To use it here, turn on Allow cloud models for this project in Models and access, then send your message again.",
        known.name
    )
}

pub(super) fn notice(state: &AiState, project: &ProjectId, text: String) {
    let id = state.id();
    state.with_chat(project, |chat| {
        chat.entries.push(ChatEntry {
            id,
            role: ChatRole::Notice,
            author: None,
            text,
            at: now_ms(),
            action: None,
        });
    });
}

impl AiState {
    pub(crate) fn running_agent(&self, project: &ProjectId) -> Option<String> {
        self.hosted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(project)
            .map(|h| h.known.name.to_owned())
    }

    /// The project whose hosted agent holds this token.
    pub(crate) fn hosted_project(&self, grant: &str) -> Option<ProjectId> {
        self.hosted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(_, h)| h.grant == grant)
            .map(|(project, _)| project.clone())
    }

    /// Ends the waits of a project's permission cards (the agent hears
    /// "cancelled"). With `ids`, only those cards.
    pub(crate) fn drop_permissions(&self, project: &ProjectId, ids: Option<&[u32]>) {
        self.permissions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(p, id), _| p != project || ids.is_some_and(|ids| !ids.contains(id)));
    }
}

impl Aegis {
    /// Called by the window once the agent socket is listening.
    pub fn set_agent_bridge(&self, mcp: PathBuf, runtime_dir: OsString, socket_dir: PathBuf) {
        if let Ok(state) = self.ai() {
            *state.bridge.lock().unwrap_or_else(PoisonError::into_inner) = Some(Bridge {
                mcp,
                runtime_dir,
                socket_dir,
            });
        }
    }

    /// Where agents are looked for and the home folder their sandbox is laid
    /// out from, in place of this process's `PATH` and `HOME`. Only
    /// catalogue programs, by their fixed names, are ever started.
    pub fn set_agent_environment(&self, path: OsString, home: PathBuf) {
        if let Ok(state) = self.ai() {
            *state
                .agent_env
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(AgentEnv {
                path,
                home: Some(home).filter(|h| h.is_absolute()),
            });
        }
    }

    /// Ends every hosted agent: on quit, before the engine stops.
    pub(crate) fn ai_agents_stop_all(&self) {
        let Ok(state) = self.ai() else { return };
        let projects: Vec<ProjectId> = state
            .hosted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        for project in projects {
            let _ = self.ai_agent_stop(&project);
        }
    }

    /// The project's running agent, started if need be.
    async fn hosted_session(
        &self,
        project: &ProjectId,
        known: &'static Known,
    ) -> std::result::Result<(Arc<Session>, Arc<Mutex<Option<u32>>>), String> {
        let state = self.ai().map_err(|e| e.message)?;
        {
            let hosted = state.hosted.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(h) = hosted.get(project)
                && h.known.id == known.id
                && !h.session.is_closed()
            {
                return Ok((h.session.clone(), h.streaming.clone()));
            }
        }
        // Another agent, or a dead one: end it first.
        self.ai_agent_stop(project).map_err(|e| e.message)?;
        aegis_agenthost::preflight().await.map_err(|e| {
            log_start_failure(known, &StartError::Sandbox(e.clone()));
            e.to_string()
        })?;
        let env = state.agent_env();
        let program = env.find(known.program).ok_or_else(|| {
            format!(
                "{} is not installed: {} was not found. {}",
                known.name, known.program, known.setup
            )
        })?;
        let home = env
            .home
            .clone()
            .ok_or_else(|| "HOME is not set, so the sandbox cannot be laid out".to_owned())?;
        let data_dir = state
            .path
            .parent()
            .map(std::path::Path::to_path_buf)
            .ok_or_else(|| "no data folder".to_owned())?;
        let workdir = aegis_agenthost::session::workdir(&data_dir, project.as_str())
            .map_err(|e| format!("the working folder could not be made: {e}"))?;
        let session_dir =
            aegis_agenthost::sandbox::session_dir(&data_dir, project.as_str(), known.key)
                .map_err(|e| format!("the agent's private folder could not be made: {e}"))?;
        let private =
            aegis_agenthost::sandbox::private_state(known, &home, &session_dir).map_err(|e| {
                let _ = aegis_agenthost::sandbox::wipe(&session_dir);
                format!("the agent's private settings could not be prepared: {e}")
            })?;
        let bridge = state
            .bridge
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let launch = Launch {
            program,
            args: known.args.iter().map(|a| (*a).to_owned()).collect(),
            home,
            data: data_dir,
            session_dir,
            private: private.binds,
            sign_ins: private.sign_ins,
            workdir: workdir.clone(),
            // The bridge program alone, not the folder it is in (review H-2).
            read_only: bridge.as_ref().map(|b| b.mcp.clone()).into_iter().collect(),
            socket_dir: bridge.as_ref().map(|b| b.socket_dir.clone()),
            env_keys: known.env_keys.iter().map(|k| (*k).to_owned()).collect(),
            env_set: private.env,
            search_path: env.search(),
        };
        let grant = super::random_token()
            .map_err(|e| format!("no random source for the agent's token: {e}"))?;
        let options = Options {
            cwd: workdir,
            mcp: bridge.as_ref().map(|b| McpServer {
                name: "aegis".to_owned(),
                command: b.mcp.clone(),
                env: vec![
                    (
                        "XDG_RUNTIME_DIR".to_owned(),
                        b.runtime_dir.to_string_lossy().into_owned(),
                    ),
                    (aegis_model::AGENT_GRANT_VARIABLE.to_owned(), grant.clone()),
                ],
            }),
            client_version: crate::agent_status().app_version,
        };
        let started = Session::start(&launch, &options).await;
        let (session, events) = started.inspect_err(|e| log_start_failure(known, e)).map_err(|e| match e {
            StartError::SignIn => format!("{} is not signed in. {}", known.name, known.setup),
            StartError::Mode(mode) => format!(
                "{} was not started: it runs in a mode where it decides on its own tool use ({mode}), and Aegis could not switch it to asking first.",
                known.name
            ),
            other => format!("{} could not start: {other}", known.name),
        })?;
        let session = Arc::new(session);
        self.audit(
            crate::AuditActor::Operator,
            "agent_host_start",
            Some(project),
            crate::AuditOutcome::Ok,
        );
        if bridge.is_none() {
            notice(
                state,
                project,
                format!(
                    "{} is running, but the agent channel is off, so it cannot read this project.",
                    known.name
                ),
            );
        } else {
            notice(
                state,
                project,
                format!(
                    "{} can read this project, and no other, until you stop it.",
                    known.name
                ),
            );
        }
        let streaming = Arc::new(Mutex::new(None));
        if !session.has_modes() {
            notice(
                state,
                project,
                format!(
                    "{} has no modes Aegis can set, so it decides for itself when to ask before using its own tools. Those run only inside its sandbox; anything that reads or changes Aegis still needs your approval here.",
                    known.name
                ),
            );
        }
        tokio::spawn(pump(
            self.clone(),
            project.clone(),
            known,
            session.clone(),
            events,
            streaming.clone(),
        ));
        state
            .hosted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                project.clone(),
                Hosted {
                    known,
                    session: session.clone(),
                    grant,
                    streaming: streaming.clone(),
                },
            );
        // No longer allowed, archived or deleted while the agent was
        // starting: nothing else would end it.
        if !state.cloud_allowed(project) {
            let _ = self.ai_agent_stop(project);
            return Err(cloud_ask(known));
        }
        if let Err(e) = self.db(project) {
            let _ = self.ai_agent_stop(project);
            return Err(e.message);
        }
        Ok((session, streaming))
    }

    /// One operator message to the hosted agent.
    pub(crate) async fn converse_hosted(
        &self,
        project: &ProjectId,
        known: &'static Known,
        message: String,
    ) -> Result<ChatView> {
        let state = self.ai()?;
        if let Err(waiting) = self.ai_prepared(project).await {
            notice(state, project, waiting);
            return Ok(state.view(project));
        }
        if let Some(view) = self.ai_vault_full(project) {
            return Ok(view);
        }
        let message = state.with_chat(project, |chat| -> Result<String> {
            if chat.busy {
                return Err(error(ErrorCode::LimitExceeded, "an answer is still coming"));
            }
            chat.busy = true;
            let mut message = message;
            if !chat.notes.is_empty() {
                message = format!("{}\n\n{message}", chat.notes.join("\n"));
                chat.notes.clear();
            }
            // The same boundary as for models.
            Ok(aegis_redact::redact_text(&message, None, &mut chat.vault))
        })?;
        let started = self.hosted_session(project, known).await;
        let (session, streaming) = match started {
            Ok(s) => s,
            Err(text) => {
                state.with_chat(project, |chat| chat.busy = false);
                notice(state, project, text);
                return Ok(state.view(project));
            }
        };
        *streaming.lock().unwrap_or_else(PoisonError::into_inner) = None;
        let outcome = session.prompt(&message).await;
        state.with_chat(project, |chat| chat.busy = false);
        match outcome {
            Ok(reason) if reason == "end_turn" => {}
            Ok(reason) if reason == "cancelled" => notice(state, project, "Stopped.".to_owned()),
            Ok(reason) => notice(
                state,
                project,
                format!("{} stopped: {}", known.name, reason.replace('_', " ")),
            ),
            Err(aegis_agenthost::RpcError::Remote { code, .. })
                if code == aegis_agenthost::session::AUTH_REQUIRED =>
            {
                notice(
                    state,
                    project,
                    format!("{} is not signed in. {}", known.name, known.setup),
                );
                self.ai_agent_stop(project)?;
            }
            Err(e) => {
                notice(state, project, format!("{} stopped: {e}", known.name));
                self.ai_agent_stop(project)?;
            }
        }
        self.audited("agent_host_turn", Some(project), Ok(()))?;
        Ok(state.view(project))
    }

    /// Asks the running agent to stop its turn; its permission cards end.
    pub async fn ai_chat_cancel(&self, project: &ProjectId) -> Result<ChatView> {
        let state = self.ai()?;
        let session = state
            .hosted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(project)
            .map(|h| h.session.clone());
        let Some(session) = session else {
            return Err(error(
                ErrorCode::InvalidInput,
                "no agent is running for this project",
            ));
        };
        state.drop_permissions(project, None);
        let _ = session.cancel().await;
        self.ai_sweep(project)?;
        Ok(state.view(project))
    }

    /// Checks that the sandbox for the operator's own agents works on this
    /// computer: each step really runs, and none changes a system setting.
    pub async fn ai_agent_sandbox_check(&self) -> Result<Vec<SandboxStep>> {
        let state = self.ai()?;
        let data_dir = state
            .path
            .parent()
            .map(std::path::Path::to_path_buf)
            .ok_or_else(|| error(ErrorCode::Internal, "no data folder".to_owned()))?;
        // One check at a time: they share a folder (review C-1).
        let _one = SANDBOX_CHECK.lock().await;
        let scratch = data_dir.join("agent-state").join("check");
        let _ = aegis_agenthost::sandbox::wipe(&scratch);
        let steps = aegis_agenthost::check::check(&scratch).await;
        log_failed_steps(&steps);
        self.audit(
            crate::AuditActor::Operator,
            "agent_sandbox_check",
            None,
            if steps
                .iter()
                .all(|s| s.state == aegis_agenthost::check::SandboxStepState::Passed)
            {
                crate::AuditOutcome::Ok
            } else {
                crate::AuditOutcome::Failed
            },
        );
        Ok(steps
            .into_iter()
            .map(|s| SandboxStep {
                label: s.label,
                state: match s.state {
                    aegis_agenthost::check::SandboxStepState::Passed => SandboxStepState::Passed,
                    aegis_agenthost::check::SandboxStepState::Failed => SandboxStepState::Failed,
                    aegis_agenthost::check::SandboxStepState::NotRun => SandboxStepState::NotRun,
                },
                detail: s.detail,
                fix: s.fix,
            })
            .collect())
    }

    /// Ends the project's agent and its sandbox, and with them its access to
    /// the project.
    pub fn ai_agent_stop(&self, project: &ProjectId) -> Result<ChatView> {
        self.end_hosted(project, None, Ending::Stopped)
    }

    /// The agent `session` ended on its own: tidy up as a stop would, if it
    /// is still the project's agent (review I-1).
    pub(crate) fn ai_agent_ended(&self, project: &ProjectId, session: &Arc<Session>) {
        let _ = self.end_hosted(project, Some(session), Ending::OnItsOwn);
    }

    /// The project was archived: its agent ends, and it is no longer shared
    /// with other agents.
    pub(crate) fn ai_project_closed(&self, project: &ProjectId) {
        let _ = self.ai_agent_stop(project);
        if self.agent_shared().as_ref() == Some(project) {
            let _ = self.agent_share(None);
        }
    }

    /// The project was deleted: as [`Aegis::ai_project_closed`], and what its
    /// agents left on disk and its chat go too.
    pub(crate) fn ai_project_deleted(&self, project: &ProjectId) {
        self.ai_project_closed(project);
        let Ok(state) = self.ai() else { return };
        if let Some(data) = state.path.parent() {
            for folder in ["agent-work", "agent-state"] {
                let folder = data.join(folder).join(project.as_str());
                if let Err(e) = aegis_agenthost::sandbox::wipe(&folder) {
                    tracing::warn!(error = %e, "a deleted project's agent folder is still on disk");
                }
            }
        }
        state.forget_chat(project);
    }

    fn end_hosted(
        &self,
        project: &ProjectId,
        only: Option<&Arc<Session>>,
        ending: Ending,
    ) -> Result<ChatView> {
        let state = self.ai()?;
        let hosted = {
            let mut map = state.hosted.lock().unwrap_or_else(PoisonError::into_inner);
            match (map.get(project), only) {
                (Some(h), Some(ended)) if !Arc::ptr_eq(&h.session, ended) => None,
                _ => map.remove(project),
            }
        };
        if let Some(hosted) = hosted {
            let told = hosted.session.stop();
            state.drop_permissions(project, None);
            self.audit(
                crate::AuditActor::Operator,
                "agent_host_stop",
                Some(project),
                crate::AuditOutcome::Ok,
            );
            let name = hosted.known.name;
            match ending {
                Ending::Stopped => notice(state, project, format!("{name} stopped.")),
                Ending::OnItsOwn => notice(
                    state,
                    project,
                    format!("{name} ended on its own. It can no longer read this project."),
                ),
                // The reason is already in the chat.
                Ending::ByAegis => {}
            }
            // What happened to its sign-in (review V-1).
            for line in told {
                notice(state, project, line);
            }
        }
        Ok(state.view(project))
    }
}

/// A hosted agent that did not start, in Aegis's log: only the kind of
/// failure. Its text can name a path or quote the agent; the chat shows it
/// (LOG-1).
fn log_start_failure(known: &Known, error: &StartError) {
    let reason = match error {
        StartError::Sandbox(e) => e.kind(),
        StartError::SignIn => "it is not signed in",
        StartError::Version(_) => "it speaks another protocol version",
        StartError::Protocol(_) => "it did not open a session",
        StartError::Mode(_) => "it could not be set to ask first",
    };
    tracing::warn!(agent = known.key, reason, "a hosted agent did not start");
}

/// The sandbox check's failed steps, in Aegis's log: their names. What
/// bubblewrap or pasta printed is shown with the check (LOG-1).
fn log_failed_steps(steps: &[aegis_agenthost::check::SandboxStep]) {
    for step in steps {
        if step.state == aegis_agenthost::check::SandboxStepState::Failed {
            tracing::warn!(step = %step.label, "a sandbox check step failed");
        }
    }
}

/// Runs the sandbox check one at a time.
static SANDBOX_CHECK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Why a hosted agent's session ended, for the line in the chat.
#[derive(Debug, Clone, Copy)]
enum Ending {
    Stopped,
    OnItsOwn,
    ByAegis,
}

/// Adds part of a reply, up to [`MAX_REPLY`] bytes, then a note once.
fn append_capped(reply: &mut String, more: &str) {
    if reply.ends_with(REPLY_CUT) {
        return;
    }
    let room = MAX_REPLY.saturating_sub(reply.len());
    if more.len() <= room {
        reply.push_str(more);
        return;
    }
    let mut end = room;
    while !more.is_char_boundary(end) {
        end -= 1;
    }
    reply.push_str(&more[..end]);
    reply.push_str(REPLY_CUT);
}

/// Carries the agent's updates into the chat for the session's life.
async fn pump(
    aegis: Aegis,
    project: ProjectId,
    known: &'static Known,
    session: Arc<Session>,
    mut events: tokio::sync::mpsc::Receiver<Event>,
    streaming: Arc<Mutex<Option<u32>>>,
) {
    let Ok(state) = aegis.ai() else { return };
    // Changes of mode not answered yet.
    let changes = Arc::new(AtomicUsize::new(0));
    while let Some(event) = events.recv().await {
        match event {
            Event::Update(Update::Text(text)) => {
                let current = *streaming.lock().unwrap_or_else(PoisonError::into_inner);
                let new_id = state.id();
                state.with_chat(&project, |chat| {
                    let appended = current
                        .and_then(|id| chat.entries.iter_mut().find(|e| e.id == id))
                        .map(|e| append_capped(&mut e.text, &text));
                    if appended.is_none() {
                        chat.entries.push(ChatEntry {
                            id: new_id,
                            role: ChatRole::Agent,
                            author: Some(known.name.to_owned()),
                            text: {
                                let mut t = String::new();
                                append_capped(&mut t, &text);
                                t
                            },
                            at: now_ms(),
                            action: None,
                        });
                        *streaming.lock().unwrap_or_else(PoisonError::into_inner) = Some(new_id);
                    }
                });
            }
            Event::Update(Update::ToolCall { title, .. }) => {
                notice(
                    state,
                    &project,
                    format!("{} is using {}", known.name, clip(&title, 120)),
                );
                *streaming.lock().unwrap_or_else(PoisonError::into_inner) = None;
            }
            Event::Update(Update::ToolUpdate {
                title,
                status: Some(status),
                ..
            }) if status == "failed" => {
                notice(
                    state,
                    &project,
                    format!(
                        "{}: {} failed",
                        known.name,
                        title.map_or_else(|| "a tool".to_owned(), |t| clip(&t, 120))
                    ),
                );
            }
            Event::Update(Update::Mode(mode))
                if session.has_modes() && !aegis_agenthost::asks(&mode) =>
            {
                // Put it back, in a task of its own: the agent's answer comes
                // after whatever else it is saying, which this loop must keep
                // reading (T-16).
                if changes.fetch_add(1, Ordering::SeqCst) == 0 {
                    tokio::spawn(ask_again(
                        aegis.clone(),
                        project.clone(),
                        known,
                        session.clone(),
                        changes.clone(),
                    ));
                }
            }
            // It named no modes when it started, so there is none to put it
            // back to; what that means is already in the chat.
            Event::Update(Update::Mode(mode)) if !aegis_agenthost::asks(&mode) => {
                notice(
                    state,
                    &project,
                    format!(
                        "{} says it now decides on its own tool use. Aegis cannot change that; its tools still run only inside its sandbox.",
                        known.name
                    ),
                );
            }
            Event::Update(Update::Plan(steps)) if !steps.is_empty() => {
                notice(
                    state,
                    &project,
                    format!("{}'s plan: {}", known.name, clip(&steps.join("; "), 400)),
                );
            }
            Event::Update(_) => {}
            Event::Permission(request) => permission(&aegis, state, &project, known, request),
        }
    }
    // The agent's output ended: it exited, or was stopped.
    aegis.ai_agent_ended(&project, &session);
}

/// The agent moved itself to a mode where it decides on its own tool use. Puts
/// it back, or ends it.
async fn ask_again(
    aegis: Aegis,
    project: ProjectId,
    known: &'static Known,
    session: Arc<Session>,
    changes: Arc<AtomicUsize>,
) {
    let Ok(state) = aegis.ai() else { return };
    loop {
        let seen = changes.load(Ordering::SeqCst);
        if session.restore_asking().await.is_err() {
            if !session.is_closed() {
                notice(
                    state,
                    &project,
                    format!(
                        "{} switched to deciding on its own tool use and could not be switched back, so Aegis ended it.",
                        known.name
                    ),
                );
                let _ = aegis.end_hosted(&project, Some(&session), Ending::ByAegis);
            }
            return;
        }
        notice(
            state,
            &project,
            format!(
                "{} switched to deciding on its own tool use; Aegis switched it back to asking first.",
                known.name
            ),
        );
        // It changed again meanwhile: once more.
        if changes.fetch_sub(seen, Ordering::SeqCst) == seen {
            return;
        }
    }
}

/// Largest tool title and input, together, that a card shows. Larger ones
/// are refused.
pub(crate) const MAX_TOOL_INPUT: usize = 64 * 1024;
/// Most of one agent reply kept in the chat; the rest is dropped, and the
/// reply says so (review L-2).
pub(crate) const MAX_REPLY: usize = 256 * 1024;
const REPLY_CUT: &str = "\n\n[The rest of this reply was too long to keep.]";

/// An agent's own tool use becomes a card the operator approves once.
/// "Always allow" is never offered.
fn permission(
    aegis: &Aegis,
    state: &AiState,
    project: &ProjectId,
    known: &'static Known,
    request: PermissionRequest,
) {
    let pick = |kind: &str| {
        request
            .options
            .iter()
            .find(|o| o.kind == kind)
            .map(|o| o.id.clone())
    };
    let allow_once = pick("allow_once");
    let reject_once = pick("reject_once");
    let input = request
        .raw_input
        .as_ref()
        .map(|v| serde_json::to_string_pretty(v).unwrap_or_default())
        .unwrap_or_default();
    if request.title.len() + input.len() > MAX_TOOL_INPUT {
        // The card shows everything it approves; an input too large to show
        // whole is refused rather than shown in part (review L-1).
        let _ = request.reply.send(reject_once);
        notice(
            state,
            project,
            format!(
                "{} asked to run {} with an input of {} KiB, too large to show whole on a card; Aegis refused it.",
                known.name,
                clip(&request.title, 120),
                (request.title.len() + input.len()) / 1024
            ),
        );
        return;
    }
    let detail = format!(
        "{} asks to run one of its own tools inside its sandbox{}.\n\n{}{}",
        known.name,
        request
            .kind
            .as_deref()
            .map(|k| format!(" ({k})"))
            .unwrap_or_default(),
        request.title,
        if input.is_empty() || input == "null" {
            String::new()
        } else {
            format!("\n\n{input}")
        }
    );
    if allow_once.is_none() {
        // Only "always" was offered: Aegis does not give that, so it refuses.
        let _ = request.reply.send(reject_once);
        notice(
            state,
            project,
            format!(
                "{} asked to run {} with only an \"always allow\" choice; Aegis refused it.",
                known.name,
                clip(&request.title, 120)
            ),
        );
        return;
    }
    let tools = super::Tools {
        aegis: aegis.clone(),
        project: project.clone(),
        author: aegis_model::AiAuthor::Agent,
        queued: Arc::default(),
    };
    let proposed = tools.propose_with(
        AiActionKind::AgentTool,
        format!("{}: {}", known.name, clip(&request.title, 80)),
        detail,
        String::new(),
        Plan::AgentTool {
            agent: known.name,
            raw: request.raw_input.clone().unwrap_or(Value::Null).to_string(),
        },
        &[],
        Some(known.name),
    );
    match proposed {
        Ok(id) => {
            state
                .permissions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    (project.clone(), id),
                    Waiting {
                        reply: request.reply,
                        allow_once,
                        reject_once,
                    },
                );
        }
        Err(e) => {
            let _ = request.reply.send(reject_once);
            notice(
                state,
                project,
                format!("{} asked to run a tool, refused: {}", known.name, e.message),
            );
        }
    }
}

/// Map of waiting permission requests, by project and card.
pub(crate) type Permissions = Mutex<HashMap<(ProjectId, u32), Waiting>>;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// LOG-1: a path in a sandbox error, or in what a check step printed,
    /// stays out of the log; the operator still sees it in the app.
    #[test]
    fn no_path_from_a_sandbox_error_reaches_the_log() {
        use aegis_agenthost::{
            check::{SandboxStep, SandboxStepState},
            sandbox::SandboxError,
        };
        /// Every event's fields, as a log would write them.
        struct Lines(Arc<Mutex<Vec<String>>>);
        impl tracing::Subscriber for Lines {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut line = String::new();
                event.record(
                    &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                        line.push_str(&format!("{field}={value:?} "));
                    },
                );
                self.0.lock().unwrap().push(line);
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }
        let known = catalog::by_key("claude-code").unwrap();
        let path = "/home/someone/tools/agent";
        let said = || format!("cannot use {path}");
        let errors = [
            StartError::Sandbox(SandboxError::Layout(said())),
            StartError::Sandbox(SandboxError::NetworkFailed(said())),
            StartError::Sandbox(SandboxError::Refused(said())),
            StartError::Sandbox(SandboxError::Spawn(said())),
            StartError::Protocol(said()),
            StartError::Version(said()),
            StartError::Mode(said()),
        ];
        let lines = Arc::new(Mutex::new(Vec::new()));
        let log = Lines(lines.clone());
        tracing::subscriber::with_default(log, || {
            for e in &errors {
                assert!(e.to_string().contains(path), "shown in the app: {e}");
                log_start_failure(known, e);
            }
            log_failed_steps(&[SandboxStep {
                label: "A sandbox starts".into(),
                state: SandboxStepState::Failed,
                detail: Some(said()),
                fix: Some(said()),
            }]);
        });
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), errors.len() + 1, "{lines:?}");
        let text = lines.join("\n");
        assert!(
            text.contains("pasta could not set up the network"),
            "{text}"
        );
        assert!(text.contains("step=A sandbox starts"), "{text}");
        assert!(
            !text.contains("/home/") && !text.contains("cannot use"),
            "{text}"
        );
    }

    #[test]
    fn files_a_crash_left_go_at_the_next_start_but_not_a_running_agents() {
        let dir = tempfile::tempdir().unwrap();
        let sign_in = dir.path().join("agent-state/p1/claude-code/home/x.json");
        let leave = || {
            std::fs::create_dir_all(sign_in.parent().unwrap()).unwrap();
            std::fs::write(&sign_in, "{}").unwrap();
        };
        leave();
        let first = claim_agent_files(dir.path()).unwrap();
        assert!(!sign_in.exists(), "left by a crash, so removed");
        // Its own agent runs now, and a second Aegis opens the same folder.
        leave();
        let second = claim_agent_files(dir.path()).unwrap();
        assert!(sign_in.exists(), "another Aegis may be using it");
        drop((first, second));
        let _third = claim_agent_files(dir.path()).unwrap();
        assert!(!sign_in.exists());
    }
}
