// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Aelo, the AI assistant: model settings, chat entries and the actions that
//! wait for the operator's approval (D10, D11, D18).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::UpstreamKind;

/// The wire protocol a model server speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    /// Ollama's OpenAI-compatible endpoint, normally on this machine.
    Ollama,
    /// Any server with an OpenAI-style `/chat/completions` (LM Studio, vLLM,
    /// llama.cpp, OpenAI, OpenRouter, Groq, Gemini's compatible endpoint).
    OpenaiCompatible,
    /// Anthropic's Messages API.
    Anthropic,
}

/// A model the operator added. The API key is never part of this type: it is
/// kept in the desktop keyring and only its presence is reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AiModel {
    pub id: String,
    /// What the operator calls it, shown in the model picker.
    pub name: String,
    pub kind: AiProviderKind,
    /// Base URL, such as `http://127.0.0.1:11434/v1`.
    pub base_url: String,
    /// The provider's model name, such as `qwen3:14b`.
    pub model: String,
    pub has_key: bool,
    /// The endpoint is on this machine: a loopback address or `localhost`.
    /// Anything else is treated as a cloud service (D10, T-15). A program on
    /// this machine may still pass on what it is sent.
    pub local: bool,
}

/// A model as the operator enters it in Settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AiModelInput {
    /// Absent for a new model.
    pub id: Option<String>,
    pub name: String,
    pub kind: AiProviderKind,
    pub base_url: String,
    pub model: String,
    /// A new key to store. Absent keeps the stored key.
    pub api_key: Option<String>,
    /// Removes the stored key.
    pub clear_key: bool,
}

/// One of the operator's own coding agents that Aegis can host (ADR-0043).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct HostedAgent {
    /// Stable key, such as `claude-code`. Chosen as the active entry as
    /// `agent:<key>`.
    pub key: String,
    /// The agent's own name, such as `Claude Code`.
    pub name: String,
    /// Where its program was found on `PATH`, if it was.
    pub path: Option<String>,
    /// How to install it and sign in.
    pub setup: String,
    /// Aegis's conformance tests replay a real session start with this
    /// agent. When false, the picker says it is not yet verified with Aegis.
    pub verified: bool,
}

/// Where one step of the agent sandbox check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStepState {
    Passed,
    Failed,
    /// An earlier step failed, so this one could not be tried.
    NotRun,
}

/// One step of the check that the sandbox for the operator's own agents
/// works on this computer (ADR-0043). Each step really runs; none changes
/// a system setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct SandboxStep {
    /// What the step checks, as the operator reads it.
    pub label: String,
    pub state: SandboxStepState,
    /// What happened, when it failed.
    pub detail: Option<String>,
    /// What the operator can do about it, in plain words.
    pub fix: Option<String>,
}

/// Every model and agent, and which one Aelo uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AiSettings {
    pub models: Vec<AiModel>,
    /// The operator's own agents, found or not.
    pub agents: Vec<HostedAgent>,
    /// A model id, or `agent:<key>` for a hosted agent.
    pub active: Option<String>,
}

/// Who wrote a chat entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    User,
    Aelo,
    /// An outside agent (MCP). Its words are its own: Aegis has not checked them.
    Agent,
    /// Something Aegis reports, such as a model error.
    Notice,
}

/// What an action would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AiActionKind {
    /// Sends one request to the target through the scope gate.
    SendRequest,
    /// Adds a rule to the project's scope.
    AddScopeRule,
    /// Lets a hosted agent run one of its own tools, once, inside its sandbox.
    AgentTool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AiActionState {
    /// Waits for the operator.
    Pending,
    /// Approved and on its way; it can no longer be stopped or expire.
    Sending,
    /// Approved and carried out.
    Done,
    /// Approved, but carrying it out failed (for example out of scope).
    Failed,
    Rejected,
    /// Not decided in time, or the scope or the request's route changed after
    /// it was proposed. It can no longer be approved.
    Expired,
}

/// Who proposed an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AiAuthor {
    Aelo,
    /// An outside agent through the MCP bridge.
    Agent,
}

/// A hidden value Aegis puts back into a proposed request on approval. The
/// value itself is never part of this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AiFilledSecret {
    /// The reference as it appears in the request, such as `{{secret:k3f9a2c1mp}}`.
    pub reference: String,
    /// Where it was captured, such as `cookie sid`.
    pub field: String,
    /// The origin it was captured from, which is also where the request goes.
    pub origin: String,
}

/// How an approved request travels to its target (ADR-0044). Never holds the
/// upstream's user name or password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", tag = "way")]
pub enum AiRoute {
    /// Straight to the target.
    Direct,
    /// Through one of the project's upstream proxies.
    Upstream {
        /// The operator's name for it.
        name: String,
        kind: UpstreamKind,
        host: String,
        port: u16,
        /// The request is plain HTTP, so the upstream can read and change it
        /// and its answer.
        readable: bool,
    },
}

/// An action Aelo proposed. Nothing happens until the operator approves this
/// exact content: approval names the digest shown, and a different digest is
/// refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AiAction {
    pub id: u32,
    pub kind: AiActionKind,
    pub author: AiAuthor,
    /// One line, such as `POST https://app.test/login`.
    pub title: String,
    /// The exact request or rule that would be used. Hidden values appear as
    /// the references listed in `filled`.
    pub detail: String,
    /// Hidden values Aegis fills in on approval, each from the same origin.
    pub filled: Vec<AiFilledSecret>,
    /// How the request would travel, for a request; absent for other kinds. A
    /// change of the upstream settings that would send it another way ends
    /// the action.
    pub route: Option<AiRoute>,
    /// SHA-256, in hex, of the exact bytes to be sent (hidden values filled
    /// in), the target, the route, the project, `scope_revision` and `expires_at`.
    /// Approval must name it.
    pub digest: String,
    /// The scope revision the proposal was checked against. A change to the
    /// scope expires the action.
    #[ts(type = "number")]
    pub scope_revision: i64,
    /// Unix milliseconds after which it can no longer be approved.
    #[ts(type = "number")]
    pub expires_at: i64,
    pub state: AiActionState,
    pub outcome: Option<String>,
    /// The history entry the send created.
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
}

/// One entry of the chat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ChatEntry {
    pub id: u32,
    pub role: ChatRole,
    /// For an agent's entry, the agent's own name when Aegis knows it.
    pub author: Option<String>,
    pub text: String,
    /// Unix milliseconds.
    #[ts(type = "number")]
    pub at: i64,
    pub action: Option<AiAction>,
}

/// What the operator is looking at, sent with each message so Aelo can use it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ChatContext {
    /// The open tool tab, such as `history` or `repeater`.
    pub tool: String,
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
    /// A request as shown in an editor (Repeater), when one is open.
    pub request_text: Option<String>,
    pub target: Option<String>,
}

/// The chat of one project as the panel shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ChatView {
    pub entries: Vec<ChatEntry>,
    /// Aelo is waiting for the model.
    pub busy: bool,
    /// Cloud models and hosted agents may be used for this project (D10,
    /// T-15: off unless enabled).
    pub cloud_allowed: bool,
    /// Grows with every change, so the window can wait for the next one.
    pub revision: u32,
    /// Actions waiting for the operator.
    pub pending: u32,
    /// The hosted agent running for this project, by name, if any.
    pub agent: Option<String>,
    /// Aegis is still learning this project's older traffic for redaction;
    /// nothing goes to a model or agent until it has finished.
    pub preparing: Option<AiPreparing>,
}

/// How far Aegis has got learning a project's older traffic for redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AiPreparing {
    /// Older exchanges read so far.
    pub done: u32,
    /// Older exchanges to read, at most.
    pub total: u32,
}
