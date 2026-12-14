// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Kiro, the AI assistant: model settings, chat entries and the actions that
//! wait for the operator's approval (D10, D11, D18).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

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
    /// The endpoint is on this machine or a private network address, written
    /// as a literal. Anything else is treated as a cloud service (D10).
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

/// Every model and which one Kiro uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AiSettings {
    pub models: Vec<AiModel>,
    pub active: Option<String>,
}

/// Who wrote a chat entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    User,
    Kiro,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AiActionState {
    /// Waits for the operator.
    Pending,
    /// Approved and carried out.
    Done,
    /// Approved, but carrying it out failed (for example out of scope).
    Failed,
    Rejected,
}

/// An action Kiro proposed. Nothing happens until the operator approves this
/// exact content: approval names the digest shown, and a different digest is
/// refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AiAction {
    pub id: u32,
    pub kind: AiActionKind,
    /// One line, such as `POST https://app.test/login`.
    pub title: String,
    /// The exact request or rule that would be used.
    pub detail: String,
    /// SHA-256 of `detail` and the target, in hex.
    pub digest: String,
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
    pub text: String,
    /// Unix milliseconds.
    #[ts(type = "number")]
    pub at: i64,
    pub action: Option<AiAction>,
}

/// What the operator is looking at, sent with each message so Kiro can use it.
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
    /// Kiro is waiting for the model.
    pub busy: bool,
    /// Cloud models may be used for this project (D10: off unless enabled).
    pub cloud_allowed: bool,
}
