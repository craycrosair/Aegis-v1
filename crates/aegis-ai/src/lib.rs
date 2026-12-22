// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Aelo's side of a conversation with a model: building requests in the two
//! wire formats Aegis supports, reading the answers, and running the tool loop.
//!
//! This crate performs no I/O. The engine passes in a [`Transport`] (which goes
//! through `aegis-net`'s service path) and a [`Toolbox`] (whose tools read the
//! project, or queue actions for the operator's approval). Nothing a model
//! returns can choose an endpoint, a key or a tool that the toolbox does not
//! offer.

mod anthropic;
mod openai;

use std::{fmt, future::Future, pin::Pin};

use aegis_model::AiProviderKind;
use serde_json::Value;

/// Upper bound on model round trips for one operator message.
pub const MAX_STEPS: usize = 8;
/// Bytes of one model response that are read.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// A boxed future, so the traits stay object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where and how to reach a model.
#[derive(Clone)]
pub struct Provider {
    pub kind: AiProviderKind,
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
}

/// The key is never printed.
impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provider")
            .field("kind", &self.kind)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "<set>"))
            .finish()
    }
}

/// One HTTP request the transport sends.
pub struct HttpCall {
    pub get: bool,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpCall")
            .field("get", &self.get)
            .field("url", &self.url)
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Sends [`HttpCall`]s. The engine's implementation applies the service
/// endpoint rules in `aegis-net`.
pub trait Transport: Send + Sync {
    /// Returns the status and body, or why nothing was received.
    fn send(&self, call: HttpCall) -> BoxFuture<'_, Result<(u16, Vec<u8>), String>>;
}

/// A tool the model may call.
#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    /// JSON Schema of the arguments.
    pub parameters: Value,
}

/// The tools of one conversation. A call returns text for the model.
pub trait Toolbox: Send + Sync {
    fn specs(&self) -> Vec<ToolSpec>;
    fn call<'a>(&'a self, name: &'a str, arguments: Value) -> BoxFuture<'a, String>;

    /// Whether what was just called waits for the operator. Asked once after
    /// each step: when it does, the run pauses instead of asking the model
    /// again, which could only wait or repeat itself.
    fn waits(&self) -> bool {
        false
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The model's last words; can be empty when it paused.
    pub text: String,
    /// It waits for the operator ([`Toolbox::waits`]). The conversation is
    /// whole, so another run goes on from it with the operator's decision.
    pub paused: bool,
}

/// One tool call the model asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

/// One turn of a conversation, independent of the wire format.
#[derive(Debug, Clone, PartialEq)]
pub enum Turn {
    User(String),
    Assistant {
        text: String,
        calls: Vec<ToolCall>,
    },
    ToolResult {
        call_id: String,
        name: String,
        content: String,
    },
}

/// What a model answered in one round trip.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    pub text: String,
    pub calls: Vec<ToolCall>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AiError {
    #[error("the model server could not be reached: {0}")]
    Transport(String),
    #[error("the model server answered {status}: {message}")]
    Status { status: u16, message: String },
    #[error("the model server's answer could not be read: {0}")]
    Malformed(String),
    #[error("Aelo stopped after {MAX_STEPS} steps without a final answer")]
    TooManySteps,
    /// The server says this model cannot call tools.
    #[error("the model cannot call tools: {0}")]
    ToolsUnsupported(String),
}

/// No tools: for a model that cannot call them.
#[derive(Debug, Clone, Copy)]
pub struct NoTools;

impl Toolbox for NoTools {
    fn specs(&self) -> Vec<ToolSpec> {
        Vec::new()
    }

    fn call<'a>(&'a self, name: &'a str, _arguments: Value) -> BoxFuture<'a, String> {
        Box::pin(async move { format!("Error: there is no tool called {name}") })
    }
}

/// Whether an error answer says the model cannot use tools (Ollama:
/// "… does not support tools"; others word it alike).
fn says_no_tools(status: u16, message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    matches!(status, 400 | 404 | 422 | 500)
        && m.contains("tool")
        && (m.contains("not support") || m.contains("unsupported") || m.contains("does not have"))
}

/// The request for one round trip.
#[must_use]
pub fn build_request(
    provider: &Provider,
    system: &str,
    turns: &[Turn],
    tools: &[ToolSpec],
) -> HttpCall {
    match provider.kind {
        AiProviderKind::Anthropic => anthropic::request(provider, system, turns, tools),
        AiProviderKind::Ollama | AiProviderKind::OpenaiCompatible => {
            openai::request(provider, system, turns, tools)
        }
    }
}

/// Reads the answer to [`build_request`].
pub fn parse_reply(kind: AiProviderKind, status: u16, body: &[u8]) -> Result<Reply, AiError> {
    if !(200..300).contains(&status) {
        return Err(AiError::Status {
            status,
            message: error_message(body),
        });
    }
    let value: Value =
        serde_json::from_slice(body).map_err(|e| AiError::Malformed(e.to_string()))?;
    match kind {
        AiProviderKind::Anthropic => anthropic::reply(&value),
        AiProviderKind::Ollama | AiProviderKind::OpenaiCompatible => openai::reply(&value),
    }
}

/// The request that lists the models a server offers.
#[must_use]
pub fn models_request(provider: &Provider) -> HttpCall {
    match provider.kind {
        AiProviderKind::Anthropic => anthropic::models_request(provider),
        AiProviderKind::Ollama | AiProviderKind::OpenaiCompatible => {
            openai::models_request(provider)
        }
    }
}

/// Model names from the answer to [`models_request`], sorted.
pub fn parse_models(status: u16, body: &[u8]) -> Result<Vec<String>, AiError> {
    if !(200..300).contains(&status) {
        return Err(AiError::Status {
            status,
            message: error_message(body),
        });
    }
    let value: Value =
        serde_json::from_slice(body).map_err(|e| AiError::Malformed(e.to_string()))?;
    // Both OpenAI-style servers and Anthropic answer `{"data": [{"id": ...}]}`.
    let mut names: Vec<String> = value
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| AiError::Malformed("no model list".to_owned()))?
        .iter()
        .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

/// A short reason from an error body, without echoing anything long.
fn error_message(body: &[u8]) -> String {
    let text = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/message")
                .or_else(|| v.get("error"))
                .or_else(|| v.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
    let text = text.trim();
    if text.is_empty() {
        return "no details".to_owned();
    }
    let mut short: String = text.chars().take(300).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    short
}

/// Runs one operator message to its final answer: asks the model, carries out
/// the tools it calls, and asks again until it answers without a tool call.
/// Every assistant turn and tool result is appended to `turns`, so a failure
/// part way keeps what was done.
pub async fn run(
    provider: &Provider,
    system: &str,
    turns: &mut Vec<Turn>,
    toolbox: &dyn Toolbox,
    transport: &dyn Transport,
) -> Result<Answer, AiError> {
    let specs = toolbox.specs();
    for _ in 0..MAX_STEPS {
        let call = build_request(provider, system, turns, &specs);
        let (status, body) = transport.send(call).await.map_err(AiError::Transport)?;
        let reply = match parse_reply(provider.kind, status, &body) {
            Err(AiError::Status { status, message })
                if !specs.is_empty() && says_no_tools(status, &message) =>
            {
                return Err(AiError::ToolsUnsupported(message));
            }
            other => other?,
        };
        turns.push(Turn::Assistant {
            text: reply.text.clone(),
            calls: reply.calls.clone(),
        });
        if reply.calls.is_empty() {
            return Ok(Answer {
                text: reply.text,
                paused: false,
            });
        }
        for call in reply.calls {
            let content = toolbox.call(&call.name, call.arguments).await;
            turns.push(Turn::ToolResult {
                call_id: call.id,
                name: call.name,
                content,
            });
        }
        if toolbox.waits() {
            return Ok(Answer {
                text: reply.text,
                paused: true,
            });
        }
    }
    Err(AiError::TooManySteps)
}

/// `base` without trailing slashes, then `path`.
fn join(base: &str, path: &str) -> String {
    format!("{}{path}", base.trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::json;

    use super::*;

    struct Scripted {
        answers: Mutex<Vec<(u16, Value)>>,
        seen: Mutex<Vec<Value>>,
    }

    impl Transport for Scripted {
        fn send(&self, call: HttpCall) -> BoxFuture<'_, Result<(u16, Vec<u8>), String>> {
            Box::pin(async move {
                self.seen
                    .lock()
                    .unwrap()
                    .push(serde_json::from_slice(&call.body).unwrap());
                let (status, body) = self.answers.lock().unwrap().remove(0);
                Ok((status, serde_json::to_vec(&body).unwrap()))
            })
        }
    }

    struct Echo;

    impl Toolbox for Echo {
        fn specs(&self) -> Vec<ToolSpec> {
            vec![ToolSpec {
                name: "check_scope",
                description: "Checks a URL.",
                parameters: json!({"type": "object", "properties": {"url": {"type": "string"}}}),
            }]
        }

        fn call<'a>(&'a self, name: &'a str, arguments: Value) -> BoxFuture<'a, String> {
            Box::pin(async move { format!("{name} {arguments}") })
        }
    }

    fn provider(kind: AiProviderKind) -> Provider {
        Provider {
            kind,
            base_url: "http://127.0.0.1:11434/v1/".to_owned(),
            model: "m".to_owned(),
            api_key: Some("k".to_owned()),
        }
    }

    #[tokio::test]
    async fn openai_tool_loop_runs_the_tool_and_returns_the_final_text() {
        let transport = Scripted {
            answers: Mutex::new(vec![
                (
                    200,
                    json!({"choices": [{"message": {"content": null, "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "check_scope", "arguments": "{\"url\":\"https://a.test/\"}"}}
                    ]}}]}),
                ),
                (
                    200,
                    json!({"choices": [{"message": {"content": "It is in scope."}}]}),
                ),
            ]),
            seen: Mutex::new(Vec::new()),
        };
        let mut turns = vec![Turn::User("is a.test in scope?".to_owned())];
        let answer = run(
            &provider(AiProviderKind::Ollama),
            "sys",
            &mut turns,
            &Echo,
            &transport,
        )
        .await
        .unwrap();
        assert_eq!(answer.text, "It is in scope.");
        assert!(!answer.paused);
        assert_eq!(turns.len(), 4);
        let second = &transport.seen.lock().unwrap()[1];
        let messages = second["messages"].as_array().unwrap();
        assert_eq!(messages[0]["role"], "system");
        assert_eq!(
            messages[2]["tool_calls"][0]["function"]["name"],
            "check_scope"
        );
        assert_eq!(messages[3]["role"], "tool");
        assert_eq!(messages[3]["tool_call_id"], "c1");
        assert!(
            messages[3]["content"]
                .as_str()
                .unwrap()
                .contains("https://a.test/")
        );
    }

    #[tokio::test]
    async fn anthropic_tool_loop_groups_results_in_one_user_message() {
        let transport = Scripted {
            answers: Mutex::new(vec![
                (
                    200,
                    json!({"content": [
                        {"type": "text", "text": "Checking."},
                        {"type": "tool_use", "id": "t1", "name": "check_scope", "input": {"url": "u1"}},
                        {"type": "tool_use", "id": "t2", "name": "check_scope", "input": {"url": "u2"}}
                    ], "stop_reason": "tool_use"}),
                ),
                (200, json!({"content": [{"type": "text", "text": "Done."}]})),
            ]),
            seen: Mutex::new(Vec::new()),
        };
        let mut turns = vec![Turn::User("check".to_owned())];
        let answer = run(
            &provider(AiProviderKind::Anthropic),
            "sys",
            &mut turns,
            &Echo,
            &transport,
        )
        .await
        .unwrap();
        assert_eq!(answer.text, "Done.");
        let second = &transport.seen.lock().unwrap()[1];
        assert_eq!(second["system"], "sys");
        let messages = second["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[1]["role"], "assistant");
        assert_eq!(messages[2]["role"], "user");
        let results = messages[2]["content"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[1]["tool_use_id"], "t2");
    }

    /// UR-2: after a step that waits for the operator, the model is not asked
    /// again, and the next run goes on from the same conversation.
    #[tokio::test]
    async fn a_step_that_waits_for_the_operator_pauses_the_run() {
        struct Waits;
        impl Toolbox for Waits {
            fn specs(&self) -> Vec<ToolSpec> {
                Echo.specs()
            }
            fn call<'a>(&'a self, _: &'a str, _: Value) -> BoxFuture<'a, String> {
                Box::pin(async { "queued".to_owned() })
            }
            fn waits(&self) -> bool {
                true
            }
        }
        let transport = Scripted {
            answers: Mutex::new(vec![
                (
                    200,
                    json!({"content": [
                        {"type": "text", "text": "Trying it."},
                        {"type": "tool_use", "id": "t1", "name": "check_scope", "input": {}}
                    ]}),
                ),
                (
                    200,
                    json!({"content": [{"type": "text", "text": "It works."}]}),
                ),
            ]),
            seen: Mutex::new(Vec::new()),
        };
        let provider = provider(AiProviderKind::Anthropic);
        let mut turns = vec![Turn::User("try".to_owned())];
        let answer = run(&provider, "sys", &mut turns, &Waits, &transport)
            .await
            .unwrap();
        assert!(answer.paused);
        assert_eq!(answer.text, "Trying it.");
        assert_eq!(transport.seen.lock().unwrap().len(), 1);
        turns.push(Turn::User("approved".to_owned()));
        let answer = run(&provider, "sys", &mut turns, &Waits, &transport)
            .await
            .unwrap();
        assert_eq!(answer.text, "It works.");
        assert!(!answer.paused);
    }

    #[test]
    fn errors_carry_the_servers_reason_and_status() {
        let error = parse_reply(
            AiProviderKind::OpenaiCompatible,
            401,
            br#"{"error":{"message":"Incorrect API key"}}"#,
        )
        .unwrap_err();
        assert_eq!(
            error,
            AiError::Status {
                status: 401,
                message: "Incorrect API key".to_owned()
            }
        );
        let error = parse_reply(
            AiProviderKind::Ollama,
            404,
            br#"{"error":"model 'x' not found"}"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("model 'x' not found"));
    }

    #[test]
    fn requests_use_the_right_paths_and_headers() {
        let openai = build_request(&provider(AiProviderKind::Ollama), "s", &[], &[]);
        assert_eq!(openai.url, "http://127.0.0.1:11434/v1/chat/completions");
        assert!(
            openai
                .headers
                .iter()
                .any(|(n, v)| n == "authorization" && v == "Bearer k")
        );
        let mut claude = provider(AiProviderKind::Anthropic);
        claude.base_url = "https://api.anthropic.com".to_owned();
        let call = build_request(&claude, "s", &[], &[]);
        assert_eq!(call.url, "https://api.anthropic.com/v1/messages");
        assert!(
            call.headers
                .iter()
                .any(|(n, v)| n == "x-api-key" && v == "k")
        );
        assert!(call.headers.iter().any(|(n, _)| n == "anthropic-version"));
        assert_eq!(
            models_request(&provider(AiProviderKind::Ollama)).url,
            "http://127.0.0.1:11434/v1/models"
        );
    }

    #[test]
    fn model_lists_are_read_sorted() {
        let names = parse_models(200, br#"{"data":[{"id":"b"},{"id":"a"},{"id":"b"}]}"#).unwrap();
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn the_key_is_not_printed() {
        assert!(!format!("{:?}", provider(AiProviderKind::Ollama)).contains("\"k\""));
    }
}
