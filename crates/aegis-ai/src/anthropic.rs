// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Anthropic's Messages API.

use serde_json::{Value, json};

use crate::{AiError, HttpCall, Provider, Reply, ToolCall, ToolSpec, Turn, join};

const VERSION: &str = "2023-06-01";
const MAX_TOKENS: u32 = 8192;

fn headers(provider: &Provider) -> Vec<(String, String)> {
    let mut headers = vec![
        ("content-type".to_owned(), "application/json".to_owned()),
        ("anthropic-version".to_owned(), VERSION.to_owned()),
    ];
    if let Some(key) = provider.api_key.as_deref().filter(|k| !k.is_empty()) {
        headers.push(("x-api-key".to_owned(), key.to_owned()));
    }
    headers
}

/// The API wants user and assistant messages to alternate, so neighbours with
/// the same role are merged into one message with several blocks.
fn push(messages: &mut Vec<Value>, role: &str, block: Value) {
    if let Some(last) = messages.last_mut()
        && last["role"] == role
        && let Some(content) = last["content"].as_array_mut()
    {
        content.push(block);
        return;
    }
    messages.push(json!({"role": role, "content": [block]}));
}

pub(crate) fn request(
    provider: &Provider,
    system: &str,
    turns: &[Turn],
    tools: &[ToolSpec],
) -> HttpCall {
    let mut messages = Vec::new();
    for turn in turns {
        match turn {
            Turn::User(text) => push(&mut messages, "user", json!({"type": "text", "text": text})),
            Turn::Assistant { text, calls } => {
                if !text.is_empty() {
                    push(
                        &mut messages,
                        "assistant",
                        json!({"type": "text", "text": text}),
                    );
                }
                for call in calls {
                    push(
                        &mut messages,
                        "assistant",
                        json!({"type": "tool_use", "id": call.id, "name": call.name, "input": call.arguments}),
                    );
                }
            }
            Turn::ToolResult {
                call_id, content, ..
            } => push(
                &mut messages,
                "user",
                json!({"type": "tool_result", "tool_use_id": call_id, "content": content}),
            ),
        }
    }
    let mut body = json!({
        "model": provider.model,
        "max_tokens": MAX_TOKENS,
        "system": system,
        "messages": messages,
    });
    if !tools.is_empty() {
        body["tools"] = tools
            .iter()
            .map(|t| json!({"name": t.name, "description": t.description, "input_schema": t.parameters}))
            .collect();
    }
    HttpCall {
        get: false,
        url: join(&provider.base_url, "/v1/messages"),
        headers: headers(provider),
        body: body.to_string().into_bytes(),
    }
}

pub(crate) fn reply(value: &Value) -> Result<Reply, AiError> {
    let blocks = value
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| AiError::Malformed("no content in the answer".to_owned()))?;
    let mut text = String::new();
    let mut calls = Vec::new();
    for block in blocks {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(part) = block.get("text").and_then(Value::as_str) {
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str(part);
                }
            }
            Some("tool_use") => {
                let id = block.get("id").and_then(Value::as_str);
                let name = block.get("name").and_then(Value::as_str);
                let (Some(id), Some(name)) = (id, name) else {
                    return Err(AiError::Malformed(
                        "a tool call has no id or name".to_owned(),
                    ));
                };
                calls.push(ToolCall {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    arguments: block.get("input").cloned().unwrap_or_else(|| json!({})),
                });
            }
            _ => {}
        }
    }
    Ok(Reply {
        text: text.trim().to_owned(),
        calls,
    })
}

pub(crate) fn models_request(provider: &Provider) -> HttpCall {
    HttpCall {
        get: true,
        url: join(&provider.base_url, "/v1/models"),
        headers: headers(provider),
        body: Vec::new(),
    }
}
