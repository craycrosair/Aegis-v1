// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! OpenAI-style `/chat/completions`, as Ollama, LM Studio, vLLM, llama.cpp,
//! OpenAI, OpenRouter and others speak it.

use serde_json::{Value, json};

use crate::{AiError, HttpCall, Provider, Reply, ToolCall, ToolSpec, Turn, join};

fn headers(provider: &Provider) -> Vec<(String, String)> {
    let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
    if let Some(key) = provider.api_key.as_deref().filter(|k| !k.is_empty()) {
        headers.push(("authorization".to_owned(), format!("Bearer {key}")));
    }
    headers
}

pub(crate) fn request(
    provider: &Provider,
    system: &str,
    turns: &[Turn],
    tools: &[ToolSpec],
) -> HttpCall {
    let mut messages = vec![json!({"role": "system", "content": system})];
    for turn in turns {
        messages.push(match turn {
            Turn::User(text) => json!({"role": "user", "content": text}),
            Turn::Assistant { text, calls } if calls.is_empty() => {
                json!({"role": "assistant", "content": text})
            }
            Turn::Assistant { text, calls } => json!({
                "role": "assistant",
                "content": if text.is_empty() { Value::Null } else { Value::String(text.clone()) },
                "tool_calls": calls.iter().map(|c| json!({
                    "id": c.id,
                    "type": "function",
                    "function": {"name": c.name, "arguments": c.arguments.to_string()},
                })).collect::<Vec<_>>(),
            }),
            Turn::ToolResult {
                call_id,
                name,
                content,
            } => json!({"role": "tool", "tool_call_id": call_id, "name": name, "content": content}),
        });
    }
    let mut body = json!({
        "model": provider.model,
        "messages": messages,
        "stream": false,
    });
    if !tools.is_empty() {
        body["tools"] = tools
            .iter()
            .map(|t| {
                json!({"type": "function", "function": {
                    "name": t.name, "description": t.description, "parameters": t.parameters,
                }})
            })
            .collect();
    }
    HttpCall {
        get: false,
        url: join(&provider.base_url, "/chat/completions"),
        headers: headers(provider),
        body: body.to_string().into_bytes(),
    }
}

pub(crate) fn reply(value: &Value) -> Result<Reply, AiError> {
    let message = value
        .pointer("/choices/0/message")
        .ok_or_else(|| AiError::Malformed("no message in the answer".to_owned()))?;
    let text = message
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let mut calls = Vec::new();
    if let Some(list) = message.get("tool_calls").and_then(Value::as_array) {
        for (index, call) in list.iter().enumerate() {
            let function = call
                .get("function")
                .ok_or_else(|| AiError::Malformed("a tool call has no function".to_owned()))?;
            let name = function
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| AiError::Malformed("a tool call has no name".to_owned()))?;
            // Most servers send a JSON string; some (older Ollama) send an object.
            let arguments = match function.get("arguments") {
                Some(Value::String(text)) if text.trim().is_empty() => json!({}),
                Some(Value::String(text)) => serde_json::from_str(text).map_err(|_| {
                    AiError::Malformed(format!("arguments for {name} are not JSON"))
                })?,
                Some(other) => other.clone(),
                None => json!({}),
            };
            let id = call
                .get("id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("call_{index}"), str::to_owned);
            calls.push(ToolCall {
                id,
                name: name.to_owned(),
                arguments,
            });
        }
    }
    Ok(Reply { text, calls })
}

pub(crate) fn models_request(provider: &Provider) -> HttpCall {
    HttpCall {
        get: true,
        url: join(&provider.base_url, "/models"),
        headers: headers(provider),
        body: Vec::new(),
    }
}
