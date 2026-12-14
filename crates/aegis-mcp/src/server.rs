// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The MCP surface: exactly one read-only tool.

use std::{borrow::Cow, ffi::OsString, sync::Arc};

use aegis_model::{AegisError, ErrorCode};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
        Implementation, JsonObject, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
        ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
};
use serde_json::{Value, json};

use crate::bridge;

pub(crate) const TOOL_STATUS: &str = "aegis_status";

const INSTRUCTIONS: &str = "Aegis is a local web security testing workbench for authorised \
testing. This bridge currently exposes only aegis_status, which reports whether the Aegis \
desktop app is running. It cannot send requests, read traffic or approve anything.";

const VERSIONS: &[ProtocolVersion] =
    &[ProtocolVersion::V_2025_11_25, ProtocolVersion::V_2026_07_28];

#[derive(Debug)]
pub(crate) struct AegisMcp {
    runtime_dir: Option<OsString>,
}

impl AegisMcp {
    pub(crate) fn new(runtime_dir: Option<OsString>) -> Self {
        Self { runtime_dir }
    }
}

fn object(value: Value) -> Arc<JsonObject> {
    match value {
        Value::Object(map) => Arc::new(map),
        _ => Arc::default(),
    }
}

fn status_tool() -> Tool {
    let input = object(json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    }));
    let output = object(json!({
        "type": "object",
        "properties": {
            "app_version": { "type": "string" },
            "contract_version": { "type": "integer" },
            "shared_project": { "type": ["string", "null"] }
        },
        "required": ["app_version", "contract_version", "shared_project"],
        "additionalProperties": false
    }));
    Tool::new(
        TOOL_STATUS,
        "Report whether the Aegis desktop app is running, its version, and which project is \
         shared with the agent (currently always none). Read-only.",
        input,
    )
    .with_raw_output_schema(output)
    .with_annotations(
        ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    )
}

/// Tool failures are results, not protocol errors, so the model can read the
/// stable code.
fn failure(error: &AegisError) -> CallToolResult {
    let body = json!({ "code": error.code.as_str(), "message": error.message });
    CallToolResult::error(vec![ContentBlock::text(body.to_string())])
}

impl ServerHandler for AegisMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("aegis", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(VERSIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(vec![status_tool()])
            .with_ttl_ms(0)
            .with_cache_scope(CacheScope::Private))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if request.name != TOOL_STATUS {
            return Err(ErrorData::invalid_params("unknown tool", None));
        }
        if request.arguments.is_some_and(|args| !args.is_empty()) {
            return Ok(failure(&AegisError {
                code: ErrorCode::InvalidInput,
                message: "aegis_status takes no arguments".to_owned(),
            })
            .into());
        }
        let result = match bridge::query_status(self.runtime_dir.as_deref()).await {
            Ok(status) => match serde_json::to_value(status) {
                Ok(value) => CallToolResult::structured(value),
                Err(_) => failure(&AegisError {
                    code: ErrorCode::Internal,
                    message: "could not encode the status".to_owned(),
                }),
            },
            Err(error) => failure(&error),
        };
        Ok(result.into())
    }
}
