// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Shared Aegis domain and wire types. This crate performs no I/O.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Current version of the local agent IPC contract.
pub const AGENT_CONTRACT_VERSION: u32 = 1;

/// The variable that gives `aegis-mcp` the token of the agent session Aegis
/// hosts, so it reaches that session's project and no other.
pub const AGENT_GRANT_VARIABLE: &str = "AEGIS_AGENT_GRANT";

/// Basic application identity exposed to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AppInfo {
    pub name: String,
    pub version: String,
}

/// Status returned by the desktop app over the agent IPC socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct AgentStatus {
    pub app_version: String,
    pub contract_version: u32,
    pub shared_project: Option<String>,
}

/// Runtime state of the desktop app's local agent socket listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum BridgeState {
    Listening,
    Disabled,
}

/// Detailed status of the agent IPC bridge for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct BridgeStatus {
    pub state: BridgeState,
    pub detail: Option<String>,
}

/// Stable machine-readable error codes shared across the IPC and UI boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    AppNotRunning,
    NoSharedProject,
    PermissionDenied,
    OutOfScope,
    LimitExceeded,
    NotFound,
    ApprovalRequired,
    InvalidInput,
    Internal,
    Network,
    Tls,
    Timeout,
    Cancelled,
}

impl ErrorCode {
    /// Returns the `snake_case` wire name matching serde serialisation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppNotRunning => "app_not_running",
            Self::NoSharedProject => "no_shared_project",
            Self::PermissionDenied => "permission_denied",
            Self::OutOfScope => "out_of_scope",
            Self::LimitExceeded => "limit_exceeded",
            Self::NotFound => "not_found",
            Self::ApprovalRequired => "approval_required",
            Self::InvalidInput => "invalid_input",
            Self::Internal => "internal",
            Self::Network => "network",
            Self::Tls => "tls",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Structured error returned by Aegis over IPC boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AegisError {
    pub code: ErrorCode,
    pub message: String,
}

mod ai;
mod capture;
mod project;
mod session;
mod upstream;

pub use ai::*;
pub use capture::*;
pub use project::*;
pub use session::*;
pub use upstream::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_as_str_matches_serde_for_every_variant() {
        let variants = [
            ErrorCode::AppNotRunning,
            ErrorCode::NoSharedProject,
            ErrorCode::PermissionDenied,
            ErrorCode::OutOfScope,
            ErrorCode::LimitExceeded,
            ErrorCode::NotFound,
            ErrorCode::ApprovalRequired,
            ErrorCode::InvalidInput,
            ErrorCode::Internal,
            ErrorCode::Network,
            ErrorCode::Tls,
            ErrorCode::Timeout,
            ErrorCode::Cancelled,
        ];

        for variant in variants {
            let expected = match variant {
                ErrorCode::AppNotRunning => "app_not_running",
                ErrorCode::NoSharedProject => "no_shared_project",
                ErrorCode::PermissionDenied => "permission_denied",
                ErrorCode::OutOfScope => "out_of_scope",
                ErrorCode::LimitExceeded => "limit_exceeded",
                ErrorCode::NotFound => "not_found",
                ErrorCode::ApprovalRequired => "approval_required",
                ErrorCode::InvalidInput => "invalid_input",
                ErrorCode::Internal => "internal",
                ErrorCode::Network => "network",
                ErrorCode::Tls => "tls",
                ErrorCode::Timeout => "timeout",
                ErrorCode::Cancelled => "cancelled",
            };
            assert_eq!(variant.as_str(), expected);

            let json = serde_json::to_string(&variant).expect("ErrorCode should serialize");
            assert_eq!(json, format!("\"{}\"", variant.as_str()));

            let parsed: ErrorCode =
                serde_json::from_str(&json).expect("ErrorCode should deserialize");
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn agent_status_rejects_unknown_fields() {
        let json =
            r#"{"app_version":"0.1.0","contract_version":0,"shared_project":null,"extra":1}"#;
        let parsed = serde_json::from_str::<AgentStatus>(json);
        assert!(parsed.is_err());
    }

    #[test]
    fn bridge_state_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&BridgeState::Listening).expect("serialize"),
            "\"listening\""
        );
        assert_eq!(
            serde_json::to_string(&BridgeState::Disabled).expect("serialize"),
            "\"disabled\""
        );
    }
}
