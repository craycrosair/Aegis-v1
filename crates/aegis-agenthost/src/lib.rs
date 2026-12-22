// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Hosts the operator's own coding agents for the assistant panel (ADR-0043).
//!
//! - [`catalog`]: the four agents Aegis can start, found on `PATH`. Nothing
//!   outside the catalogue is started; arguments are fixed per agent.
//! - [`sandbox`]: bubblewrap. The agent sees its own install and sign-in
//!   folders, a private working folder and the agent socket's folder, and
//!   nothing else of the home folder. Its network is on.
//! - [`session`]: the Agent Client Protocol v1, client side, with no file
//!   system and no terminal offered to the agent.

pub mod catalog;
pub mod check;
mod rpc;
pub mod sandbox;
pub mod session;
pub mod signin;

pub use catalog::{AgentId, CATALOGUE, Found, Known};
pub use rpc::RpcError;
pub use sandbox::{Launch, SandboxError, preflight};
pub use session::{
    ASKING_MODES, Event, McpServer, Options, PermissionOption, PermissionRequest, Session,
    StartError, Update, asks, parse_update,
};
