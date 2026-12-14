// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! `aegis-mcp`: MCP over stdio, forwarded to the running Aegis app.
//!
//! stdout carries the protocol, so logs go to stderr and never include tool
//! arguments or results.

mod bridge;
mod server;

use std::process::ExitCode;

use rmcp::{ServiceExt, transport::stdio};
use tracing::{Level, error};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Fixed level: dependency debug logs could echo protocol messages.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(Level::WARN)
        .with_ansi(false)
        .init();

    let handler = server::AegisMcp::new(std::env::var_os("XDG_RUNTIME_DIR"));
    match handler.serve(stdio()).await {
        Ok(service) => match service.waiting().await {
            Ok(_) => ExitCode::SUCCESS,
            Err(_) => {
                error!("MCP service task failed");
                ExitCode::FAILURE
            }
        },
        Err(_) => {
            error!("MCP session could not start");
            ExitCode::FAILURE
        }
    }
}
