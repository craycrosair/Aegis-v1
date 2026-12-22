// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! `aegis-mcp`: MCP over stdio, forwarded to the running Aegis app.
//!
//! stdout carries the protocol, so logs go to stderr and never include tool
//! arguments or results.

mod bridge;
mod server;

use std::process::ExitCode;

use rmcp::{ServiceExt, transport::stdio};
use tracing::{Level, error};

const HELP: &str = "aegis-mcp: Model Context Protocol bridge to a running Aegis window

USAGE:
    aegis-mcp              Speak MCP on standard input and output.
    aegis-mcp --version    Print the version and exit.
    aegis-mcp --help       Show this help.

An MCP client such as Claude Code starts aegis-mcp with no arguments. Calls
go to the running Aegis window over $XDG_RUNTIME_DIR/aegis/agent.sock.";

/// What the command line asks for. Any argument other than these is refused,
/// so a typo is never taken as the start of an MCP session.
#[derive(Debug, PartialEq, Eq)]
enum Cli {
    Serve,
    Version,
    Help,
    Unknown(String),
}

fn cli<I: IntoIterator<Item = String>>(args: I) -> Cli {
    let mut args = args.into_iter();
    match (args.next(), args.next()) {
        (None, _) => Cli::Serve,
        (Some(a), None) if a == "-V" || a == "--version" => Cli::Version,
        (Some(a), None) if a == "-h" || a == "--help" => Cli::Help,
        (Some(a), _) => Cli::Unknown(a),
    }
}

/// Answers `--version`, `--help` or a bad argument before any session
/// starts; only then may stdout carry anything but the protocol.
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn answer_without_session(cli: Cli) -> Option<ExitCode> {
    match cli {
        Cli::Serve => None,
        Cli::Version => {
            println!("aegis-mcp {}", env!("CARGO_PKG_VERSION"));
            Some(ExitCode::SUCCESS)
        }
        Cli::Help => {
            println!("{HELP}");
            Some(ExitCode::SUCCESS)
        }
        Cli::Unknown(arg) => {
            eprintln!("aegis-mcp: unknown argument {arg}\n\n{HELP}");
            Some(ExitCode::from(2))
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if let Some(code) = answer_without_session(cli(std::env::args().skip(1))) {
        return code;
    }

    // Fixed level: dependency debug logs could echo protocol messages.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(Level::WARN)
        .with_ansi(false)
        .init();

    let handler = server::AegisMcp::new(
        std::env::var_os("XDG_RUNTIME_DIR"),
        std::env::var(aegis_model::AGENT_GRANT_VARIABLE)
            .ok()
            .filter(|g| !g.is_empty())
            .map(aegis_ipc::Grant),
    );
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

#[cfg(test)]
mod tests {
    use super::*;

    fn cli_of(list: &[&str]) -> Cli {
        cli(list.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn version_and_help_are_answered_without_an_mcp_session() {
        assert_eq!(cli_of(&[]), Cli::Serve);
        assert_eq!(cli_of(&["--version"]), Cli::Version);
        assert_eq!(cli_of(&["-V"]), Cli::Version);
        assert_eq!(cli_of(&["--help"]), Cli::Help);
        assert_eq!(cli_of(&["-h"]), Cli::Help);
        assert_eq!(cli_of(&["--verison"]), Cli::Unknown("--verison".into()));
        assert_eq!(
            cli_of(&["--version", "extra"]),
            Cli::Unknown("--version".into())
        );
        assert!(HELP.contains("--version"));
    }
}
