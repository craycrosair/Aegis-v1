// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Client side of the agent socket. Unix socket only; it reaches nothing else.

use std::{ffi::OsStr, time::Duration};

use aegis_ipc::{FrameError, Request, Response, SOCKET_NAME, read_frame, socket_dir, write_frame};
use aegis_model::{AGENT_CONTRACT_VERSION, AegisError, AgentStatus, ErrorCode};
use tokio::net::UnixStream;

/// Bound on the status exchange, so a hung app cannot hang the agent.
const DEADLINE: Duration = Duration::from_millis(1500);
/// Reads of a large history take longer.
const READ_DEADLINE: Duration = Duration::from_secs(15);

fn error(code: ErrorCode, message: &str) -> AegisError {
    AegisError {
        code,
        message: message.to_owned(),
    }
}

pub(crate) async fn query_status(runtime_dir: Option<&OsStr>) -> Result<AgentStatus, AegisError> {
    let request = Request::Status {
        contract_version: AGENT_CONTRACT_VERSION,
    };
    match call(runtime_dir, &request, DEADLINE).await? {
        Response::Status { status } => Ok(status),
        _ => Err(error(ErrorCode::Internal, "Aegis sent an unexpected reply")),
    }
}

/// A read or a proposal; the app answers with text for the agent.
pub(crate) async fn query_text(
    runtime_dir: Option<&OsStr>,
    request: &Request,
) -> Result<String, AegisError> {
    match call(runtime_dir, request, READ_DEADLINE).await? {
        Response::Text { text } => Ok(text),
        _ => Err(error(ErrorCode::Internal, "Aegis sent an unexpected reply")),
    }
}

async fn call(
    runtime_dir: Option<&OsStr>,
    request: &Request,
    deadline: Duration,
) -> Result<Response, AegisError> {
    tokio::time::timeout(deadline, exchange(runtime_dir, request))
        .await
        .unwrap_or_else(|_| {
            Err(error(
                ErrorCode::AppNotRunning,
                "Aegis did not answer in time",
            ))
        })
}

async fn exchange(runtime_dir: Option<&OsStr>, request: &Request) -> Result<Response, AegisError> {
    let dir = socket_dir(runtime_dir).ok_or_else(|| {
        error(
            ErrorCode::AppNotRunning,
            "XDG_RUNTIME_DIR is not set, so the agent channel is unavailable",
        )
    })?;
    let mut stream = UnixStream::connect(dir.join(SOCKET_NAME))
        .await
        .map_err(|_| {
            error(
                ErrorCode::AppNotRunning,
                "Aegis is not running. Start the Aegis desktop app and retry.",
            )
        })?;

    // Refuse to talk to a socket served by another user.
    let peer = stream
        .peer_cred()
        .map_err(|_| error(ErrorCode::Internal, "cannot identify the socket owner"))?;
    if peer.uid() != rustix::process::geteuid().as_raw() {
        return Err(error(
            ErrorCode::PermissionDenied,
            "the agent socket belongs to another user",
        ));
    }

    // The app may hang up at either step, for example while closing.
    let reply = match write_frame(&mut stream, request).await {
        Ok(()) => read_frame::<_, Response>(&mut stream).await,
        Err(e) => Err(e),
    };
    match reply {
        Ok(Response::Error { error }) => Err(error),
        Ok(reply) => Ok(reply),
        Err(FrameError::Io(_)) => Err(error(
            ErrorCode::AppNotRunning,
            "Aegis closed the connection without replying. Retry shortly.",
        )),
        Err(_) => Err(error(
            ErrorCode::Internal,
            "Aegis sent an unreadable reply; check that app and bridge versions match",
        )),
    }
}
