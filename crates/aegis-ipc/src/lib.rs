// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Agent IPC protocol types, framing, and socket path helpers.
//!
//! This crate performs framing and path resolution only; it never opens or binds sockets.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aegis_model::{AegisError, AgentStatus};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum permitted IPC frame payload size in bytes (64 KiB).
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// How long the app takes at most to answer a request. The bridge waits
/// longer, so it always hears the app's reason.
pub const ANSWER_DEADLINE: Duration = Duration::from_secs(25);

/// Unix socket filename under the runtime directory.
pub const SOCKET_NAME: &str = "agent.sock";

/// Lock filename used to coordinate exclusive binding of the agent socket.
pub const LOCK_NAME: &str = "agent.lock";

/// Names one agent session Aegis hosts, so its requests reach that session's
/// project and no other. Made by Aegis, valid while the session runs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Grant(pub String);

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Grant(..)")
    }
}

/// Requests sent from `aegis-mcp` to the desktop app.
///
/// Reads of the project the operator shared, and proposals. No message can
/// approve, send, change scope or widen access: a proposal becomes a card the
/// operator decides in the Aegis window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status {
        contract_version: u32,
    },
    /// The shared project's name, scope and proxy.
    Project {
        contract_version: u32,
    },
    /// Captured history of the shared project.
    History {
        contract_version: u32,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        status: Option<u16>,
        #[serde(default)]
        limit: Option<u32>,
    },
    /// One captured exchange.
    Exchange {
        contract_version: u32,
        id: i64,
    },
    CheckScope {
        contract_version: u32,
        url: String,
    },
    /// A request for the operator to approve. Sends nothing.
    ProposeRequest {
        contract_version: u32,
        target: String,
        request: String,
        #[serde(default)]
        why: Option<String>,
        #[serde(default)]
        http2: bool,
    },
    ActionStatus {
        contract_version: u32,
        action_id: u32,
    },
    /// Any of the above, from an agent Aegis hosts: about the project its
    /// session belongs to, whatever is shared with other agents. Not nested.
    Granted {
        contract_version: u32,
        grant: Grant,
        request: Box<Request>,
    },
}

impl Request {
    /// The contract version the sender speaks.
    #[must_use]
    pub const fn contract_version(&self) -> u32 {
        match self {
            Self::Status { contract_version }
            | Self::Project { contract_version }
            | Self::History {
                contract_version, ..
            }
            | Self::Exchange {
                contract_version, ..
            }
            | Self::CheckScope {
                contract_version, ..
            }
            | Self::ProposeRequest {
                contract_version, ..
            }
            | Self::ActionStatus {
                contract_version, ..
            }
            | Self::Granted {
                contract_version, ..
            } => *contract_version,
        }
    }
}

/// Responses sent from the desktop app to `aegis-mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status {
        status: AgentStatus,
    },
    /// A read or a proposal, as text for the agent.
    Text {
        text: String,
    },
    Error {
        error: AegisError,
    },
}

/// Errors produced while reading or writing length-prefixed JSON frames.
#[derive(Debug, Error)]
pub enum FrameError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame length {0} bytes exceeds maximum")]
    TooLarge(usize),
    #[error("empty frame (length 0)")]
    Empty,
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Serializes `value` as JSON and writes a length-prefixed frame (`u32` BE + payload),
/// rejecting oversized payloads before writing any bytes, then flushes `w`.
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    value: &T,
) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(value)?;
    if payload.is_empty() {
        return Err(FrameError::Empty);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&payload).await?;
    w.flush().await?;
    Ok(())
}

/// Reads a `u32` big-endian length prefix and JSON payload into `T`.
///
/// Rejects zero-length frames and lengths exceeding [`MAX_FRAME_BYTES`] before
/// allocating the payload buffer.
pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    r: &mut R,
) -> Result<T, FrameError> {
    let mut len_buf = [0_u8; 4];
    r.read_exact(&mut len_buf).await?;

    let len_u32 = u32::from_be_bytes(len_buf);
    if len_u32 == 0 {
        return Err(FrameError::Empty);
    }
    let len = usize::try_from(len_u32).map_err(|_| FrameError::TooLarge(usize::MAX))?;
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }

    let mut payload = vec![0_u8; len];
    r.read_exact(&mut payload).await?;
    let value = serde_json::from_slice(&payload)?;
    Ok(value)
}

/// Returns `<runtime_dir>/aegis` only when `runtime_dir` is set, non-empty, and absolute.
///
/// Never falls back to `/tmp`.
#[must_use]
pub fn socket_dir(runtime_dir: Option<&OsStr>) -> Option<PathBuf> {
    let raw = runtime_dir?;
    if raw.is_empty() {
        return None;
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return None;
    }
    Some(path.join("aegis"))
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use aegis_model::{AGENT_CONTRACT_VERSION, ErrorCode};
    use tokio::io::duplex;

    use super::*;

    async fn write_raw_frame(w: &mut tokio::io::DuplexStream, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).expect("test payload fits in u32");
        w.write_all(&len.to_be_bytes()).await.expect("write length");
        w.write_all(bytes).await.expect("write payload");
        w.flush().await.expect("flush");
    }

    #[tokio::test]
    async fn round_trip_request_and_responses() {
        let (mut client, mut server) = duplex(4096);

        let req = Request::Status {
            contract_version: AGENT_CONTRACT_VERSION,
        };
        write_frame(&mut client, &req).await.expect("write request");
        let decoded_req: Request = read_frame(&mut server).await.expect("read request");
        assert_eq!(decoded_req, req);

        let ok_resp = Response::Status {
            status: AgentStatus {
                app_version: "0.1.0".to_owned(),
                contract_version: AGENT_CONTRACT_VERSION,
                shared_project: Some("acme".to_owned()),
            },
        };
        write_frame(&mut server, &ok_resp)
            .await
            .expect("write ok response");
        let decoded_ok: Response = read_frame(&mut client).await.expect("read ok response");
        assert_eq!(decoded_ok, ok_resp);

        let err_resp = Response::Error {
            error: AegisError {
                code: ErrorCode::NoSharedProject,
                message: "no project shared".to_owned(),
            },
        };
        write_frame(&mut server, &err_resp)
            .await
            .expect("write err response");
        let decoded_err: Response = read_frame(&mut client).await.expect("read err response");
        assert_eq!(decoded_err, err_resp);
    }

    #[tokio::test]
    async fn oversize_length_rejected_without_allocation() {
        let (mut client, mut server) = duplex(64);
        client
            .write_all(&u32::MAX.to_be_bytes())
            .await
            .expect("write huge length");
        client.flush().await.expect("flush");
        drop(client);

        let err = read_frame::<_, Request>(&mut server)
            .await
            .expect_err("huge length must fail");
        assert!(matches!(err, FrameError::TooLarge(n) if n == u32::MAX as usize));

        let (mut client2, mut server2) = duplex(64);
        let just_over = u32::try_from(MAX_FRAME_BYTES + 1).expect("MAX_FRAME_BYTES + 1 fits u32");
        client2
            .write_all(&just_over.to_be_bytes())
            .await
            .expect("write MAX_FRAME_BYTES + 1");
        client2.flush().await.expect("flush");
        drop(client2);

        let err2 = read_frame::<_, Request>(&mut server2)
            .await
            .expect_err("MAX_FRAME_BYTES + 1 must fail");
        assert!(matches!(err2, FrameError::TooLarge(n) if n == MAX_FRAME_BYTES + 1));
    }

    #[tokio::test]
    async fn write_frame_rejects_oversize_before_writing() {
        let (mut client, mut server) = duplex(64);
        let oversize = Response::Error {
            error: AegisError {
                code: ErrorCode::Internal,
                message: "x".repeat(MAX_FRAME_BYTES),
            },
        };

        let err = write_frame(&mut client, &oversize)
            .await
            .expect_err("oversize payload must be rejected");
        assert!(matches!(err, FrameError::TooLarge(n) if n > MAX_FRAME_BYTES));
        drop(client);

        let mut buf = [0_u8; 16];
        let read_bytes = server.read(&mut buf).await.expect("read eof");
        assert_eq!(read_bytes, 0);
    }

    #[tokio::test]
    async fn zero_length_rejected() {
        let (mut client, mut server) = duplex(64);
        client
            .write_all(&0_u32.to_be_bytes())
            .await
            .expect("write zero length");
        client.flush().await.expect("flush");
        drop(client);

        let err = read_frame::<_, Request>(&mut server)
            .await
            .expect_err("zero length must fail");
        assert!(matches!(err, FrameError::Empty));
    }

    #[tokio::test]
    async fn truncated_frame_rejected() {
        let (mut client, mut server) = duplex(64);
        client
            .write_all(&10_u32.to_be_bytes())
            .await
            .expect("write length");
        client.write_all(b"abcd").await.expect("write partial body");
        client.flush().await.expect("flush");
        drop(client);

        let err = read_frame::<_, Request>(&mut server)
            .await
            .expect_err("truncated payload must fail");
        assert!(
            matches!(err, FrameError::Io(ref io_err) if io_err.kind() == ErrorKind::UnexpectedEof)
        );
    }

    #[tokio::test]
    async fn invalid_json_rejected() {
        let (mut client, mut server) = duplex(256);
        write_raw_frame(&mut client, b"{not valid json").await;
        drop(client);

        let err = read_frame::<_, Request>(&mut server)
            .await
            .expect_err("invalid json must fail");
        assert!(matches!(err, FrameError::Json(_)));
    }

    #[tokio::test]
    async fn unknown_request_type_rejected() {
        let (mut client, mut server) = duplex(256);
        write_raw_frame(&mut client, br#"{"type":"approve","operation_id":"1"}"#).await;
        drop(client);

        let err = read_frame::<_, Request>(&mut server)
            .await
            .expect_err("unknown request type must fail");
        assert!(matches!(err, FrameError::Json(_)));
    }

    #[tokio::test]
    async fn unknown_field_in_request_rejected() {
        let (mut client, mut server) = duplex(256);
        write_raw_frame(
            &mut client,
            br#"{"type":"status","contract_version":0,"extra":true}"#,
        )
        .await;
        drop(client);

        let err = read_frame::<_, Request>(&mut server)
            .await
            .expect_err("unknown field in Request must fail");
        assert!(matches!(err, FrameError::Json(_)));
    }

    #[test]
    fn a_grant_is_not_printed() {
        let request = Request::Granted {
            contract_version: AGENT_CONTRACT_VERSION,
            grant: Grant("t0ken".to_owned()),
            request: Box::new(Request::Project {
                contract_version: AGENT_CONTRACT_VERSION,
            }),
        };
        assert!(!format!("{request:?}").contains("t0ken"));
        let wire = serde_json::to_string(&request).expect("encode");
        assert!(wire.contains("t0ken"));
        assert_eq!(
            serde_json::from_str::<Request>(&wire).expect("decode"),
            request
        );
    }

    #[test]
    fn socket_dir_cases() {
        assert_eq!(socket_dir(None), None);
        assert_eq!(socket_dir(Some(OsStr::new(""))), None);
        assert_eq!(socket_dir(Some(OsStr::new("relative"))), None);
        assert_eq!(socket_dir(Some(OsStr::new("a/b"))), None);
        assert_eq!(socket_dir(Some(OsStr::new("."))), None);
        assert_eq!(
            socket_dir(Some(OsStr::new("/run/user/1000"))),
            Some(PathBuf::from("/run/user/1000/aegis"))
        );
        assert_eq!(
            socket_dir(Some(OsStr::new("/run/user/1000/"))),
            Some(PathBuf::from("/run/user/1000/aegis"))
        );
    }
}
