// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! JSON-RPC 2.0 over newline-delimited JSON, as ACP uses on stdio.
//!
//! Lines longer than [`MAX_LINE`] close the connection: an agent cannot make
//! Aegis buffer without limit. Responses are matched to requests by id;
//! answers to unknown ids are dropped.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{mpsc, oneshot},
};

/// Longest message accepted from an agent.
pub(crate) const MAX_LINE: usize = 1024 * 1024;
/// Messages from the agent that may wait to be handled. With [`MAX_LINE`],
/// at most 32 MiB of an agent's output waits in Aegis (review L-2).
pub(crate) const QUEUE: usize = 32;
// Raw lines waiting, then parsed events waiting: 64 MiB at most (review L-2).
const _: () = assert!(MAX_LINE * QUEUE * 2 <= 64 * 1024 * 1024);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RpcError {
    #[error("the agent closed the connection")]
    Closed,
    #[error("the agent did not answer in time")]
    Timeout,
    #[error("the agent answered with error {code}: {message}")]
    Remote { code: i64, message: String },
    #[error("the agent sent something that is not JSON-RPC")]
    Malformed,
    #[error("could not write to the agent: {0}")]
    Io(String),
}

/// A message the agent started.
#[derive(Debug)]
pub(crate) enum Incoming {
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Notification {
        method: String,
        params: Value,
    },
}

/// Waiters by request id; `None` once the connection has closed.
type Pending = Arc<Mutex<Option<HashMap<u64, oneshot::Sender<Result<Value, RpcError>>>>>>;
type Writer = Box<dyn AsyncWrite + Send + Unpin>;

pub(crate) struct Rpc {
    writer: tokio::sync::Mutex<Writer>,
    next: AtomicU64,
    pending: Pending,
}

impl std::fmt::Debug for Rpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rpc").finish_non_exhaustive()
    }
}

/// The error text of a JSON-RPC error object, cut short.
fn remote(error: &Value) -> RpcError {
    RpcError::Remote {
        code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
        message: error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("no message")
            .chars()
            .take(300)
            .collect(),
    }
}

async fn read_loop<R: AsyncRead + Unpin>(reader: R, pending: Pending, tx: mpsc::Sender<Incoming>) {
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        let limit = u64::try_from(MAX_LINE).unwrap_or(u64::MAX) + 1;
        let n = match (&mut reader).take(limit).read_until(b'\n', &mut line).await {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 || (line.len() > MAX_LINE && line.last() != Some(&b'\n')) {
            break;
        }
        let Ok(message) = serde_json::from_slice::<Value>(&line) else {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            tracing::warn!("an agent sent a line that is not JSON; ignored");
            continue;
        };
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let id = message.get("id").cloned().filter(|v| !v.is_null());
        match (method, id) {
            (Some(method), Some(id)) => {
                let params = message.get("params").cloned().unwrap_or(Value::Null);
                if tx
                    .send(Incoming::Request { id, method, params })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            (Some(method), None) => {
                let params = message.get("params").cloned().unwrap_or(Value::Null);
                if tx
                    .send(Incoming::Notification { method, params })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            (None, Some(id)) => {
                let Some(id) = id.as_u64() else { continue };
                let waiter = pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_mut()
                    .and_then(|p| p.remove(&id));
                if let Some(waiter) = waiter {
                    let answer = match (message.get("result"), message.get("error")) {
                        (_, Some(error)) => Err(remote(error)),
                        (Some(result), None) => Ok(result.clone()),
                        (None, None) => Err(RpcError::Malformed),
                    };
                    let _ = waiter.send(answer);
                }
            }
            (None, None) => {}
        }
    }
    // Everyone still waiting learns the connection is gone.
    let waiting = pending
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    for (_, waiter) in waiting.into_iter().flatten() {
        let _ = waiter.send(Err(RpcError::Closed));
    }
}

impl Rpc {
    /// Starts reading. Messages the agent starts arrive on the receiver.
    pub(crate) fn start<R, W>(reader: R, writer: W) -> (Arc<Self>, mpsc::Receiver<Incoming>)
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let (tx, rx) = mpsc::channel(QUEUE);
        tokio::spawn(read_loop(reader, pending.clone(), tx));
        (
            Arc::new(Self {
                writer: tokio::sync::Mutex::new(Box::new(writer)),
                next: AtomicU64::new(1),
                pending,
            }),
            rx,
        )
    }

    async fn write(&self, message: &Value) -> Result<(), RpcError> {
        let mut bytes = serde_json::to_vec(message).map_err(|_| RpcError::Malformed)?;
        bytes.push(b'\n');
        let mut writer = self.writer.lock().await;
        writer
            .write_all(&bytes)
            .await
            .map_err(|e| RpcError::Io(e.to_string()))?;
        writer
            .flush()
            .await
            .map_err(|e| RpcError::Io(e.to_string()))
    }

    /// Sends a request and waits for its answer, at most `timeout` when given.
    pub(crate) async fn call(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Value, RpcError> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        match self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            Some(pending) => pending.insert(id, tx),
            None => return Err(RpcError::Closed),
        };
        let sent = self
            .write(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        if let Err(e) = sent {
            self.forget(id);
            return Err(e);
        }
        let answer = match timeout {
            Some(limit) => match tokio::time::timeout(limit, rx).await {
                Ok(answer) => answer,
                Err(_) => {
                    self.forget(id);
                    return Err(RpcError::Timeout);
                }
            },
            None => rx.await,
        };
        answer.unwrap_or(Err(RpcError::Closed))
    }

    fn forget(&self, id: u64) {
        if let Some(pending) = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            pending.remove(&id);
        }
    }

    /// Whether the agent's side has closed.
    pub(crate) fn is_closed(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    pub(crate) async fn notify(&self, method: &str, params: Value) -> Result<(), RpcError> {
        self.write(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
            .await
    }

    /// Answers a request the agent made.
    pub(crate) async fn respond(
        &self,
        id: Value,
        result: Result<Value, (i64, &str)>,
    ) -> Result<(), RpcError> {
        let message = match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, message)) => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
            }
        };
        self.write(&message).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};

    #[tokio::test]
    async fn requests_get_their_own_answers_and_overlong_lines_close() {
        let (client, agent) = duplex(1 << 16);
        let (client_r, client_w) = tokio::io::split(client);
        let (agent_r, mut agent_w) = tokio::io::split(agent);
        let (rpc, _incoming) = Rpc::start(client_r, client_w);
        let echo = tokio::spawn(async move {
            let mut lines = BufReader::new(agent_r).lines();
            let line = lines.next_line().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            let id = request["id"].clone();
            let answer = json!({"jsonrpc": "2.0", "id": id, "result": {"echo": request["params"]}});
            agent_w
                .write_all(format!("{answer}\n").as_bytes())
                .await
                .unwrap();
            // Then a line far over the limit.
            let long = vec![b'a'; MAX_LINE + 10];
            let _ = agent_w.write_all(&long).await;
        });
        let answer = rpc
            .call("ping", json!({"n": 1}), Some(Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(answer["echo"]["n"], 1);
        echo.await.unwrap();
        // The read loop may still be draining the long line; once closed, calls fail at once.
        for _ in 0..50 {
            if rpc.is_closed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(rpc.is_closed());
        let closed = rpc
            .call("more", json!({}), Some(Duration::from_secs(5)))
            .await;
        assert_eq!(closed, Err(RpcError::Closed));
    }
}
