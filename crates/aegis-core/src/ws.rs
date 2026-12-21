// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! WebSocket messages recorded on upgraded connections (work package B1),
//! read back for the UI.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use aegis_model::{
    ErrorCode, ProjectId, WsMessageKind, WsMessagePage, WsMessageView, WsReplayMessage,
    WsReplayView,
};
use aegis_net::CancellationToken;
use aegis_proxy::repeater::RepeaterError;
use aegis_proxy::{WsReplay, WsReplayRequest, WsSendKind, ws_replay_open};
use aegis_store::{StoredWsMessage, WsMessageKind as StoredKind};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use crate::capture::StoreRecorder;
use crate::live::{blocking, replay_text};
use crate::{Aegis, Result, error, from_store};

/// Replays one project may have open at once.
pub(crate) const MAX_OPEN_REPLAYS: usize = 4;

struct Slot {
    project: ProjectId,
    source: i64,
    replay: Arc<WsReplay>,
}

/// The engine's open WebSocket replays.
#[derive(Default)]
pub(crate) struct WsReplays {
    next: AtomicU64,
    slots: Mutex<HashMap<u64, Slot>>,
}

impl std::fmt::Debug for WsReplays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsReplays")
            .field("open", &self.lock().len())
            .finish_non_exhaustive()
    }
}

impl WsReplays {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Slot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes every replay of a project that is archived or deleted.
    /// Dropping a replay cancels its connection.
    pub(crate) fn forget(&self, id: &ProjectId) {
        self.lock().retain(|_, s| s.project != *id);
    }

    /// Closes every replay, at shutdown.
    pub(crate) fn close_all(&self) {
        self.lock().clear();
    }
}

fn replay_view(replay: u64, source: i64, r: &WsReplay) -> WsReplayView {
    let ended = r.ended();
    WsReplayView {
        replay,
        source_exchange: source,
        exchange_id: r.exchange_id(),
        status: (r.status() != 0).then_some(r.status()),
        open: ended.is_none(),
        ended,
    }
}

/// Messages returned by one call when the caller asks for more.
const MAX_PAGE: u32 = 500;

fn view(m: StoredWsMessage) -> WsMessageView {
    let kind = match m.kind {
        StoredKind::Text => WsMessageKind::Text,
        StoredKind::Binary => WsMessageKind::Binary,
        StoredKind::Close => WsMessageKind::Close,
        StoredKind::Ping => WsMessageKind::Ping,
        StoredKind::Pong => WsMessageKind::Pong,
    };
    // A Close frame carries a two-byte status code, then a UTF-8 reason.
    let (close_code, body) = if kind == WsMessageKind::Close && m.payload.len() >= 2 {
        (
            Some(u16::from_be_bytes([m.payload[0], m.payload[1]])),
            &m.payload[2..],
        )
    } else {
        (None, &m.payload[..])
    };
    // A text message cut at the keep limit may end mid-character: show the
    // valid prefix as text rather than falling back to Base64.
    let text = match std::str::from_utf8(body) {
        Ok(t) => Some(t.to_owned()),
        Err(e) if m.truncated && e.error_len().is_none() => {
            Some(String::from_utf8_lossy(&body[..e.valid_up_to()]).into_owned())
        }
        Err(_) => None,
    };
    let base64 = text.is_none().then(|| B64.encode(body));
    WsMessageView {
        id: m.id,
        from_client: m.from_client,
        kind,
        text,
        base64,
        close_code,
        size: m.size,
        kept: m.payload.len() as u64,
        truncated: m.truncated,
        compressed: m.compressed,
        inflate_failed: m.inflate_failed,
        lost_before: m.lost_before,
        at: m.at,
    }
}

impl Aegis {
    /// Opens a WebSocket replay with the handshake of a recorded exchange,
    /// sent as recorded, after the scope admits its destination. A server
    /// that does not switch protocols is recorded and reported in `ended`.
    pub async fn ws_replay_open(&self, id: &ProjectId, exchange_id: i64) -> Result<WsReplayView> {
        let inner = self.inner()?.clone();
        let egress = inner
            .egress
            .clone()
            .map_err(|reason| error(ErrorCode::Network, reason))?;
        {
            // Ended replays of this project make room for new ones.
            let mut slots = inner.ws_replays.lock();
            slots.retain(|_, s| s.project != *id || s.replay.ended().is_none());
            if slots.values().filter(|s| s.project == *id).count() >= MAX_OPEN_REPLAYS {
                return Err(error(
                    ErrorCode::LimitExceeded,
                    format!(
                        "at most {MAX_OPEN_REPLAYS} WebSocket replays can be open at once; close one first"
                    ),
                ));
            }
        }
        let db = self.db(id)?;
        let reader = db.clone();
        let detail =
            blocking(move || reader.exchange_detail(exchange_id).map_err(from_store)).await?;
        let (text, _) = replay_text(&detail)?;
        let request = WsReplayRequest {
            scheme: detail.entry.scheme,
            host: detail.entry.host.clone(),
            port: detail.entry.port,
            handshake: text.into_bytes(),
            note: Some(format!("WebSocket replay of #{exchange_id}")),
        };
        let policy = self.policy(id)?;
        let recorder = Arc::new(StoreRecorder::new(db, inner.record_slots.clone()));
        let replay = ws_replay_open(
            &egress,
            &policy,
            recorder,
            &request,
            CancellationToken::new(),
        )
        .await
        .map_err(|e| match e {
            RepeaterError::OutOfScope(_) => error(ErrorCode::OutOfScope, e.to_string()),
            RepeaterError::Invalid(_) => error(ErrorCode::InvalidInput, e.to_string()),
            RepeaterError::Cancelled => error(ErrorCode::Cancelled, e.to_string()),
            RepeaterError::PolicyUnavailable | RepeaterError::Record(_) => {
                error(ErrorCode::Internal, e.to_string())
            }
        })?;
        let number = inner.ws_replays.next.fetch_add(1, Ordering::Relaxed) + 1;
        let view = replay_view(number, exchange_id, &replay);
        if view.open {
            inner.ws_replays.lock().insert(
                number,
                Slot {
                    project: id.clone(),
                    source: exchange_id,
                    replay: Arc::new(replay),
                },
            );
        }
        Ok(view)
    }

    fn replay_slot(&self, id: &ProjectId, replay: u64) -> Result<(i64, Arc<WsReplay>)> {
        let inner = self.inner()?;
        let slots = inner.ws_replays.lock();
        slots
            .get(&replay)
            .filter(|s| s.project == *id)
            .map(|s| (s.source, s.replay.clone()))
            .ok_or_else(|| error(ErrorCode::NotFound, "that WebSocket replay is closed"))
    }

    /// Sends one message on an open replay and records it.
    pub async fn ws_replay_send(
        &self,
        id: &ProjectId,
        replay: u64,
        message: WsReplayMessage,
    ) -> Result<WsReplayView> {
        let (source, open) = self.replay_slot(id, replay)?;
        let (kind, data) = if message.binary {
            let bytes = B64.decode(message.data.trim()).map_err(|_| {
                error(
                    ErrorCode::InvalidInput,
                    "a binary message is given in Base64",
                )
            })?;
            (WsSendKind::Binary, bytes)
        } else {
            (WsSendKind::Text, message.data.into_bytes())
        };
        open.send(kind, data)
            .await
            .map_err(|reason| error(ErrorCode::InvalidInput, reason))?;
        Ok(replay_view(replay, source, &open))
    }

    /// Where an open replay stands.
    pub fn ws_replay_status(&self, id: &ProjectId, replay: u64) -> Result<WsReplayView> {
        let (source, open) = self.replay_slot(id, replay)?;
        Ok(replay_view(replay, source, &open))
    }

    /// Closes a replay (a close frame with code 1000) and forgets it.
    pub async fn ws_replay_close(&self, id: &ProjectId, replay: u64) -> Result<WsReplayView> {
        let (source, open) = self.replay_slot(id, replay)?;
        open.close().await;
        self.inner()?.ws_replays.lock().remove(&replay);
        Ok(replay_view(replay, source, &open))
    }

    /// The WebSocket messages recorded for an exchange, oldest first, after
    /// the message id `after`.
    pub async fn ws_messages(
        &self,
        id: &ProjectId,
        exchange_id: i64,
        after: Option<i64>,
        limit: u32,
    ) -> Result<WsMessagePage> {
        let db = self.db(id)?;
        blocking(move || {
            let limit = limit.clamp(1, MAX_PAGE);
            let total = db.ws_message_count(exchange_id).map_err(from_store)?;
            let messages = db
                .ws_messages(exchange_id, after, limit)
                .map_err(from_store)?;
            let next = (messages.len() == limit as usize)
                .then(|| messages.last().map(|m| m.id))
                .flatten();
            Ok(WsMessagePage {
                messages: messages.into_iter().map(view).collect(),
                next,
                total,
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(kind: StoredKind, payload: &[u8], truncated: bool) -> StoredWsMessage {
        StoredWsMessage {
            id: 1,
            from_client: false,
            kind,
            payload: payload.to_vec(),
            size: payload.len() as u64,
            truncated,
            compressed: false,
            inflate_failed: false,
            lost_before: 0,
            at: 0,
        }
    }

    #[test]
    fn text_binary_and_close_read_as_people_expect() {
        let v = view(stored(StoredKind::Text, b"{\"op\":1}", false));
        assert_eq!(v.text.as_deref(), Some("{\"op\":1}"));
        assert!(v.base64.is_none());

        let v = view(stored(StoredKind::Binary, &[0xff, 0x00], false));
        assert_eq!(v.base64.as_deref(), Some("/wA="));
        assert!(v.text.is_none());

        let v = view(stored(
            StoredKind::Close,
            &[0x03, 0xe8, b'b', b'y', b'e'],
            false,
        ));
        assert_eq!(v.close_code, Some(1000));
        assert_eq!(v.text.as_deref(), Some("bye"));

        // "é" is two bytes; a cut after the first still reads as text.
        let v = view(stored(StoredKind::Text, &[b'a', 0xc3], true));
        assert_eq!(v.text.as_deref(), Some("a"));
    }
}
