// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! WebSocket messages recorded on upgraded connections (work package B1),
//! read back for the UI.

use aegis_model::{ProjectId, WsMessageKind, WsMessagePage, WsMessageView};
use aegis_store::{StoredWsMessage, WsMessageKind as StoredKind};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use crate::live::blocking;
use crate::{Aegis, Result, from_store};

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
