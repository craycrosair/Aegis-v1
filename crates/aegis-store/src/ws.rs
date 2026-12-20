// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! WebSocket messages, stored with the exchange that upgraded to WebSocket.

use rusqlite::OptionalExtension;

use crate::{
    ProjectDb,
    error::{StoreError, map_sqlite_err},
};

/// Largest payload one stored message keeps.
pub const MAX_WS_PAYLOAD: usize = 1024 * 1024;
/// Most messages one page of [`ProjectDb::ws_messages`] returns.
pub const MAX_WS_PAGE: u32 = 1000;

/// A message's kind, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsMessageKind {
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl WsMessageKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Binary => "binary",
            Self::Close => "close",
            Self::Ping => "ping",
            Self::Pong => "pong",
        }
    }

    fn from_db(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "text" => Self::Text,
            "binary" => Self::Binary,
            "close" => Self::Close,
            "ping" => Self::Ping,
            "pong" => Self::Pong,
            _ => return Err(StoreError::Corrupt),
        })
    }
}

/// One WebSocket message to store or as stored.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredWsMessage {
    /// 0 for one not stored yet.
    pub id: i64,
    pub from_client: bool,
    pub kind: WsMessageKind,
    pub payload: Vec<u8>,
    pub size: u64,
    pub truncated: bool,
    pub compressed: bool,
    pub inflate_failed: bool,
    pub lost_before: u32,
    pub at: i64,
}

impl std::fmt::Debug for StoredWsMessage {
    // Payloads can carry session tokens; keep them out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredWsMessage")
            .field("id", &self.id)
            .field("from_client", &self.from_client)
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("kept", &self.payload.len())
            .finish_non_exhaustive()
    }
}

type Row = (i64, i64, String, Vec<u8>, i64, i64, i64, i64, i64, i64);

impl ProjectDb {
    /// Stores one message of the exchange `exchange_id`. The payload is cut
    /// to [`MAX_WS_PAYLOAD`] and marked truncated if it was longer.
    pub fn add_ws_message(
        &self,
        exchange_id: i64,
        message: &StoredWsMessage,
    ) -> Result<i64, StoreError> {
        let keep = message.payload.len().min(MAX_WS_PAYLOAD);
        let truncated = message.truncated || message.payload.len() > keep;
        let writer = self.lock_writer()?;
        writer
            .execute(
                "INSERT INTO ws_message
                   (exchange_id, from_client, kind, payload, size, truncated, compressed,
                    inflate_failed, lost_before, at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                rusqlite::params![
                    exchange_id,
                    message.from_client,
                    message.kind.as_str(),
                    &message.payload[..keep],
                    i64::try_from(message.size).unwrap_or(i64::MAX),
                    truncated,
                    message.compressed,
                    message.inflate_failed,
                    message.lost_before,
                    message.at,
                ],
            )
            .map_err(map_sqlite_err)?;
        Ok(writer.last_insert_rowid())
    }

    /// Messages of one exchange in the order they were seen, after the
    /// message id `after` (exclusive), at most `limit` (capped at
    /// [`MAX_WS_PAGE`]).
    pub fn ws_messages(
        &self,
        exchange_id: i64,
        after: Option<i64>,
        limit: u32,
    ) -> Result<Vec<StoredWsMessage>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT id, from_client, kind, payload, size, truncated, compressed,
                        inflate_failed, lost_before, at
                   FROM ws_message
                  WHERE exchange_id = ?1 AND id > ?2
                  ORDER BY id
                  LIMIT ?3",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(
                rusqlite::params![exchange_id, after.unwrap_or(0), limit.clamp(1, MAX_WS_PAGE)],
                |r| -> rusqlite::Result<Row> {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                    ))
                },
            )
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, from_client, kind, payload, size, truncated, compressed, failed, lost, at) =
                row.map_err(map_sqlite_err)?;
            out.push(StoredWsMessage {
                id,
                from_client: from_client == 1,
                kind: WsMessageKind::from_db(&kind)?,
                payload,
                size: u64::try_from(size).map_err(|_| StoreError::Corrupt)?,
                truncated: truncated == 1,
                compressed: compressed == 1,
                inflate_failed: failed == 1,
                lost_before: u32::try_from(lost).unwrap_or(u32::MAX),
                at,
            });
        }
        Ok(out)
    }

    /// How many messages an exchange has.
    pub fn ws_message_count(&self, exchange_id: i64) -> Result<i64, StoreError> {
        let reader = self.lock_reader()?;
        reader
            .query_row(
                "SELECT COUNT(*) FROM ws_message WHERE exchange_id = ?1",
                [exchange_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)
    }

    /// Adds a line to an exchange's note (kept to 2000 characters), such as
    /// what its WebSocket recording came to.
    pub fn append_exchange_note(&self, exchange_id: i64, line: &str) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let note: Option<Option<String>> = writer
            .query_row(
                "SELECT note FROM exchange WHERE id = ?1",
                [exchange_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(note) = note else {
            return Err(StoreError::NotFound);
        };
        let joined = match note {
            Some(n) if !n.is_empty() => format!("{n}; {line}"),
            _ => line.to_owned(),
        };
        let joined: String = joined.chars().take(2000).collect();
        writer
            .execute(
                "UPDATE exchange SET note = ?1 WHERE id = ?2",
                rusqlite::params![joined, exchange_id],
            )
            .map_err(map_sqlite_err)?;
        Ok(())
    }
}
