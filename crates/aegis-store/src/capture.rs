// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Proxy and Repeater capture (M1): exchanges recorded attempt-first with their
//! bodies, then completed with the response; the detail view; intercept
//! settings; Repeater tabs.

use std::fmt;

use aegis_model::{RedirectFollow, RepeaterSettings, Scheme};
use rusqlite::{OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::{
    ExchangeSource, HistoryEntry, ProjectDb,
    error::{StoreError, map_sqlite_err},
    project_db::{HISTORY_COLUMN_COUNT, HISTORY_COLUMNS, RawHistoryRow, parse_db_bool, url_of},
};

/// Bytes of bodies a project keeps before recording stops storing them
/// (ADR-0014). Exchanges are still recorded, marked as not stored.
pub const PROJECT_BODY_CAP: i64 = 2 * 1024 * 1024 * 1024;

/// A body as captured: the bytes kept (content coding intact), the full size
/// on the wire, and whether the kept bytes are only the start.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CapturedBody {
    pub data: Vec<u8>,
    pub size: u64,
    pub truncated: bool,
}

impl fmt::Debug for CapturedBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedBody")
            .field("kept", &self.data.len())
            .field("size", &self.size)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// The request half, recorded before anything is sent upstream.
#[derive(Clone, PartialEq, Eq)]
pub struct CapturedRequest {
    pub source: ExchangeSource,
    pub started_at: i64,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub http_version: String,
    pub method: String,
    pub path: String,
    pub head: Vec<u8>,
    pub body: Option<CapturedBody>,
    pub in_scope: bool,
    /// The message as received, when it was edited before forwarding.
    pub original: Option<Vec<u8>>,
    pub note: Option<String>,
    /// URL, headers and decoded text body, for full-text search.
    pub search_text: String,
}

impl fmt::Debug for CapturedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedRequest")
            .field("source", &self.source)
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("head_len", &self.head.len())
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

/// The response half, or how the exchange failed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CapturedResponse {
    /// From the first byte received to the last byte passed on, holds included.
    pub duration_ms: Option<i64>,
    /// Time spent waiting in Intercept for the operator; `None` when never held.
    pub hold_ms: Option<i64>,
    pub remote_ip: Option<String>,
    /// The upstream proxy that carried it, by name (ADR-0044).
    pub upstream: Option<String>,
    pub http_version: Option<String>,
    pub status: Option<u16>,
    pub mime: Option<String>,
    pub head: Option<Vec<u8>>,
    pub body: Option<CapturedBody>,
    pub original: Option<Vec<u8>>,
    pub note: Option<String>,
    pub error: Option<String>,
    pub search_text: String,
}

impl fmt::Debug for CapturedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedResponse")
            .field("status", &self.status)
            .field("head_len", &self.head.as_ref().map(Vec::len))
            .field("body", &self.body)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// A stored body as read back.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredBody {
    pub data: Vec<u8>,
    pub size: u64,
    pub truncated: bool,
}

impl fmt::Debug for StoredBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredBody")
            .field("kept", &self.data.len())
            .field("size", &self.size)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Everything stored for one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeDetail {
    pub entry: HistoryEntry,
    pub request_head: Vec<u8>,
    pub request_body: Option<StoredBody>,
    pub response_head: Option<Vec<u8>>,
    pub response_body: Option<StoredBody>,
    pub original_request: Option<Vec<u8>>,
    pub original_response: Option<Vec<u8>>,
}

/// Whether the proxy holds requests and responses for the operator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InterceptSettings {
    pub requests: bool,
    pub responses: bool,
    /// WebSocket messages, both directions.
    pub websockets: bool,
}

/// HTTP version a Repeater tab sends with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeaterProtocol {
    Http1,
    Http2,
}

impl RepeaterProtocol {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::Http2 => "http2",
        }
    }
}

/// A Repeater tab, saved with the project.
#[derive(Clone, PartialEq, Eq)]
pub struct RepeaterTab {
    pub id: i64,
    pub position: i64,
    pub title: String,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub protocol: RepeaterProtocol,
    pub request: Vec<u8>,
    pub update_length: bool,
    pub last_exchange: Option<i64>,
}

impl fmt::Debug for RepeaterTab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepeaterTab")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("request_len", &self.request.len())
            .finish_non_exhaustive()
    }
}

/// Stores `body` unless the project's body cap is reached. Returns its key,
/// or `None` when it was not stored, and whether that was for lack of room.
fn store_body(
    tx: &rusqlite::Transaction<'_>,
    project: &str,
    body: &CapturedBody,
) -> Result<(Option<Vec<u8>>, bool), StoreError> {
    let hash = Sha256::digest(&body.data).to_vec();
    let exists: bool = tx
        .query_row("SELECT 1 FROM body WHERE sha256 = ?1", [&hash], |_| Ok(()))
        .optional()
        .map_err(map_sqlite_err)?
        .is_some();
    if exists {
        return Ok((Some(hash), false));
    }
    let kept = i64::try_from(body.data.len()).map_err(|_| StoreError::InvalidInput)?;
    let used: i64 = tx
        .query_row(
            "SELECT body_bytes FROM project WHERE id = ?1",
            [project],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    if used.saturating_add(kept) > PROJECT_BODY_CAP {
        return Ok((None, true));
    }
    let size = i64::try_from(body.size).map_err(|_| StoreError::InvalidInput)?;
    tx.execute(
        "INSERT INTO body (sha256, size, truncated, data) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![hash, size, i64::from(body.truncated), body.data],
    )
    .map_err(map_sqlite_err)?;
    tx.execute(
        "UPDATE project SET body_bytes = body_bytes + ?1 WHERE id = ?2",
        rusqlite::params![kept, project],
    )
    .map_err(map_sqlite_err)?;
    Ok((Some(hash), false))
}

fn join_note(a: Option<String>, b: Option<&str>) -> Option<String> {
    match (a, b) {
        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b.to_owned()),
        (None, None) => None,
    }
}

const FULL_NOTE: &str = "body not stored: project body storage is full";

impl ProjectDb {
    /// Records a request before it is sent (attempt-first, ADR-0014).
    pub fn begin_exchange(&self, request: &CapturedRequest) -> Result<i64, StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let project = self.id().as_str().to_owned();
        let (body_key, full) = match &request.body {
            Some(body) if body.size > 0 => store_body(&tx, &project, body)?,
            _ => (None, false),
        };
        let body_size = request.body.as_ref().map_or(0, |b| b.size);
        let request_size = u64::try_from(request.head.len())
            .ok()
            .and_then(|h| h.checked_add(body_size))
            .and_then(|s| i64::try_from(s).ok())
            .ok_or(StoreError::InvalidInput)?;
        let note = join_note(request.note.clone(), full.then_some(FULL_NOTE));
        tx.execute(
            "INSERT INTO exchange (
                source, started_at, scheme, host, port, http_version, method, path,
                request_size, request_head, request_body, in_scope, note, original_request, tool
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            rusqlite::params![
                request.source.columns().0,
                request.started_at,
                request.scheme.as_str(),
                request.host,
                i64::from(request.port),
                request.http_version,
                request.method,
                request.path,
                request_size,
                request.head,
                body_key,
                i64::from(request.in_scope),
                note,
                request.original,
                request.source.columns().1,
            ],
        )
        .map_err(map_sqlite_err)?;
        let id = tx.last_insert_rowid();
        let url = url_of(request.scheme, &request.host, request.port, &request.path);
        tx.execute(
            "INSERT INTO exchange_url_fts (rowid, url) VALUES (?1, ?2)",
            rusqlite::params![id, url],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "INSERT INTO exchange_text_fts (rowid, text) VALUES (?1, ?2)",
            rusqlite::params![id, request.search_text],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(id)
    }

    /// Adds the response, or the error, to a recorded request.
    pub fn complete_exchange(
        &self,
        id: i64,
        response: &CapturedResponse,
    ) -> Result<(), StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let project = self.id().as_str().to_owned();
        let existing: Option<(Option<String>, Option<String>)> = tx
            .query_row(
                "SELECT note, remote_ip FROM exchange WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((note, remote_ip)) = existing else {
            return Err(StoreError::NotFound);
        };
        let (body_key, full) = match &response.body {
            Some(body) if body.size > 0 => store_body(&tx, &project, body)?,
            _ => (None, false),
        };
        let response_size = match (&response.head, &response.body) {
            (None, _) => None,
            (Some(head), body) => Some(
                u64::try_from(head.len())
                    .ok()
                    .and_then(|h| h.checked_add(body.as_ref().map_or(0, |b| b.size)))
                    .and_then(|s| i64::try_from(s).ok())
                    .ok_or(StoreError::InvalidInput)?,
            ),
        };
        let note = join_note(
            join_note(note, response.note.as_deref()),
            full.then_some(FULL_NOTE),
        );
        tx.execute(
            "UPDATE exchange SET duration_ms = ?1, remote_ip = ?2,
                http_version = COALESCE(?3, http_version), status = ?4, mime = ?5,
                response_head = ?6, response_body = ?7, response_size = ?8,
                original_response = ?9, note = ?10, error = ?11, hold_ms = ?13,
                upstream = COALESCE(?14, upstream)
             WHERE id = ?12",
            rusqlite::params![
                response.duration_ms,
                response.remote_ip.clone().or(remote_ip),
                response.http_version,
                response.status.map(i64::from),
                response.mime,
                response.head,
                body_key,
                response_size,
                response.original,
                note,
                response.error,
                id,
                response.hold_ms.filter(|ms| *ms >= 0),
                response.upstream,
            ],
        )
        .map_err(map_sqlite_err)?;
        if !response.search_text.is_empty() {
            // A contentless index cannot be appended to: add a second entry
            // for the response under a mapped id and search both.
            tx.execute(
                "INSERT INTO exchange_text_fts (rowid, text) VALUES (?1, ?2)",
                rusqlite::params![response_text_rowid(id), response.search_text],
            )
            .map_err(map_sqlite_err)?;
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    /// One exchange's history row, without reading its messages or bodies.
    pub fn exchange_entry(&self, id: i64) -> Result<HistoryEntry, StoreError> {
        let reader = self.lock_reader()?;
        let sql = format!("SELECT {HISTORY_COLUMNS} FROM exchange e WHERE e.id = ?1");
        let raw = reader
            .query_row(&sql, [id], RawHistoryRow::from_row)
            .optional()
            .map_err(map_sqlite_err)?
            .ok_or(StoreError::NotFound)?;
        raw.into_history_entry()
    }

    /// Everything stored for one exchange.
    pub fn exchange_detail(&self, id: i64) -> Result<ExchangeDetail, StoreError> {
        let reader = self.lock_reader()?;
        let sql = format!(
            "SELECT {HISTORY_COLUMNS}, e.request_head, e.request_body, e.response_head,
                e.response_body, e.original_request, e.original_response
             FROM exchange e WHERE e.id = ?1"
        );
        type Row = (
            RawHistoryRow,
            Vec<u8>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
        );
        let n = HISTORY_COLUMN_COUNT;
        let row: Option<Row> = reader
            .query_row(&sql, [id], |row| {
                Ok((
                    RawHistoryRow::from_row(row)?,
                    row.get(n)?,
                    row.get(n + 1)?,
                    row.get(n + 2)?,
                    row.get(n + 3)?,
                    row.get(n + 4)?,
                    row.get(n + 5)?,
                ))
            })
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((
            raw,
            request_head,
            request_key,
            response_head,
            response_key,
            original_request,
            original_response,
        )) = row
        else {
            return Err(StoreError::NotFound);
        };
        let body = |key: Option<Vec<u8>>| -> Result<Option<StoredBody>, StoreError> {
            let Some(key) = key else { return Ok(None) };
            reader
                .query_row(
                    "SELECT data, size, truncated FROM body WHERE sha256 = ?1",
                    [key],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sqlite_err)?
                .map(|(data, size, truncated)| {
                    Ok(StoredBody {
                        data,
                        size: u64::try_from(size).map_err(|_| StoreError::Corrupt)?,
                        truncated: parse_db_bool(truncated)?,
                    })
                })
                .transpose()
        };
        Ok(ExchangeDetail {
            entry: raw.into_history_entry()?,
            request_head,
            request_body: body(request_key)?,
            response_head,
            response_body: body(response_key)?,
            original_request,
            original_response,
        })
    }

    pub fn body_bytes_used(&self) -> Result<i64, StoreError> {
        let reader = self.lock_reader()?;
        reader
            .query_row(
                "SELECT body_bytes FROM project WHERE id = ?1",
                [self.id().as_str()],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)
    }

    pub fn intercept_settings(&self) -> Result<InterceptSettings, StoreError> {
        let reader = self.lock_reader()?;
        let (requests, responses, websockets): (i64, i64, i64) = reader
            .query_row(
                "SELECT requests, responses, websockets FROM intercept_settings WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(map_sqlite_err)?;
        Ok(InterceptSettings {
            requests: parse_db_bool(requests)?,
            responses: parse_db_bool(responses)?,
            websockets: parse_db_bool(websockets)?,
        })
    }

    pub fn set_intercept_settings(&self, settings: InterceptSettings) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        writer
            .execute(
                "UPDATE intercept_settings SET requests = ?1, responses = ?2, websockets = ?3 \
                 WHERE id = 1",
                rusqlite::params![
                    i64::from(settings.requests),
                    i64::from(settings.responses),
                    i64::from(settings.websockets)
                ],
            )
            .map_err(map_sqlite_err)?;
        Ok(())
    }

    /// How Repeater follows redirects. A value outside the schema's checks
    /// reads as corrupt.
    pub fn repeater_settings(&self) -> Result<RepeaterSettings, StoreError> {
        let reader = self.lock_reader()?;
        let (follow, cookies): (String, i64) = reader
            .query_row(
                "SELECT follow, cookies FROM repeater_settings WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(map_sqlite_err)?;
        Ok(RepeaterSettings {
            follow: RedirectFollow::parse(&follow).ok_or(StoreError::Corrupt)?,
            cookies: parse_db_bool(cookies)?,
        })
    }

    pub fn set_repeater_settings(&self, settings: RepeaterSettings) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        writer
            .execute(
                "UPDATE repeater_settings SET follow = ?1, cookies = ?2 WHERE id = 1",
                rusqlite::params![settings.follow.as_str(), i64::from(settings.cookies)],
            )
            .map_err(map_sqlite_err)?;
        Ok(())
    }

    pub fn repeater_tabs(&self) -> Result<Vec<RepeaterTab>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare(
                "SELECT id, position, title, scheme, host, port, protocol, request, update_length,
                    last_exchange FROM repeater_tab ORDER BY position, id",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Vec<u8>>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut tabs = Vec::new();
        for row in rows {
            let (
                id,
                position,
                title,
                scheme,
                host,
                port,
                protocol,
                request,
                update_length,
                last_exchange,
            ) = row.map_err(map_sqlite_err)?;
            tabs.push(RepeaterTab {
                id,
                position,
                title,
                scheme: match scheme.as_str() {
                    "http" => Scheme::Http,
                    "https" => Scheme::Https,
                    _ => return Err(StoreError::Corrupt),
                },
                host,
                port: u16::try_from(port).map_err(|_| StoreError::Corrupt)?,
                protocol: match protocol.as_str() {
                    "http1" => RepeaterProtocol::Http1,
                    "http2" => RepeaterProtocol::Http2,
                    _ => return Err(StoreError::Corrupt),
                },
                request,
                update_length: parse_db_bool(update_length)?,
                last_exchange,
            });
        }
        Ok(tabs)
    }

    /// Inserts a tab when `tab.id` is 0, otherwise updates it. Returns its id.
    pub fn save_repeater_tab(&self, tab: &RepeaterTab) -> Result<i64, StoreError> {
        if tab.port == 0 || tab.host.is_empty() || tab.request.len() > 16 * 1024 * 1024 {
            return Err(StoreError::InvalidInput);
        }
        let writer = self.lock_writer()?;
        let params = rusqlite::params![
            tab.position,
            tab.title,
            tab.scheme.as_str(),
            tab.host,
            i64::from(tab.port),
            tab.protocol.as_str(),
            tab.request,
            i64::from(tab.update_length),
            tab.last_exchange,
        ];
        if tab.id == 0 {
            writer
                .execute(
                    "INSERT INTO repeater_tab (position, title, scheme, host, port, protocol, request,
                        update_length, last_exchange) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params,
                )
                .map_err(map_sqlite_err)?;
            Ok(writer.last_insert_rowid())
        } else {
            let mut all: Vec<&dyn rusqlite::ToSql> = params.to_vec();
            all.push(&tab.id);
            let updated = writer
                .execute(
                    "UPDATE repeater_tab SET position = ?1, title = ?2, scheme = ?3, host = ?4,
                        port = ?5, protocol = ?6, request = ?7, update_length = ?8,
                        last_exchange = ?9 WHERE id = ?10",
                    all.as_slice(),
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(tab.id)
        }
    }

    /// Notes the exchange a tab last sent and nothing else, so an edit saved
    /// while the send waited stays. A tab closed meanwhile is left closed;
    /// returns whether it was still there.
    pub fn set_repeater_last_exchange(&self, id: i64, exchange: i64) -> Result<bool, StoreError> {
        let updated = self
            .lock_writer()?
            .execute(
                "UPDATE repeater_tab SET last_exchange = ?1 WHERE id = ?2",
                [exchange, id],
            )
            .map_err(map_sqlite_err)?;
        Ok(updated > 0)
    }

    pub fn delete_repeater_tab(&self, id: i64) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let deleted = writer
            .execute("DELETE FROM repeater_tab WHERE id = ?1", [id])
            .map_err(map_sqlite_err)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }
}

/// The text index has one row per exchange for the request (rowid = id) and
/// one for the response at `-id`, so both halves are searchable.
pub(crate) const fn response_text_rowid(id: i64) -> i64 {
    -id
}
