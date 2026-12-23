// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use aegis_model::{
    HostKind, ProjectId, ProjectSettings, RuleAction, Scheme, ScopeRule, ScopeRuleInput,
};
use rusqlite::{
    Connection, OptionalExtension, TransactionBehavior, params_from_iter, types::Value,
};

use crate::{
    annotation::Highlight,
    db::{open_reader, run_check_pragma},
    error::{StoreError, map_sqlite_err},
};

const MAX_HISTORY_LIMIT: u32 = 500;

pub(crate) const HISTORY_COLUMNS: &str = "e.id, coalesce(e.tool, e.source), e.redirect_of, e.started_at, e.duration_ms, \
    e.scheme, e.host, e.port, e.remote_ip, e.http_version, e.method, e.path, \
    e.status, e.mime, e.request_size, e.response_size, e.in_scope, e.error, e.note, \
    (e.original_request IS NOT NULL OR e.original_response IS NOT NULL), e.comment, e.highlight, \
    (SELECT group_concat(tag, char(31)) FROM \
        (SELECT tag FROM exchange_tag WHERE exchange_id = e.id ORDER BY tag)), e.hold_ms, e.upstream";

/// Columns in [`HISTORY_COLUMNS`]; a query that selects more reads them from here on.
pub(crate) const HISTORY_COLUMN_COUNT: usize = 25;

/// Origin of a recorded HTTP exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeSource {
    Proxy,
    Repeater,
    Operation,
    Import,
    Intruder,
    Scanner,
    Sequencer,
    Crawler,
}

impl ExchangeSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Repeater => "repeater",
            Self::Operation => "operation",
            Self::Import => "import",
            Self::Intruder => "intruder",
            Self::Scanner => "scanner",
            Self::Sequencer => "sequencer",
            Self::Crawler => "crawler",
        }
    }

    /// The `source` and `tool` columns this origin is stored as.
    pub(crate) const fn columns(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Intruder | Self::Scanner | Self::Sequencer | Self::Crawler => {
                ("repeater", Some(self.as_str()))
            }
            other => (other.as_str(), None),
        }
    }

    fn from_db(value: &str) -> Result<Self, StoreError> {
        match value {
            "proxy" => Ok(Self::Proxy),
            "repeater" => Ok(Self::Repeater),
            "operation" => Ok(Self::Operation),
            "import" => Ok(Self::Import),
            "intruder" => Ok(Self::Intruder),
            "scanner" => Ok(Self::Scanner),
            "sequencer" => Ok(Self::Sequencer),
            "crawler" => Ok(Self::Crawler),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// An HTTP exchange to record in a project database (headers and metadata only).
#[derive(Clone, PartialEq, Eq)]
pub struct NewExchange {
    pub source: ExchangeSource,
    pub started_at: i64,
    pub duration_ms: Option<i64>,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub remote_ip: Option<String>,
    pub http_version: String,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub mime: Option<String>,
    pub request_head: Vec<u8>,
    pub response_head: Option<Vec<u8>>,
    pub response_size: Option<i64>,
    pub in_scope: bool,
    pub error: Option<String>,
}

impl fmt::Debug for NewExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewExchange")
            .field("source", &self.source)
            .field("started_at", &self.started_at)
            .field("duration_ms", &self.duration_ms)
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("remote_ip", &self.remote_ip)
            .field("http_version", &self.http_version)
            .field("method", &self.method)
            .field("status", &self.status)
            .field("mime", &self.mime)
            .field("request_head_len", &self.request_head.len())
            .field(
                "response_head_len",
                &self.response_head.as_ref().map(Vec::len),
            )
            .field("response_size", &self.response_size)
            .field("in_scope", &self.in_scope)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Filter criteria for [`ProjectDb::history`]. All populated fields are ANDed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryFilter {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub path_prefix: Option<String>,
    pub url_contains: Option<String>,
    /// MIME type prefix, such as `text/html` or `image/`.
    pub mime: Option<String>,
    pub in_scope: Option<bool>,
    /// Status class: 1 to 5 for 1xx to 5xx.
    pub status_class: Option<u8>,
    /// Full-text search over the URL, headers and text bodies; at least
    /// three characters.
    pub text: Option<String>,
    /// Carries this tag (exact match).
    pub tag: Option<String>,
    pub highlight: Option<Highlight>,
    /// Has a comment, a highlight or a tag (true), or none of them (false).
    pub annotated: Option<bool>,
    /// Made by this tool, or captured by the proxy.
    pub source: Option<ExchangeSource>,
    /// Any of these sources; empty for any.
    pub sources: Vec<ExchangeSource>,
    /// Every source but this one, those a later version adds included.
    pub not_source: Option<ExchangeSource>,
}

/// Keyset pagination cursor returned by [`ProjectDb::history`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryCursor {
    kind: CursorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CursorKind {
    Time { started_at: i64, id: i64 },
    Id(i64),
}

impl HistoryCursor {
    /// An opaque form the UI can hand back unchanged.
    #[must_use]
    pub fn to_token(&self) -> String {
        match self.kind {
            CursorKind::Time { started_at, id } => format!("t{started_at}.{id}"),
            CursorKind::Id(id) => format!("i{id}"),
        }
    }

    /// Reads a token made by [`HistoryCursor::to_token`]. Anything else is
    /// refused rather than guessed at.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        let kind = if let Some(rest) = token.strip_prefix('t') {
            let (started_at, id) = rest.split_once('.')?;
            CursorKind::Time {
                started_at: started_at.parse().ok()?,
                id: id.parse().ok()?,
            }
        } else {
            CursorKind::Id(token.strip_prefix('i')?.parse().ok()?)
        };
        Some(Self { kind })
    }
}

/// Metadata-only history row returned by [`ProjectDb::history`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub id: i64,
    pub source: ExchangeSource,
    pub redirect_of: Option<i64>,
    pub started_at: i64,
    pub duration_ms: Option<i64>,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub remote_ip: Option<String>,
    pub http_version: String,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub mime: Option<String>,
    pub request_size: i64,
    pub response_size: Option<i64>,
    pub in_scope: bool,
    pub error: Option<String>,
    pub note: Option<String>,
    /// Edited in Intercept before it was forwarded.
    pub edited: bool,
    /// The operator's own comment.
    pub comment: Option<String>,
    pub highlight: Option<Highlight>,
    /// Sorted, without duplicates.
    pub tags: Vec<String>,
    /// Time held in Intercept for the operator, part of `duration_ms`.
    pub hold_ms: Option<i64>,
    /// The upstream proxy that carried it, by name (ADR-0044).
    pub upstream: Option<String>,
}

/// A page of history entries plus an optional cursor for the next page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPage {
    pub entries: Vec<HistoryEntry>,
    pub next: Option<HistoryCursor>,
    /// How many exchanges match the filter, read in the same snapshot as
    /// `entries`. First page only (`None` when a cursor was given).
    pub total: Option<i64>,
}

/// Handle to one project's isolated SQLite database.
///
/// Holds separate writer and reader connections so reads proceed during writes.
pub struct ProjectDb {
    id: ProjectId,
    path: PathBuf,
    writer: Mutex<Connection>,
    reader: Mutex<Connection>,
}

impl fmt::Debug for ProjectDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectDb")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ProjectDb {
    pub(crate) fn from_connections(
        id: ProjectId,
        path: PathBuf,
        writer: Connection,
        reader: Connection,
    ) -> Self {
        Self {
            id,
            path,
            writer: Mutex::new(writer),
            reader: Mutex::new(reader),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn id(&self) -> &ProjectId {
        &self.id
    }

    pub(crate) fn lock_writer(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.writer.lock().map_err(|_| StoreError::Database)
    }

    pub(crate) fn lock_reader(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.reader.lock().map_err(|_| StoreError::Database)
    }

    #[cfg(test)]
    pub(crate) fn with_connections_for_test<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Connection, &Connection) -> R,
    {
        let writer = self.writer.lock().expect("writer lock");
        let reader = self.reader.lock().expect("reader lock");
        f(&writer, &reader)
    }

    pub fn settings(&self) -> Result<ProjectSettings, StoreError> {
        let reader = self.lock_reader()?;
        let row: Option<(f64, i64, i64)> = reader
            .query_row(
                "SELECT rate_per_sec, max_redirects, timeout_secs FROM project WHERE id = ?1",
                [self.id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let (rate_per_sec, max_redirects_raw, timeout_secs_raw) = row.ok_or(StoreError::Corrupt)?;
        let max_redirects = u8::try_from(max_redirects_raw).map_err(|_| StoreError::Corrupt)?;
        let timeout_secs = u16::try_from(timeout_secs_raw).map_err(|_| StoreError::Corrupt)?;
        let settings = ProjectSettings {
            rate_per_sec,
            max_redirects,
            timeout_secs,
        };
        if !settings.is_valid() {
            return Err(StoreError::Corrupt);
        }
        Ok(settings)
    }

    pub fn set_settings(&self, settings: ProjectSettings) -> Result<(), StoreError> {
        if !settings.is_valid() {
            return Err(StoreError::InvalidSettings);
        }
        let writer = self.lock_writer()?;
        let updated = writer
            .execute(
                "UPDATE project SET rate_per_sec = ?1, max_redirects = ?2, timeout_secs = ?3 WHERE id = ?4",
                rusqlite::params![
                    settings.rate_per_sec,
                    i64::from(settings.max_redirects),
                    i64::from(settings.timeout_secs),
                    self.id.as_str(),
                ],
            )
            .map_err(map_sqlite_err)?;
        if updated != 1 {
            return Err(StoreError::Corrupt);
        }
        Ok(())
    }

    pub fn scope(&self) -> Result<(i64, Vec<ScopeRule>), StoreError> {
        let mut reader = self.lock_reader()?;
        let tx = reader.transaction().map_err(map_sqlite_err)?;

        let revision: i64 = tx
            .query_row(
                "SELECT scope_revision FROM project WHERE id = ?1",
                [self.id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?
            .ok_or(StoreError::Corrupt)?;

        let mut rules = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, action, scheme, host_kind, host, port, path_prefix, allow_private, note \
                     FROM scope_rule ORDER BY id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(RawScopeRuleRow {
                        id: row.get(0)?,
                        action: row.get(1)?,
                        scheme: row.get(2)?,
                        host_kind: row.get(3)?,
                        host: row.get(4)?,
                        port: row.get(5)?,
                        path_prefix: row.get(6)?,
                        allow_private: row.get(7)?,
                        note: row.get(8)?,
                    })
                })
                .map_err(map_sqlite_err)?;

            for raw in rows {
                let raw = raw.map_err(map_sqlite_err)?;
                rules.push(raw.into_scope_rule()?);
            }
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok((revision, rules))
    }

    pub fn add_rule(&self, rule: &ScopeRuleInput) -> Result<ScopeRule, StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        let action = match rule.action {
            RuleAction::Include => "include",
            RuleAction::Exclude => "exclude",
        };
        let scheme = rule.scheme.map(Scheme::as_str);
        let host_kind = match rule.host_kind {
            HostKind::Exact => "exact",
            HostKind::Subdomains => "subdomains",
            HostKind::Cidr => "cidr",
        };
        let port = rule.port.map(i64::from);

        tx.execute(
            "INSERT INTO scope_rule (action, scheme, host_kind, host, port, path_prefix, allow_private, note) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                action,
                scheme,
                host_kind,
                rule.host,
                port,
                rule.path_prefix,
                i64::from(rule.allow_private),
                rule.note,
            ],
        )
        .map_err(map_sqlite_err)?;

        let id = tx.last_insert_rowid();
        let updated = tx
            .execute(
                "UPDATE project SET scope_revision = scope_revision + 1 WHERE id = ?1",
                [self.id.as_str()],
            )
            .map_err(map_sqlite_err)?;
        if updated != 1 {
            return Err(StoreError::Corrupt);
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(ScopeRule {
            id,
            rule: rule.clone(),
        })
    }

    pub fn remove_rule(&self, rule_id: i64) -> Result<(), StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        let deleted = tx
            .execute("DELETE FROM scope_rule WHERE id = ?1", [rule_id])
            .map_err(map_sqlite_err)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }

        let updated = tx
            .execute(
                "UPDATE project SET scope_revision = scope_revision + 1 WHERE id = ?1",
                [self.id.as_str()],
            )
            .map_err(map_sqlite_err)?;
        if updated != 1 {
            return Err(StoreError::Corrupt);
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    pub fn record_exchange(&self, exchange: &NewExchange) -> Result<i64, StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let id = insert_exchange(&tx, exchange)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(id)
    }

    pub fn record_exchanges(&self, exchanges: &[NewExchange]) -> Result<Vec<i64>, StoreError> {
        if exchanges.is_empty() {
            return Ok(Vec::new());
        }
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let mut ids = Vec::with_capacity(exchanges.len());
        for exchange in exchanges {
            ids.push(insert_exchange(&tx, exchange)?);
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(ids)
    }

    pub fn delete_exchange(&self, id: i64) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let deleted = writer
            .execute("DELETE FROM exchange WHERE id = ?1", [id])
            .map_err(map_sqlite_err)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn history(
        &self,
        filter: &HistoryFilter,
        cursor: Option<HistoryCursor>,
        limit: u32,
    ) -> Result<HistoryPage, StoreError> {
        let page_limit = usize::try_from(limit.clamp(1, MAX_HISTORY_LIMIT))
            .map_err(|_| StoreError::InvalidInput)?;
        let query = build_history_query(filter, cursor, page_limit)?;

        let reader = self.lock_reader()?;
        // One read transaction: the page and its count see the same rows, so
        // a total shown beside the list always matches it (F-15).
        let snapshot = reader.unchecked_transaction().map_err(map_sqlite_err)?;
        let total = match &query.count_sql {
            Some(count_sql) => {
                let count_params = &query.params[..query.params.len().saturating_sub(1)];
                Some(
                    snapshot
                        .prepare_cached(count_sql)
                        .and_then(|mut stmt| {
                            stmt.query_row(params_from_iter(count_params.iter()), |r| r.get(0))
                        })
                        .map_err(map_sqlite_err)?,
                )
            }
            None => None,
        };
        let mut entries = Vec::new();
        {
            let mut stmt = snapshot
                .prepare_cached(&query.sql)
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params_from_iter(query.params), RawHistoryRow::from_row)
                .map_err(map_sqlite_err)?;
            for raw in rows {
                let raw = raw.map_err(map_sqlite_err)?;
                entries.push(raw.into_history_entry()?);
            }
        }
        snapshot.commit().map_err(map_sqlite_err)?;

        let has_more = entries.len() > page_limit;
        if has_more {
            entries.truncate(page_limit);
        }

        let next = if has_more {
            entries.last().map(|last| match query.mode {
                QueryMode::Time => HistoryCursor {
                    kind: CursorKind::Time {
                        started_at: last.started_at,
                        id: last.id,
                    },
                },
                QueryMode::UrlFts | QueryMode::UrlInstr | QueryMode::Text => HistoryCursor {
                    kind: CursorKind::Id(last.id),
                },
            })
        } else {
            None
        };

        Ok(HistoryPage {
            entries,
            next,
            total,
        })
    }

    pub fn history_count(&self) -> Result<i64, StoreError> {
        let reader = self.lock_reader()?;
        reader
            .query_row("SELECT COUNT(*) FROM exchange", [], |row| row.get(0))
            .map_err(map_sqlite_err)
    }

    /// A full check, on a connection of its own. A connection that searched
    /// before later writes keeps a stale copy of the search index layout and
    /// reports corruption that is not there (tests/integrity.rs).
    pub fn integrity_check(&self) -> Result<(), StoreError> {
        run_check_pragma(&open_reader(&self.path)?, "PRAGMA integrity_check")
    }
}

fn insert_exchange(tx: &rusqlite::Transaction<'_>, ex: &NewExchange) -> Result<i64, StoreError> {
    let request_size =
        i64::try_from(ex.request_head.len()).map_err(|_| StoreError::InvalidInput)?;
    let status = ex.status.map(i64::from);

    let id = {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO exchange (
                    source, started_at, duration_ms, scheme, host, port, remote_ip,
                    http_version, method, path, status, mime, request_size,
                    response_size, request_head, response_head, in_scope, error, tool
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            )
            .map_err(map_sqlite_err)?;
        let (source, tool) = ex.source.columns();
        stmt.execute(rusqlite::params![
            source,
            ex.started_at,
            ex.duration_ms,
            ex.scheme.as_str(),
            ex.host,
            i64::from(ex.port),
            ex.remote_ip,
            ex.http_version,
            ex.method,
            ex.path,
            status,
            ex.mime,
            request_size,
            ex.response_size,
            ex.request_head,
            ex.response_head,
            i64::from(ex.in_scope),
            ex.error,
            tool,
        ])
        .map_err(map_sqlite_err)?;
        tx.last_insert_rowid()
    };

    let url = url_of(ex.scheme, &ex.host, ex.port, &ex.path);
    let mut fts_stmt = tx
        .prepare_cached("INSERT INTO exchange_url_fts (rowid, url) VALUES (?1, ?2)")
        .map_err(map_sqlite_err)?;
    fts_stmt
        .execute(rusqlite::params![id, url])
        .map_err(map_sqlite_err)?;

    Ok(id)
}

/// A URL as an operator would type it: a default port is left out.
pub(crate) fn url_of(scheme: Scheme, host: &str, port: u16, path: &str) -> String {
    if port == scheme.default_port() {
        format!("{}://{host}{path}", scheme.as_str())
    } else {
        format!("{}://{host}:{port}{path}", scheme.as_str())
    }
}

#[derive(Clone, Copy)]
enum QueryMode {
    Time,
    UrlFts,
    UrlInstr,
    Text,
}

struct BuiltQuery {
    mode: QueryMode,
    sql: String,
    params: Vec<Value>,
    /// The same filter counted, without the page limit; first page only.
    count_sql: Option<String>,
}

fn build_history_query(
    filter: &HistoryFilter,
    cursor: Option<HistoryCursor>,
    page_limit: usize,
) -> Result<BuiltQuery, StoreError> {
    let url_term = filter.url_contains.as_deref().filter(|s| !s.is_empty());
    let prefix = filter.path_prefix.as_deref().filter(|s| !s.is_empty());
    // The trigram index needs three characters; shorter terms are compared row
    // by row.
    let indexable = |term: &&str| term.chars().count() >= 3;
    let phrases: Vec<String> = [url_term, prefix]
        .into_iter()
        .flatten()
        .filter(indexable)
        .map(fts_phrase)
        .collect();
    let short_term = url_term.filter(|t| !indexable(t));
    let text = filter.text.as_deref().filter(|s| !s.is_empty());
    if let Some(text) = text
        && !indexable(&text)
    {
        return Err(StoreError::InvalidInput);
    }
    let mode = if !phrases.is_empty() {
        QueryMode::UrlFts
    } else if short_term.is_some() {
        QueryMode::UrlInstr
    } else if text.is_some() {
        QueryMode::Text
    } else {
        QueryMode::Time
    };

    let mut conditions = Conditions::default();
    let mut params: Vec<Value> = Vec::new();

    if let QueryMode::UrlFts = mode {
        conditions.push("exchange_url_fts MATCH ?");
        params.push(Value::Text(phrases.join(" AND ")));
    }
    if let Some(term) = short_term {
        conditions.push(
            "instr(lower(e.scheme || '://' || e.host || CASE \
             WHEN (e.scheme = 'http' AND e.port = 80) OR (e.scheme = 'https' AND e.port = 443) \
             THEN '' ELSE ':' || e.port END || e.path), lower(?)) > 0",
        );
        params.push(Value::Text(term.to_owned()));
    }
    // Text searches page in capture order, everything else in time order.
    match (mode, cursor.map(|c| c.kind)) {
        (_, None) => {}
        (QueryMode::Time, Some(CursorKind::Time { started_at, id })) => {
            conditions.push("(e.started_at, e.id) < (?, ?)");
            params.push(Value::Integer(started_at));
            params.push(Value::Integer(id));
        }
        (QueryMode::UrlFts, Some(CursorKind::Id(id))) => {
            conditions.push("f.rowid < ?");
            params.push(Value::Integer(id));
        }
        (QueryMode::UrlInstr | QueryMode::Text, Some(CursorKind::Id(id))) => {
            conditions.push("e.id < ?");
            params.push(Value::Integer(id));
        }
        _ => return Err(StoreError::InvalidInput),
    }

    if let Some(text) = text {
        // Request rows are indexed at the exchange id, responses at minus it.
        conditions.push(
            "e.id IN (SELECT abs(rowid) FROM exchange_text_fts WHERE exchange_text_fts MATCH ?)",
        );
        params.push(Value::Text(fts_phrase(text)));
    }
    if let Some(mime) = filter.mime.as_deref().filter(|m| !m.is_empty()) {
        conditions.push("substr(lower(e.mime), 1, length(?)) = lower(?)");
        params.push(Value::Text(mime.to_owned()));
        params.push(Value::Text(mime.to_owned()));
    }
    if let Some(in_scope) = filter.in_scope {
        conditions.push("e.in_scope = ?");
        params.push(Value::Integer(i64::from(in_scope)));
    }
    if let Some(class) = filter.status_class {
        if !(1..=5).contains(&class) {
            return Err(StoreError::InvalidInput);
        }
        conditions.push("e.status >= ? AND e.status < ?");
        params.push(Value::Integer(i64::from(class) * 100));
        params.push(Value::Integer(i64::from(class) * 100 + 100));
    }
    if let Some(tag) = filter.tag.as_deref() {
        conditions.push("e.id IN (SELECT exchange_id FROM exchange_tag WHERE tag = ?)");
        params.push(Value::Text(tag.to_owned()));
    }
    if let Some(source) = filter.source {
        let (column, tool) = source.columns();
        match tool {
            Some(tool) => {
                conditions.push("e.tool = ?");
                params.push(Value::Text(tool.to_owned()));
            }
            None => {
                conditions.push("e.source = ? AND e.tool IS NULL");
                params.push(Value::Text(column.to_owned()));
            }
        }
    }
    if !filter.sources.is_empty() {
        // Sources Aegis records itself are told apart by `tool`; the others
        // by `source` with no tool. One `IN` for each keeps the index usable.
        let (with_tool, plain): (Vec<_>, Vec<_>) = filter
            .sources
            .iter()
            .map(|s| s.columns())
            .partition(|(_, tool)| tool.is_some());
        let mut either = Vec::new();
        if !plain.is_empty() {
            either.push(format!(
                "(e.source IN ({}) AND e.tool IS NULL)",
                vec!["?"; plain.len()].join(", ")
            ));
            params.extend(plain.iter().map(|(c, _)| Value::Text((*c).to_owned())));
        }
        if !with_tool.is_empty() {
            either.push(format!(
                "e.tool IN ({})",
                vec!["?"; with_tool.len()].join(", ")
            ));
            params.extend(
                with_tool
                    .iter()
                    .filter_map(|(_, t)| *t)
                    .map(|t| Value::Text(t.to_owned())),
            );
        }
        conditions.push(format!("({})", either.join(" OR ")));
    }
    if let Some(source) = filter.not_source {
        // `IS NOT`, as most rows have no tool.
        let (column, tool) = source.columns();
        conditions.push(if tool.is_some() {
            "e.tool IS NOT ?"
        } else {
            "(e.source <> ? OR e.tool IS NOT NULL)"
        });
        params.push(Value::Text(tool.unwrap_or(column).to_owned()));
    }
    if let Some(highlight) = filter.highlight {
        conditions.push("e.highlight = ?");
        params.push(Value::Text(highlight.as_str().to_owned()));
    }
    if let Some(annotated) = filter.annotated {
        conditions.push(if annotated {
            "(e.comment IS NOT NULL OR e.highlight IS NOT NULL \
             OR EXISTS (SELECT 1 FROM exchange_tag t WHERE t.exchange_id = e.id))"
        } else {
            "(e.comment IS NULL AND e.highlight IS NULL \
             AND NOT EXISTS (SELECT 1 FROM exchange_tag t WHERE t.exchange_id = e.id))"
        });
    }
    if let Some(host) = &filter.host {
        conditions.push("e.host = ?");
        params.push(Value::Text(host.clone()));
    }
    if let Some(method) = &filter.method {
        conditions.push("e.method = ?");
        params.push(Value::Text(method.clone()));
    }
    if let Some(status) = filter.status {
        conditions.push("e.status = ?");
        params.push(Value::Integer(i64::from(status)));
    }
    if let Some(from) = filter.from {
        conditions.push("e.started_at >= ?");
        params.push(Value::Integer(from));
    }
    if let Some(to) = filter.to {
        conditions.push("e.started_at < ?");
        params.push(Value::Integer(to));
    }
    if let Some(prefix) = &filter.path_prefix
        && !prefix.is_empty()
    {
        if let Some(upper) = prefix_successor(prefix) {
            conditions.push("e.path >= ? AND e.path < ?");
            params.push(Value::Text(prefix.clone()));
            params.push(Value::Text(upper));
        } else {
            conditions.push("e.path >= ?");
            params.push(Value::Text(prefix.clone()));
        }
    }

    let from_clause = match mode {
        QueryMode::Time | QueryMode::UrlInstr | QueryMode::Text => "exchange e",
        QueryMode::UrlFts => "exchange_url_fts f JOIN exchange e ON e.id = f.rowid",
    };
    let where_clause = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    let order_clause = match mode {
        QueryMode::Time => "ORDER BY e.started_at DESC, e.id DESC",
        QueryMode::UrlFts => "ORDER BY f.rowid DESC",
        QueryMode::UrlInstr | QueryMode::Text => "ORDER BY e.id DESC",
    };

    let count_sql = cursor
        .is_none()
        .then(|| format!("SELECT COUNT(*) FROM {from_clause}{where_clause}"));

    let fetch_limit = i64::try_from(page_limit + 1).map_err(|_| StoreError::InvalidInput)?;
    params.push(Value::Integer(fetch_limit));

    let sql =
        format!("SELECT {HISTORY_COLUMNS} FROM {from_clause}{where_clause} {order_clause} LIMIT ?");

    Ok(BuiltQuery {
        mode,
        sql,
        params,
        count_sql,
    })
}

fn fts_phrase(term: &str) -> String {
    let mut out = String::with_capacity(term.len() + 2);
    out.push('"');
    for ch in term.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn prefix_successor(prefix: &str) -> Option<String> {
    let mut s = prefix.to_owned();
    while let Some(ch) = s.pop() {
        if let Some(next_ch) = next_valid_char(ch) {
            s.push(next_ch);
            return Some(s);
        }
    }
    None
}

fn next_valid_char(ch: char) -> Option<char> {
    let mut code = u32::from(ch).checked_add(1)?;
    if (0xD800..=0xDFFF).contains(&code) {
        code = 0xE000;
    }
    char::from_u32(code)
}

struct RawScopeRuleRow {
    id: i64,
    action: String,
    scheme: Option<String>,
    host_kind: String,
    host: String,
    port: Option<i64>,
    path_prefix: Option<String>,
    allow_private: i64,
    note: Option<String>,
}

impl RawScopeRuleRow {
    fn into_scope_rule(self) -> Result<ScopeRule, StoreError> {
        let action = match self.action.as_str() {
            "include" => RuleAction::Include,
            "exclude" => RuleAction::Exclude,
            _ => return Err(StoreError::Corrupt),
        };
        let scheme = match self.scheme.as_deref() {
            None => None,
            Some("http") => Some(Scheme::Http),
            Some("https") => Some(Scheme::Https),
            Some(_) => return Err(StoreError::Corrupt),
        };
        let host_kind = match self.host_kind.as_str() {
            "exact" => HostKind::Exact,
            "subdomains" => HostKind::Subdomains,
            "cidr" => HostKind::Cidr,
            _ => return Err(StoreError::Corrupt),
        };
        let port = match self.port {
            None => None,
            Some(p) => {
                let port = u16::try_from(p).map_err(|_| StoreError::Corrupt)?;
                if port == 0 {
                    return Err(StoreError::Corrupt);
                }
                Some(port)
            }
        };
        let allow_private = parse_db_bool(self.allow_private)?;
        if action == RuleAction::Exclude && allow_private {
            return Err(StoreError::Corrupt);
        }
        Ok(ScopeRule {
            id: self.id,
            rule: ScopeRuleInput {
                action,
                scheme,
                host_kind,
                host: self.host,
                port,
                path_prefix: self.path_prefix,
                allow_private,
                note: self.note,
            },
        })
    }
}

pub(crate) struct RawHistoryRow {
    id: i64,
    source: String,
    redirect_of: Option<i64>,
    started_at: i64,
    duration_ms: Option<i64>,
    scheme: String,
    host: String,
    port: i64,
    remote_ip: Option<String>,
    http_version: String,
    method: String,
    path: String,
    status: Option<i64>,
    mime: Option<String>,
    request_size: i64,
    response_size: Option<i64>,
    in_scope: i64,
    error: Option<String>,
    note: Option<String>,
    edited: i64,
    comment: Option<String>,
    highlight: Option<String>,
    tags: Option<String>,
    hold_ms: Option<i64>,
    upstream: Option<String>,
}

impl RawHistoryRow {
    pub(crate) fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            source: row.get(1)?,
            redirect_of: row.get(2)?,
            started_at: row.get(3)?,
            duration_ms: row.get(4)?,
            scheme: row.get(5)?,
            host: row.get(6)?,
            port: row.get(7)?,
            remote_ip: row.get(8)?,
            http_version: row.get(9)?,
            method: row.get(10)?,
            path: row.get(11)?,
            status: row.get(12)?,
            mime: row.get(13)?,
            request_size: row.get(14)?,
            response_size: row.get(15)?,
            in_scope: row.get(16)?,
            error: row.get(17)?,
            note: row.get(18)?,
            edited: row.get(19)?,
            comment: row.get(20)?,
            highlight: row.get(21)?,
            tags: row.get(22)?,
            hold_ms: row.get(23)?,
            upstream: row.get(24)?,
        })
    }

    pub(crate) fn into_history_entry(self) -> Result<HistoryEntry, StoreError> {
        let source = ExchangeSource::from_db(&self.source)?;
        let scheme = match self.scheme.as_str() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            _ => return Err(StoreError::Corrupt),
        };
        let port = u16::try_from(self.port).map_err(|_| StoreError::Corrupt)?;
        if port == 0 {
            return Err(StoreError::Corrupt);
        }
        let status = match self.status {
            None => None,
            Some(s) => Some(u16::try_from(s).map_err(|_| StoreError::Corrupt)?),
        };
        let in_scope = parse_db_bool(self.in_scope)?;
        Ok(HistoryEntry {
            id: self.id,
            source,
            redirect_of: self.redirect_of,
            started_at: self.started_at,
            duration_ms: self.duration_ms,
            scheme,
            host: self.host,
            port,
            remote_ip: self.remote_ip,
            http_version: self.http_version,
            method: self.method,
            path: self.path,
            status,
            mime: self.mime,
            request_size: self.request_size,
            response_size: self.response_size,
            in_scope,
            error: self.error,
            note: self.note,
            edited: parse_db_bool(self.edited)?,
            comment: self.comment,
            highlight: self
                .highlight
                .as_deref()
                .map(|h| Highlight::from_db(h).ok_or(StoreError::Corrupt))
                .transpose()?,
            tags: self
                .tags
                .map(|t| t.split('\u{1f}').map(str::to_owned).collect())
                .unwrap_or_default(),
            hold_ms: self.hold_ms,
            upstream: self.upstream,
        })
    }
}

/// SQL conditions joined with AND, written with `?` bind parameters only; every
/// value goes in the parameter list in the same order.
#[derive(Default)]
struct Conditions(Vec<String>);

impl Conditions {
    fn push(&mut self, condition: impl Into<String>) {
        self.0.push(condition.into());
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn join(&self, separator: &str) -> String {
        self.0.join(separator)
    }
}

pub(crate) fn parse_db_bool(value: i64) -> Result<bool, StoreError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::Corrupt),
    }
}
