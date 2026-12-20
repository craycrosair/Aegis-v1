// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The out-of-band (Collaborator) client's records (work package C4,
//! ADR-0038): its settings, the tokens it handed out and the callbacks it
//! pulled. The poll secret is kept in the OS keyring, never here.

use rusqlite::OptionalExtension;

use crate::{
    ProjectDb,
    error::{StoreError, map_sqlite_err},
};

/// Most callbacks one page of [`ProjectDb::oob_interactions`] returns.
pub const MAX_OOB_PAGE: u32 = 500;
/// Longest detail kept for one callback (a DNS name or a request head).
pub const MAX_OOB_DETAIL: usize = 16 * 1024;

/// The client's settings, without the secret.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OobSettings {
    pub enabled: bool,
    pub poll_url: String,
    pub payload_domain: String,
}

/// A token handed out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OobPayload {
    pub id: i64,
    pub token: String,
    pub domain: String,
    pub created_at: i64,
    pub exchange_id: Option<i64>,
    /// The scanner check that planted it, as a finding kind.
    pub probe: Option<String>,
    /// The parameter a scanner payload was placed in.
    pub point: Option<String>,
    pub note: Option<String>,
}

/// Who a payload is for: the operator, or a scanner probe of one exchange.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PayloadOrigin<'a> {
    pub exchange_id: Option<i64>,
    pub probe: Option<&'a str>,
    pub point: Option<&'a str>,
    pub note: Option<&'a str>,
}

/// How a callback arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OobProtocol {
    Dns,
    Http,
    Https,
}

impl OobProtocol {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    fn from_db(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "dns" => Self::Dns,
            "http" => Self::Http,
            "https" => Self::Https,
            _ => return Err(StoreError::Corrupt),
        })
    }
}

/// A callback as pulled from the server, or as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OobInteraction {
    /// 0 for one not stored yet.
    pub id: i64,
    /// The id the server gave it; polls ask for ids after the last one.
    pub server_id: i64,
    pub protocol: OobProtocol,
    pub at: i64,
    pub source: String,
    pub token: Option<String>,
    pub detail: String,
    /// The handed-out token it matched, if any.
    pub payload_id: Option<i64>,
}

type Row = (
    i64,
    i64,
    String,
    i64,
    String,
    Option<String>,
    String,
    Option<i64>,
);

impl ProjectDb {
    pub fn oob_settings(&self) -> Result<OobSettings, StoreError> {
        let reader = self.lock_reader()?;
        reader
            .query_row(
                "SELECT enabled, poll_url, payload_domain FROM oob_settings WHERE id = 1",
                [],
                |r| {
                    Ok(OobSettings {
                        enabled: r.get(0)?,
                        poll_url: r.get(1)?,
                        payload_domain: r.get(2)?,
                    })
                },
            )
            .map_err(map_sqlite_err)
    }

    pub fn set_oob_settings(&self, settings: &OobSettings) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        writer
            .execute(
                "UPDATE oob_settings SET enabled = ?1, poll_url = ?2, payload_domain = ?3
                  WHERE id = 1",
                rusqlite::params![settings.enabled, settings.poll_url, settings.payload_domain],
            )
            .map_err(map_sqlite_err)?;
        Ok(())
    }

    /// Records a token handed out under `domain`.
    pub fn add_oob_payload(
        &self,
        token: &str,
        domain: &str,
        created_at: i64,
        origin: &PayloadOrigin<'_>,
    ) -> Result<OobPayload, StoreError> {
        let writer = self.lock_writer()?;
        writer
            .execute(
                "INSERT INTO oob_payload (token, domain, created_at, exchange_id, probe, point, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    token,
                    domain,
                    created_at,
                    origin.exchange_id,
                    origin.probe,
                    origin.point,
                    origin.note
                ],
            )
            .map_err(map_sqlite_err)?;
        Ok(OobPayload {
            id: writer.last_insert_rowid(),
            token: token.to_owned(),
            domain: domain.to_owned(),
            created_at,
            exchange_id: origin.exchange_id,
            probe: origin.probe.map(str::to_owned),
            point: origin.point.map(str::to_owned),
            note: origin.note.map(str::to_owned),
        })
    }

    pub fn oob_payload_by_token(&self, token: &str) -> Result<Option<OobPayload>, StoreError> {
        let reader = self.lock_reader()?;
        reader
            .query_row(
                "SELECT id, token, domain, created_at, exchange_id, probe, point, note
                   FROM oob_payload WHERE token = ?1",
                [token],
                |r| {
                    Ok(OobPayload {
                        id: r.get(0)?,
                        token: r.get(1)?,
                        domain: r.get(2)?,
                        created_at: r.get(3)?,
                        exchange_id: r.get(4)?,
                        probe: r.get(5)?,
                        point: r.get(6)?,
                        note: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)
    }

    /// The highest server id stored for callbacks pulled from `poll_url`.
    pub fn oob_last_server_id(&self, poll_url: &str) -> Result<i64, StoreError> {
        let reader = self.lock_reader()?;
        reader
            .query_row(
                "SELECT COALESCE(MAX(server_id), 0) FROM oob_interaction WHERE poll_url = ?1",
                [poll_url],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)
    }

    /// Stores a pulled callback, matched to the token it carries when that
    /// token was handed out by this project. A callback already stored (the
    /// same server id from the same server) is skipped: returns `None`.
    pub fn add_oob_interaction(
        &self,
        poll_url: &str,
        interaction: &OobInteraction,
        pulled_at: i64,
    ) -> Result<Option<OobInteraction>, StoreError> {
        let payload_id = match &interaction.token {
            Some(token) => self.oob_payload_by_token(token)?.map(|p| p.id),
            None => None,
        };
        let mut detail = interaction.detail.clone();
        if detail.len() > MAX_OOB_DETAIL {
            let mut cut = MAX_OOB_DETAIL;
            while !detail.is_char_boundary(cut) {
                cut -= 1;
            }
            detail.truncate(cut);
        }
        let writer = self.lock_writer()?;
        let added = writer
            .execute(
                "INSERT OR IGNORE INTO oob_interaction
                   (server_id, poll_url, protocol, at, source, token, detail, payload_id, pulled_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                rusqlite::params![
                    interaction.server_id,
                    poll_url,
                    interaction.protocol.as_str(),
                    interaction.at,
                    interaction.source,
                    interaction.token,
                    detail,
                    payload_id,
                    pulled_at,
                ],
            )
            .map_err(map_sqlite_err)?;
        if added == 0 {
            return Ok(None);
        }
        Ok(Some(OobInteraction {
            id: writer.last_insert_rowid(),
            detail,
            payload_id,
            ..interaction.clone()
        }))
    }

    /// Stored callbacks, newest first, before the id `before` (exclusive).
    pub fn oob_interactions(
        &self,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<OobInteraction>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT id, server_id, protocol, at, source, token, detail, payload_id
                   FROM oob_interaction
                  WHERE id < ?1
                  ORDER BY id DESC
                  LIMIT ?2",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(
                rusqlite::params![before.unwrap_or(i64::MAX), limit.clamp(1, MAX_OOB_PAGE)],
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
                    ))
                },
            )
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, server_id, protocol, at, source, token, detail, payload_id) =
                row.map_err(map_sqlite_err)?;
            out.push(OobInteraction {
                id,
                server_id,
                protocol: OobProtocol::from_db(&protocol)?,
                at,
                source,
                token,
                detail,
                payload_id,
            });
        }
        Ok(out)
    }

    /// Payloads by id, for showing what a callback matched.
    pub fn oob_payload(&self, id: i64) -> Result<Option<OobPayload>, StoreError> {
        let reader = self.lock_reader()?;
        reader
            .query_row(
                "SELECT id, token, domain, created_at, exchange_id, probe, point, note
                   FROM oob_payload WHERE id = ?1",
                [id],
                |r| {
                    Ok(OobPayload {
                        id: r.get(0)?,
                        token: r.get(1)?,
                        domain: r.get(2)?,
                        created_at: r.get(3)?,
                        exchange_id: r.get(4)?,
                        probe: r.get(5)?,
                        point: r.get(6)?,
                        note: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)
    }
}
