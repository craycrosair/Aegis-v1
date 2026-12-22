// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The site map: every endpoint seen in history, grouped by origin, method and
//! path without its query string.

use aegis_model::{Scheme, SiteMapEntry};

use crate::{
    ProjectDb,
    error::{StoreError, map_sqlite_err},
};

/// At most this many endpoints are listed; the rest are counted as left out.
pub const MAX_SITE_MAP_ENTRIES: usize = 20_000;

impl ProjectDb {
    /// The site map, ordered by origin then path then method. A CONNECT names
    /// a tunnel, not a page, so it is not listed. `truncated` is
    /// true when more endpoints exist than were returned.
    pub fn site_map(&self) -> Result<(Vec<SiteMapEntry>, bool), StoreError> {
        let reader = self.lock_reader()?;
        // With a single max() aggregate, SQLite takes the bare columns
        // (status, mime) from the row that holds the maximum: the newest.
        let mut stmt = reader
            .prepare_cached(
                "SELECT scheme, host, port, method,
                        CASE WHEN instr(path, '?') > 0 THEN substr(path, 1, instr(path, '?') - 1)
                             ELSE path END AS bare,
                        COUNT(*), SUM(instr(path, '?') > 0), MAX(id), status, mime,
                        SUM(in_scope) > 0
                   FROM exchange
                  WHERE method <> 'CONNECT'
                  GROUP BY scheme, host, port, method, bare
                  ORDER BY host, port, scheme, bare, method
                  LIMIT ?1",
            )
            .map_err(map_sqlite_err)?;
        let limit =
            i64::try_from(MAX_SITE_MAP_ENTRIES + 1).map_err(|_| StoreError::InvalidInput)?;
        let rows = stmt
            .query_map([limit], |row| {
                let scheme: String = row.get(0)?;
                let port: i64 = row.get(2)?;
                let status: Option<i64> = row.get(8)?;
                Ok(SiteMapEntry {
                    scheme: if scheme == "https" {
                        Scheme::Https
                    } else {
                        Scheme::Http
                    },
                    host: row.get(1)?,
                    port: u16::try_from(port).unwrap_or(0),
                    method: row.get(3)?,
                    path: row.get(4)?,
                    count: row.get(5)?,
                    with_query: row.get(6)?,
                    latest_id: row.get(7)?,
                    latest_status: status.and_then(|s| u16::try_from(s).ok()),
                    latest_mime: row.get(9)?,
                    in_scope: row.get(10)?,
                })
            })
            .map_err(map_sqlite_err)?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row.map_err(map_sqlite_err)?);
        }
        let truncated = entries.len() > MAX_SITE_MAP_ENTRIES;
        entries.truncate(MAX_SITE_MAP_ENTRIES);
        Ok((entries, truncated))
    }
}
