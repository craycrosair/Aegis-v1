// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! A project's upstream proxies and the rules that choose them (ADR-0044).
//! No credential is stored here: `has_credentials` only says that the desktop
//! keyring holds them.

use aegis_model::{
    MAX_UPSTREAM_PROXIES, MAX_UPSTREAM_RULES, UpstreamHostMatch, UpstreamKind, UpstreamProxy,
    UpstreamProxyInput, UpstreamRuleInput, UpstreamSettings,
};
use rusqlite::{OptionalExtension, TransactionBehavior};

use crate::{
    error::{StoreError, map_sqlite_err},
    project_db::ProjectDb,
};

impl ProjectDb {
    /// Every upstream proxy and rule, read in one transaction. A row that no
    /// longer passes the checks is reported as corrupt rather than skipped, so
    /// a damaged rule cannot quietly change how traffic travels.
    pub fn upstream_settings(&self) -> Result<UpstreamSettings, StoreError> {
        let mut reader = self.lock_reader()?;
        let tx = reader.transaction().map_err(map_sqlite_err)?;
        let mut proxies = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, name, kind, host, port, allow_cleartext_credentials, has_credentials \
                     FROM upstream_proxy ORDER BY id",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (id, name, kind, host, port, cleartext, has_credentials) =
                    row.map_err(map_sqlite_err)?;
                let proxy = UpstreamProxyInput {
                    name,
                    kind: UpstreamKind::parse(&kind).ok_or(StoreError::Corrupt)?,
                    host,
                    port: u16::try_from(port).map_err(|_| StoreError::Corrupt)?,
                    allow_cleartext_credentials: cleartext != 0,
                }
                .validated()
                .map_err(|_| StoreError::Corrupt)?;
                proxies.push(UpstreamProxy {
                    id,
                    proxy,
                    has_credentials: has_credentials != 0,
                });
            }
        }
        let ids: Vec<i64> = proxies.iter().map(|p| p.id).collect();
        let mut rules = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT host_match, host, port, upstream_id, enabled FROM upstream_rule \
                     ORDER BY position",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (host_match, host, port, upstream, enabled) = row.map_err(map_sqlite_err)?;
                let rule = UpstreamRuleInput {
                    host_match: UpstreamHostMatch::parse(&host_match).ok_or(StoreError::Corrupt)?,
                    host,
                    port: port
                        .map(u16::try_from)
                        .transpose()
                        .map_err(|_| StoreError::Corrupt)?,
                    upstream,
                    enabled: enabled != 0,
                }
                .validated(&ids)
                .map_err(|_| StoreError::Corrupt)?;
                rules.push(rule);
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(UpstreamSettings { proxies, rules })
    }

    /// Adds an upstream proxy (`id` is `None`) or changes one. The caller has
    /// validated `proxy`. `has_credentials` records whether the keyring holds
    /// a user name and password for it.
    pub fn save_upstream_proxy(
        &self,
        id: Option<i64>,
        proxy: &UpstreamProxyInput,
        has_credentials: bool,
    ) -> Result<UpstreamProxy, StoreError> {
        let proxy = proxy.validated().map_err(|_| StoreError::InvalidInput)?;
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let params = rusqlite::params![
            proxy.name,
            proxy.kind.as_str(),
            proxy.host,
            i64::from(proxy.port),
            i64::from(proxy.allow_cleartext_credentials),
            i64::from(has_credentials),
        ];
        let id = match id {
            Some(id) => {
                let changed = tx
                    .execute(
                        "UPDATE upstream_proxy SET name = ?1, kind = ?2, host = ?3, port = ?4, \
                         allow_cleartext_credentials = ?5, has_credentials = ?6 WHERE id = ?7",
                        rusqlite::params![
                            proxy.name,
                            proxy.kind.as_str(),
                            proxy.host,
                            i64::from(proxy.port),
                            i64::from(proxy.allow_cleartext_credentials),
                            i64::from(has_credentials),
                            id,
                        ],
                    )
                    .map_err(map_sqlite_err)?;
                if changed == 0 {
                    return Err(StoreError::NotFound);
                }
                id
            }
            None => {
                let count: i64 = tx
                    .query_row("SELECT count(*) FROM upstream_proxy", [], |r| r.get(0))
                    .map_err(map_sqlite_err)?;
                if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_UPSTREAM_PROXIES {
                    return Err(StoreError::InvalidInput);
                }
                tx.execute(
                    "INSERT INTO upstream_proxy \
                     (name, kind, host, port, allow_cleartext_credentials, has_credentials) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params,
                )
                .map_err(map_sqlite_err)?;
                tx.last_insert_rowid()
            }
        };
        tx.commit().map_err(map_sqlite_err)?;
        Ok(UpstreamProxy {
            id,
            proxy,
            has_credentials,
        })
    }

    /// Records whether the keyring holds credentials for an upstream.
    pub fn set_upstream_has_credentials(&self, id: i64, has: bool) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let changed = writer
            .execute(
                "UPDATE upstream_proxy SET has_credentials = ?1 WHERE id = ?2",
                rusqlite::params![i64::from(has), id],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Deletes an upstream proxy. Refused while a rule names it.
    pub fn delete_upstream_proxy(&self, id: i64) -> Result<(), StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let used: Option<i64> = tx
            .query_row(
                "SELECT position FROM upstream_rule WHERE upstream_id = ?1 LIMIT 1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        if used.is_some() {
            return Err(StoreError::InvalidInput);
        }
        let deleted = tx
            .execute("DELETE FROM upstream_proxy WHERE id = ?1", [id])
            .map_err(map_sqlite_err)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    /// Replaces every rule, in the order given. Each rule is checked against
    /// the proxies as they are inside the same transaction.
    pub fn set_upstream_rules(
        &self,
        rules: &[UpstreamRuleInput],
    ) -> Result<Vec<UpstreamRuleInput>, StoreError> {
        if rules.len() > MAX_UPSTREAM_RULES {
            return Err(StoreError::InvalidInput);
        }
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let ids: Vec<i64> = {
            let mut stmt = tx
                .prepare("SELECT id FROM upstream_proxy")
                .map_err(map_sqlite_err)?;
            stmt.query_map([], |r| r.get(0))
                .map_err(map_sqlite_err)?
                .collect::<Result<_, _>>()
                .map_err(map_sqlite_err)?
        };
        let checked = rules
            .iter()
            .map(|rule| rule.validated(&ids))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| StoreError::InvalidInput)?;
        tx.execute("DELETE FROM upstream_rule", [])
            .map_err(map_sqlite_err)?;
        for (position, rule) in (0_i64..).zip(&checked) {
            tx.execute(
                "INSERT INTO upstream_rule (position, host_match, host, port, upstream_id, enabled) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    position,
                    rule.host_match.as_str(),
                    rule.host,
                    rule.port.map(i64::from),
                    rule.upstream,
                    i64::from(rule.enabled),
                ],
            )
            .map_err(map_sqlite_err)?;
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(checked)
    }
}
