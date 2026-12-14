// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Access roles: for each role, the request headers that make a request come
//! from that user, or from nobody. Replaying a request with each role's
//! headers shows where the server does not check who is asking.

use rusqlite::TransactionBehavior;

use crate::{
    ProjectDb,
    error::{StoreError, map_sqlite_err},
};

/// Most roles in a project.
pub const MAX_ROLES: usize = 20;
/// Most headers one role sets or removes.
pub const MAX_ROLE_HEADERS: usize = 20;
/// Longest role name, in characters.
pub const MAX_ROLE_NAME_CHARS: usize = 64;
/// Longest header name, in bytes.
pub const MAX_HEADER_NAME_BYTES: usize = 128;
/// Largest header value, in bytes.
pub const MAX_HEADER_VALUE_BYTES: usize = 16 * 1024;

/// One header a role sets. An empty value removes the header.
#[derive(Clone, PartialEq, Eq)]
pub struct RoleHeader {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for RoleHeader {
    // Values are credentials; keep them out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoleHeader")
            .field("name", &self.name)
            .field("value_bytes", &self.value.len())
            .finish()
    }
}

/// A role and its headers, in the operator's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRole {
    /// 0 for one not saved yet.
    pub id: i64,
    pub name: String,
    pub headers: Vec<RoleHeader>,
}

/// An HTTP field name: one or more token characters (RFC 9110).
#[must_use]
pub fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_BYTES
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

impl AccessRole {
    /// Trims the role name and checks every limit. Header values are kept
    /// exactly, but may not hold line breaks or NUL.
    pub fn normalized(self) -> Result<Self, &'static str> {
        let name = self.name.trim().to_owned();
        if name.is_empty() {
            return Err("a role needs a name");
        }
        if name.chars().count() > MAX_ROLE_NAME_CHARS {
            return Err("a role name can be at most 64 characters");
        }
        if name.chars().any(char::is_control) {
            return Err("a role name cannot contain control characters");
        }
        if self.headers.len() > MAX_ROLE_HEADERS {
            return Err("a role can set at most 20 headers");
        }
        let mut seen = std::collections::HashSet::new();
        for h in &self.headers {
            if !valid_header_name(&h.name) {
                return Err("a header name has only letters, digits and !#$%&'*+-.^_`|~");
            }
            if !seen.insert(h.name.to_ascii_lowercase()) {
                return Err("a role names the same header twice");
            }
            if h.value.len() > MAX_HEADER_VALUE_BYTES {
                return Err("a header value can be at most 16 KiB");
            }
            if h.value.contains(['\r', '\n', '\0']) {
                return Err("a header value cannot contain line breaks");
            }
        }
        Ok(Self { name, ..self })
    }
}

impl ProjectDb {
    /// Every role with its headers, by name.
    pub fn access_roles(&self) -> Result<Vec<AccessRole>, StoreError> {
        let reader = self.lock_reader()?;
        let mut roles = {
            let mut stmt = reader
                .prepare_cached("SELECT id, name FROM access_role ORDER BY name, id")
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(AccessRole {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        headers: Vec::new(),
                    })
                })
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };
        let mut stmt = reader
            .prepare_cached(
                "SELECT name, value FROM access_role_header WHERE role_id = ?1 ORDER BY position",
            )
            .map_err(map_sqlite_err)?;
        for role in &mut roles {
            let rows = stmt
                .query_map([role.id], |r| {
                    Ok(RoleHeader {
                        name: r.get(0)?,
                        value: r.get(1)?,
                    })
                })
                .map_err(map_sqlite_err)?;
            role.headers = rows
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?;
        }
        Ok(roles)
    }

    /// Saves a role (a new one when its id is 0) and replaces its headers.
    /// Returns its id.
    pub fn save_access_role(&self, role: AccessRole) -> Result<i64, StoreError> {
        let role = role.normalized().map_err(|_| StoreError::InvalidInput)?;
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let id = if role.id == 0 {
            let count: i64 = tx
                .query_row("SELECT COUNT(*) FROM access_role", [], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_ROLES {
                return Err(StoreError::InvalidInput);
            }
            tx.execute("INSERT INTO access_role (name) VALUES (?1)", [&role.name])
                .map_err(map_sqlite_err)?;
            tx.last_insert_rowid()
        } else {
            let updated = tx
                .execute(
                    "UPDATE access_role SET name = ?1 WHERE id = ?2",
                    rusqlite::params![role.name, role.id],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(StoreError::NotFound);
            }
            role.id
        };
        tx.execute("DELETE FROM access_role_header WHERE role_id = ?1", [id])
            .map_err(map_sqlite_err)?;
        {
            let mut insert = tx
                .prepare_cached(
                    "INSERT INTO access_role_header (role_id, position, name, value)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(map_sqlite_err)?;
            for (position, h) in role.headers.iter().enumerate() {
                insert
                    .execute(rusqlite::params![
                        id,
                        i64::try_from(position).unwrap_or(i64::MAX),
                        h.name,
                        h.value
                    ])
                    .map_err(map_sqlite_err)?;
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(id)
    }

    /// Deletes a role and its headers.
    pub fn delete_access_role(&self, id: i64) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let deleted = writer
            .execute("DELETE FROM access_role WHERE id = ?1", [id])
            .map_err(map_sqlite_err)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }
}
