// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Environments: named sets of variables that Repeater writes into a request
//! where it says `{{name}}`. At most one environment is active at a time.

use rusqlite::{OptionalExtension, TransactionBehavior};

use crate::{
    ProjectDb,
    error::{StoreError, map_sqlite_err},
};

/// Most environments in a project.
pub const MAX_ENVIRONMENTS: usize = 50;
/// Most variables in one environment.
pub const MAX_VARIABLES: usize = 200;
/// Longest environment or variable name, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Largest variable value, in bytes.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

/// One variable. A secret one is shown masked until the operator reveals it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    pub name: String,
    pub value: String,
    pub secret: bool,
}

/// An environment and its variables, in the operator's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// 0 for one not saved yet.
    pub id: i64,
    pub name: String,
    pub active: bool,
    pub variables: Vec<Variable>,
}

/// A variable name: a letter or `_`, then letters, digits, `_`, `-` or `.`,
/// at most 64 in all. Anything else between `{{` and `}}` is left as written.
#[must_use]
pub fn valid_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    name.len() <= MAX_NAME_CHARS
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

impl Environment {
    /// Trims the environment name and checks every limit. Variable names are
    /// kept exactly; values are kept exactly, including spaces.
    pub fn normalized(self) -> Result<Self, &'static str> {
        let name = self.name.trim().to_owned();
        if name.is_empty() {
            return Err("an environment needs a name");
        }
        if name.chars().count() > MAX_NAME_CHARS {
            return Err("an environment name can be at most 64 characters");
        }
        if name.chars().any(char::is_control) {
            return Err("an environment name cannot contain control characters");
        }
        if self.variables.len() > MAX_VARIABLES {
            return Err("an environment can hold at most 200 variables");
        }
        let mut seen = std::collections::HashSet::new();
        for v in &self.variables {
            if !valid_variable_name(&v.name) {
                return Err(
                    "a variable name starts with a letter or _ and has only letters, digits, _, - and . (at most 64)",
                );
            }
            if !seen.insert(v.name.as_str()) {
                return Err("two variables in one environment have the same name");
            }
            if v.value.len() > MAX_VALUE_BYTES {
                return Err("a variable's value can be at most 64 KiB");
            }
        }
        Ok(Self { name, ..self })
    }
}

impl ProjectDb {
    /// Every environment with its variables, by name.
    pub fn environments(&self) -> Result<Vec<Environment>, StoreError> {
        let reader = self.lock_reader()?;
        let mut envs = {
            let mut stmt = reader
                .prepare_cached("SELECT id, name, active FROM environment ORDER BY name, id")
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(Environment {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        active: r.get::<_, i64>(2)? == 1,
                        variables: Vec::new(),
                    })
                })
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };
        let mut stmt = reader
            .prepare_cached(
                "SELECT name, value, secret FROM environment_variable
                 WHERE environment_id = ?1 ORDER BY position, name",
            )
            .map_err(map_sqlite_err)?;
        for env in &mut envs {
            let rows = stmt
                .query_map([env.id], |r| {
                    Ok(Variable {
                        name: r.get(0)?,
                        value: r.get(1)?,
                        secret: r.get::<_, i64>(2)? == 1,
                    })
                })
                .map_err(map_sqlite_err)?;
            env.variables = rows
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?;
        }
        Ok(envs)
    }

    /// The active environment, if one is.
    pub fn active_environment(&self) -> Result<Option<Environment>, StoreError> {
        let id: Option<i64> = {
            let reader = self.lock_reader()?;
            reader
                .query_row("SELECT id FROM environment WHERE active = 1", [], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(map_sqlite_err)?
        };
        let Some(id) = id else { return Ok(None) };
        Ok(self.environments()?.into_iter().find(|e| e.id == id))
    }

    /// Saves an environment (a new one when its id is 0) and replaces its
    /// variables. Whether it is active is changed only by
    /// [`ProjectDb::set_active_environment`]. Returns its id.
    pub fn save_environment(&self, env: Environment) -> Result<i64, StoreError> {
        let env = env.normalized().map_err(|_| StoreError::InvalidInput)?;
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let id = if env.id == 0 {
            let count: i64 = tx
                .query_row("SELECT COUNT(*) FROM environment", [], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_ENVIRONMENTS {
                return Err(StoreError::InvalidInput);
            }
            tx.execute("INSERT INTO environment (name) VALUES (?1)", [&env.name])
                .map_err(map_sqlite_err)?;
            tx.last_insert_rowid()
        } else {
            let updated = tx
                .execute(
                    "UPDATE environment SET name = ?1 WHERE id = ?2",
                    rusqlite::params![env.name, env.id],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(StoreError::NotFound);
            }
            env.id
        };
        tx.execute(
            "DELETE FROM environment_variable WHERE environment_id = ?1",
            [id],
        )
        .map_err(map_sqlite_err)?;
        {
            let mut insert = tx
                .prepare_cached(
                    "INSERT INTO environment_variable (environment_id, position, name, value, secret)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(map_sqlite_err)?;
            for (position, v) in env.variables.iter().enumerate() {
                insert
                    .execute(rusqlite::params![
                        id,
                        i64::try_from(position).unwrap_or(i64::MAX),
                        v.name,
                        v.value,
                        i64::from(v.secret)
                    ])
                    .map_err(map_sqlite_err)?;
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(id)
    }

    /// Deletes an environment and its variables.
    pub fn delete_environment(&self, id: i64) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let deleted = writer
            .execute("DELETE FROM environment WHERE id = ?1", [id])
            .map_err(map_sqlite_err)?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Makes one environment active, or none.
    pub fn set_active_environment(&self, id: Option<i64>) -> Result<(), StoreError> {
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        tx.execute("UPDATE environment SET active = 0 WHERE active = 1", [])
            .map_err(map_sqlite_err)?;
        if let Some(id) = id {
            let updated = tx
                .execute("UPDATE environment SET active = 1 WHERE id = ?1", [id])
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(StoreError::NotFound);
            }
        }
        tx.commit().map_err(map_sqlite_err)
    }
}
