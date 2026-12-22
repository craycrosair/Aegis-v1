// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The Organizer: requests a tester set aside to work through. Each item keeps
//! a reference to the exchange it was saved from and a copy of the key details,
//! so it still reads if that exchange is later removed from history.

use aegis_model::{OrganizerItem, OrganizerState, Scheme};
use rusqlite::OptionalExtension;

use crate::{
    ProjectDb,
    db::now_millis,
    error::{StoreError, map_sqlite_err},
};

/// Longest Organizer title, in characters.
pub const MAX_ORGANIZER_TITLE_CHARS: usize = 200;

/// Longest Organizer note, in characters.
pub const MAX_ORGANIZER_NOTE_CHARS: usize = 4000;

/// A request to set aside in the Organizer. The store adds the id and the time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOrganizerItem {
    pub exchange_id: Option<i64>,
    pub scheme: Scheme,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub title: String,
    pub note: String,
}

/// A change to an existing Organizer item. A field left `None` is unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrganizerEdit {
    pub title: Option<String>,
    pub note: Option<String>,
    pub state: Option<OrganizerState>,
}

fn state_text(s: OrganizerState) -> &'static str {
    match s {
        OrganizerState::Open => "open",
        OrganizerState::InProgress => "in_progress",
        OrganizerState::Done => "done",
    }
}

fn state_of(text: &str) -> Option<OrganizerState> {
    Some(match text {
        "open" => OrganizerState::Open,
        "in_progress" => OrganizerState::InProgress,
        "done" => OrganizerState::Done,
        _ => return None,
    })
}

fn scheme_of(text: &str) -> Option<Scheme> {
    Some(match text {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return None,
    })
}

impl ProjectDb {
    /// Saves a request to the Organizer and returns the new item.
    pub fn organizer_add(&self, item: &NewOrganizerItem) -> Result<OrganizerItem, StoreError> {
        if item.title.chars().count() > MAX_ORGANIZER_TITLE_CHARS
            || item.note.chars().count() > MAX_ORGANIZER_NOTE_CHARS
        {
            return Err(StoreError::InvalidInput);
        }
        let at = now_millis()?;
        let writer = self.lock_writer()?;
        writer
            .execute(
                "INSERT INTO organizer_item
                   (exchange_id, scheme, method, host, path, status, title, note, state, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', ?9)",
                rusqlite::params![
                    item.exchange_id,
                    item.scheme.as_str(),
                    item.method,
                    item.host,
                    item.path,
                    item.status,
                    item.title,
                    item.note,
                    at,
                ],
            )
            .map_err(map_sqlite_err)?;
        let id = writer.last_insert_rowid();
        let port = match item.exchange_id {
            Some(exchange) => writer
                .query_row("SELECT port FROM exchange WHERE id = ?1", [exchange], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(map_sqlite_err)?,
            None => None,
        };
        Ok(OrganizerItem {
            id,
            exchange_id: item.exchange_id,
            scheme: item.scheme,
            method: item.method.clone(),
            host: item.host.clone(),
            port,
            path: item.path.clone(),
            status: item.status,
            title: item.title.clone(),
            note: item.note.clone(),
            state: OrganizerState::Open,
            created_at: at,
        })
    }

    /// Every Organizer item, newest first.
    pub fn organizer_items(&self) -> Result<Vec<OrganizerItem>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT i.id, i.exchange_id, i.scheme, i.method, i.host, i.path, i.status,
                        i.title, i.note, i.state, i.created_at, e.port
                   FROM organizer_item i
                   LEFT JOIN exchange e ON e.id = i.exchange_id
                  ORDER BY i.id DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<u16>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, Option<u16>>(11)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, exchange_id, scheme, method, host, path, status, title, note, state, at, port) =
                row.map_err(map_sqlite_err)?;
            out.push(OrganizerItem {
                id,
                exchange_id,
                scheme: scheme_of(&scheme).ok_or(StoreError::Corrupt)?,
                method,
                host,
                port,
                path,
                status,
                title,
                note,
                state: state_of(&state).ok_or(StoreError::Corrupt)?,
                created_at: at,
            });
        }
        Ok(out)
    }

    /// Changes an item's title, note or state. Returns the updated item.
    pub fn organizer_edit(
        &self,
        id: i64,
        edit: &OrganizerEdit,
    ) -> Result<OrganizerItem, StoreError> {
        if let Some(title) = &edit.title
            && title.chars().count() > MAX_ORGANIZER_TITLE_CHARS
        {
            return Err(StoreError::InvalidInput);
        }
        if let Some(note) = &edit.note
            && note.chars().count() > MAX_ORGANIZER_NOTE_CHARS
        {
            return Err(StoreError::InvalidInput);
        }
        {
            let writer = self.lock_writer()?;
            let changed = writer
                .execute(
                    "UPDATE organizer_item SET
                        title = COALESCE(?2, title),
                        note = COALESCE(?3, note),
                        state = COALESCE(?4, state)
                      WHERE id = ?1",
                    rusqlite::params![id, edit.title, edit.note, edit.state.map(state_text),],
                )
                .map_err(map_sqlite_err)?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
        }
        self.organizer_items()?
            .into_iter()
            .find(|i| i.id == id)
            .ok_or(StoreError::NotFound)
    }

    /// Removes an item from the Organizer.
    pub fn organizer_remove(&self, id: i64) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let changed = writer
            .execute("DELETE FROM organizer_item WHERE id = ?1", [id])
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }
}
