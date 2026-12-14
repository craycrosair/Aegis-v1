// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The Organizer worklist: set a request aside with a title, note and state,
//! and work through it. The request is saved from an exchange; the Organizer
//! keeps a reference and a copy of the key details.

use aegis_model::{OrganizerItem, OrganizerState, ProjectId};
use aegis_store::{NewOrganizerItem, OrganizerEdit};

use crate::live::blocking;
use crate::{Aegis, Result, from_store};

impl Aegis {
    /// Saves the given exchange to the Organizer. When no title is given, the
    /// method and path stand in for one.
    pub async fn organizer_add(
        &self,
        id: &ProjectId,
        exchange_id: i64,
        title: Option<String>,
    ) -> Result<OrganizerItem> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            let db = this.db(&owned)?;
            let detail = db.exchange_detail(exchange_id).map_err(from_store)?;
            let entry = detail.entry;
            let title = title
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| format!("{} {}", entry.method, entry.path));
            db.organizer_add(&NewOrganizerItem {
                exchange_id: Some(entry.id),
                scheme: entry.scheme,
                method: entry.method,
                host: entry.host,
                path: entry.path,
                status: entry.status,
                title,
                note: String::new(),
            })
            .map_err(from_store)
        })
        .await;
        self.audited("organizer_add", Some(id), result)
    }

    /// Every Organizer item for the project, newest first.
    pub async fn organizer_items(&self, id: &ProjectId) -> Result<Vec<OrganizerItem>> {
        let this = self.clone();
        let owned = id.clone();
        blocking(move || this.db(&owned)?.organizer_items().map_err(from_store)).await
    }

    /// Changes an item's title, note or state.
    pub async fn organizer_edit(
        &self,
        id: &ProjectId,
        item_id: i64,
        title: Option<String>,
        note: Option<String>,
        state: Option<OrganizerState>,
    ) -> Result<OrganizerItem> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            this.db(&owned)?
                .organizer_edit(item_id, &OrganizerEdit { title, note, state })
                .map_err(from_store)
        })
        .await;
        self.audited("organizer_edit", Some(id), result)
    }

    /// Removes an item from the Organizer.
    pub async fn organizer_remove(&self, id: &ProjectId, item_id: i64) -> Result<()> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            this.db(&owned)?
                .organizer_remove(item_id)
                .map_err(from_store)
        })
        .await;
        self.audited("organizer_remove", Some(id), result)
    }
}
