// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The Organizer worklist: saving a request, listing newest first, editing the
//! title, note and state, length limits, and removal.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_model::{OrganizerState, Scheme};
use aegis_store::{
    MAX_ORGANIZER_NOTE_CHARS, MAX_ORGANIZER_TITLE_CHARS, NewOrganizerItem, OrganizerEdit,
    ProjectDb, Store, StoreError,
};

fn item(path: &str) -> NewOrganizerItem {
    NewOrganizerItem {
        exchange_id: None,
        scheme: Scheme::Https,
        method: "GET".to_owned(),
        host: "a.test".to_owned(),
        path: path.to_owned(),
        status: Some(200),
        title: format!("GET {path}"),
        note: String::new(),
    }
}

fn open() -> (tempfile::TempDir, Store, ProjectDb) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("work").unwrap();
    let db = store.open_project(&project.id).unwrap();
    (dir, store, db)
}

#[test]
fn saved_items_are_listed_newest_first() {
    let (_dir, _store, db) = open();
    let first = db.organizer_add(&item("/one")).unwrap();
    let second = db.organizer_add(&item("/two")).unwrap();

    assert_eq!(first.state, OrganizerState::Open);
    let list = db.organizer_items().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].id, second.id);
    assert_eq!(list[0].path, "/two");
    assert_eq!(list[1].id, first.id);
}

#[test]
fn an_edit_changes_only_the_given_fields() {
    let (_dir, _store, db) = open();
    let saved = db.organizer_add(&item("/login")).unwrap();

    let updated = db
        .organizer_edit(
            saved.id,
            &OrganizerEdit {
                state: Some(OrganizerState::InProgress),
                note: Some("looks exploitable".to_owned()),
                ..OrganizerEdit::default()
            },
        )
        .unwrap();
    assert_eq!(updated.state, OrganizerState::InProgress);
    assert_eq!(updated.note, "looks exploitable");
    assert_eq!(updated.title, "GET /login", "title left unchanged");

    let only_title = db
        .organizer_edit(
            saved.id,
            &OrganizerEdit {
                title: Some("Auth bypass".to_owned()),
                ..OrganizerEdit::default()
            },
        )
        .unwrap();
    assert_eq!(only_title.title, "Auth bypass");
    assert_eq!(only_title.state, OrganizerState::InProgress, "state kept");
    assert_eq!(only_title.note, "looks exploitable", "note kept");
}

#[test]
fn over_long_title_or_note_is_rejected() {
    let (_dir, _store, db) = open();
    let mut big = item("/x");
    big.title = "t".repeat(MAX_ORGANIZER_TITLE_CHARS + 1);
    assert!(matches!(
        db.organizer_add(&big),
        Err(StoreError::InvalidInput)
    ));

    let saved = db.organizer_add(&item("/x")).unwrap();
    let long_note = "n".repeat(MAX_ORGANIZER_NOTE_CHARS + 1);
    assert!(matches!(
        db.organizer_edit(
            saved.id,
            &OrganizerEdit {
                note: Some(long_note),
                ..OrganizerEdit::default()
            },
        ),
        Err(StoreError::InvalidInput)
    ));
}

#[test]
fn editing_or_removing_a_missing_item_is_not_found() {
    let (_dir, _store, db) = open();
    assert!(matches!(
        db.organizer_edit(999, &OrganizerEdit::default()),
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        db.organizer_remove(999),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn a_removed_item_is_gone() {
    let (_dir, _store, db) = open();
    let saved = db.organizer_add(&item("/gone")).unwrap();
    db.organizer_remove(saved.id).unwrap();
    assert!(db.organizer_items().unwrap().is_empty());
}
