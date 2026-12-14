// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Test code: a failed assumption should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{fs, os::unix::fs as unix_fs};

use aegis_model::{ErrorCode, ProjectId};
use aegis_store::{Store, StoreError};
use tempfile::tempdir;

#[test]
fn project_lifecycle_listing_and_name_validation() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    assert_eq!(store.last_opened().unwrap(), None);
    assert!(store.list_projects().unwrap().is_empty());

    // Trimming and boundary lengths (1 and 100 chars including multibyte).
    let p_trimmed = store.create_project("  Beta Target  ").unwrap();
    assert_eq!(p_trimmed.name, "Beta Target");
    assert!(!p_trimmed.archived);

    let p_one = store.create_project("a").unwrap();
    assert_eq!(p_one.name, "a");

    let hundred_chars = "é".repeat(100);
    let p_hundred = store.create_project(&hundred_chars).unwrap();
    assert_eq!(p_hundred.name, hundred_chars);

    // Invalid names rejected.
    for bad in ["", "   ", "\t\n", "bad\nname", "bad\0name", "bad\tname"] {
        let err = store.create_project(bad).unwrap_err();
        assert_eq!(err, StoreError::InvalidName);
        assert_eq!(err.code(), ErrorCode::InvalidInput);
    }
    let too_long = "é".repeat(101);
    assert_eq!(
        store.create_project(&too_long).unwrap_err(),
        StoreError::InvalidName
    );

    // Case-insensitive uniqueness.
    let dup = store.create_project("beta target").unwrap_err();
    assert_eq!(dup, StoreError::NameTaken);
    assert_eq!(dup.code(), ErrorCode::InvalidInput);

    // Rename validation & case-only self-rename.
    assert_eq!(
        store.rename_project(&p_one.id, "BETA TARGET").unwrap_err(),
        StoreError::NameTaken
    );
    store
        .rename_project(&p_trimmed.id, "  beta target  ")
        .unwrap();
    assert_eq!(store.project(&p_trimmed.id).unwrap().name, "beta target");

    store.rename_project(&p_one.id, "Alpha").unwrap();
    store.set_archived(&p_hundred.id, true).unwrap();

    // Non-archived first, then by name; archived projects after.
    let listed = store.list_projects().unwrap();
    let names: Vec<&str> = listed.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["Alpha", "beta target", hundred_chars.as_str()]);

    // Unknown ID errors.
    let missing_id = ProjectId::parse("00000000-0000-4000-8000-000000000000").unwrap();
    assert_eq!(
        store.project(&missing_id).unwrap_err(),
        StoreError::NotFound
    );
    assert_eq!(
        store.rename_project(&missing_id, "Gamma").unwrap_err(),
        StoreError::NotFound
    );
    assert_eq!(
        store.set_archived(&missing_id, true).unwrap_err(),
        StoreError::NotFound
    );
    assert_eq!(
        store.open_project(&missing_id).unwrap_err(),
        StoreError::NotFound
    );
    assert_eq!(
        store.delete_project(&missing_id, "x").unwrap_err(),
        StoreError::NotFound
    );
}

#[test]
fn archive_open_last_opened_and_delete_safeguards() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    let p1 = store.create_project("First").unwrap();
    let p2 = store.create_project("Second").unwrap();

    let _db1 = store.open_project(&p1.id).unwrap();
    assert_eq!(store.last_opened().unwrap(), Some(p1.id.clone()));

    // Ensure distinct timestamp for p2.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let _db2 = store.open_project(&p2.id).unwrap();
    assert_eq!(store.last_opened().unwrap(), Some(p2.id.clone()));

    // Archiving p2 hides it from open_project and last_opened.
    store.set_archived(&p2.id, true).unwrap();
    assert_eq!(
        store.open_project(&p2.id).unwrap_err(),
        StoreError::Archived
    );
    assert_eq!(store.last_opened().unwrap(), Some(p1.id.clone()));

    // Unarchiving allows opening again.
    store.set_archived(&p2.id, false).unwrap();
    let _db2_again = store.open_project(&p2.id).unwrap();
    assert_eq!(store.last_opened().unwrap(), Some(p2.id.clone()));

    // Delete safeguards: must be archived AND exact name match.
    assert_eq!(
        store.delete_project(&p1.id, "First").unwrap_err(),
        StoreError::DeleteRefused
    );
    store.set_archived(&p1.id, true).unwrap();
    for bad_confirm in ["first", " First ", "First ", "Other", ""] {
        assert_eq!(
            store.delete_project(&p1.id, bad_confirm).unwrap_err(),
            StoreError::DeleteRefused
        );
    }

    let p1_dir = dir.path().join("projects").join(p1.id.as_str());
    assert!(p1_dir.exists());

    store.delete_project(&p1.id, "First").unwrap();
    assert!(!p1_dir.exists());
    assert_eq!(store.project(&p1.id).unwrap_err(), StoreError::NotFound);
    assert!(dir.path().join("projects").join(p2.id.as_str()).exists());
}

#[test]
fn delete_project_refuses_symlink_or_non_directory() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    // Symlink target outside projects/ containing a sentinel file.
    let outside = dir.path().join("outside_target");
    fs::create_dir(&outside).unwrap();
    let sentinel = outside.join("keep_me.txt");
    fs::write(&sentinel, b"important").unwrap();

    let p_sym = store.create_project("SymProject").unwrap();
    store.set_archived(&p_sym.id, true).unwrap();

    let sym_dir = dir.path().join("projects").join(p_sym.id.as_str());
    fs::remove_dir_all(&sym_dir).unwrap();
    unix_fs::symlink(&outside, &sym_dir).unwrap();

    assert_eq!(
        store.delete_project(&p_sym.id, "SymProject").unwrap_err(),
        StoreError::DeleteRefused
    );
    // Symlink target and sentinel must be untouched, and registry entry preserved.
    assert!(sentinel.exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"important");
    assert!(store.project(&p_sym.id).is_ok());

    // Regular file instead of directory.
    let p_file = store.create_project("FileProject").unwrap();
    store.set_archived(&p_file.id, true).unwrap();
    let file_path = dir.path().join("projects").join(p_file.id.as_str());
    fs::remove_dir_all(&file_path).unwrap();
    fs::write(&file_path, b"not a dir").unwrap();

    assert_eq!(
        store.delete_project(&p_file.id, "FileProject").unwrap_err(),
        StoreError::DeleteRefused
    );
    assert!(file_path.exists());
    assert!(store.project(&p_file.id).is_ok());
}

#[test]
fn error_messages_do_not_leak_paths_or_user_data() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let err = store.create_project("secret\nproject").unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("secret"));
    assert!(!msg.contains(&dir.path().display().to_string()));
    assert!(!msg.contains("SELECT"));
    assert!(!msg.contains("INSERT"));
}
