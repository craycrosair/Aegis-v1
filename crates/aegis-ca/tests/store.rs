#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary

//! The CA on disk (AT-02): created once, key never in plaintext, 0700/0600,
//! unlocked only with the right keyring entry or passphrase, deleted whole.

use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};

use aegis_ca::{CaError, CaStore, KeyringError, MemoryKeyring, Protection};

fn all_bytes(dir: &std::path::Path) -> Vec<u8> {
    let mut all = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        all.extend(fs::read(entry.unwrap().path()).unwrap());
    }
    all
}

#[tokio::test]
async fn keyring_protected_ca_round_trips() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join("ca");
    let keyring = Arc::new(MemoryKeyring::default());
    let store = CaStore::new(dir.clone(), keyring.clone());
    assert_eq!(store.info().unwrap(), None);
    assert_eq!(store.unlock(None).await.unwrap_err(), CaError::Missing);

    let created = store.create_with_keyring("test-host").await.unwrap();
    assert_eq!(
        store.create_with_keyring("again").await.unwrap_err(),
        CaError::Exists
    );

    let info = store.info().unwrap().unwrap();
    assert_eq!(info.protection, Protection::SecretService);
    assert_eq!(info.fingerprint, created.fingerprint());
    assert!(info.subject.starts_with("Aegis Interception CA test-host"));

    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for entry in fs::read_dir(&dir).unwrap() {
        let meta = entry.unwrap().metadata().unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    let all = all_bytes(&dir);
    assert!(!all.windows(11).any(|w| w == b"PRIVATE KEY"));

    let unlocked = store.unlock(None).await.unwrap();
    assert_eq!(unlocked.fingerprint(), created.fingerprint());

    let stranger = CaStore::new(dir.clone(), Arc::new(MemoryKeyring::default()));
    assert_eq!(
        stranger.unlock(None).await.unwrap_err(),
        CaError::Keyring(KeyringError::NotFound)
    );

    store.delete().await.unwrap();
    assert_eq!(store.info().unwrap(), None);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    assert_eq!(store.unlock(None).await.unwrap_err(), CaError::Missing);
}

#[tokio::test]
async fn no_keyring_means_a_passphrase() {
    let home = tempfile::tempdir().unwrap();
    let store = CaStore::new(
        home.path().join("ca"),
        Arc::new(MemoryKeyring::unavailable()),
    );
    assert_eq!(
        store.create_with_keyring("h").await.unwrap_err(),
        CaError::Keyring(KeyringError::Unavailable)
    );
    assert_eq!(store.info().unwrap(), None);
    assert_eq!(
        store
            .create_with_passphrase("h", "short")
            .await
            .unwrap_err(),
        CaError::WeakPassphrase(12)
    );
    let created = store
        .create_with_passphrase("h", "correct horse battery")
        .await
        .unwrap();
    assert_eq!(
        store.info().unwrap().unwrap().protection,
        Protection::Passphrase
    );
    assert_eq!(
        store.unlock(None).await.unwrap_err(),
        CaError::PassphraseRequired
    );
    assert_eq!(
        store.unlock(Some("wrong horse battery")).await.unwrap_err(),
        CaError::WrongKey
    );
    let unlocked = store.unlock(Some("correct horse battery")).await.unwrap();
    assert_eq!(unlocked.fingerprint(), created.fingerprint());
    let all = all_bytes(&home.path().join("ca"));
    assert!(!all.windows(11).any(|w| w == b"PRIVATE KEY"));
}

#[tokio::test]
async fn swapped_files_are_detected() {
    let home = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let one = CaStore::new(home.path().join("one"), keyring.clone());
    let two = CaStore::new(home.path().join("two"), keyring.clone());
    one.create_with_keyring("one").await.unwrap();
    two.create_with_keyring("two").await.unwrap();
    fs::copy(two.root_path(), one.root_path()).unwrap();
    assert!(matches!(one.info(), Err(CaError::Corrupt(_))));
    assert!(matches!(one.unlock(None).await, Err(CaError::Corrupt(_))));
}

/// Against a real Secret Service. Run inside a session with one, for example
/// `dbus-run-session -- sh -c 'echo -n test | gnome-keyring-daemon --unlock;
/// cargo test -p aegis-ca -- --ignored'` (scripts/m1-acceptance.sh does).
#[tokio::test]
#[ignore = "needs a running Secret Service"]
async fn real_secret_service_round_trips() {
    let home = tempfile::tempdir().unwrap();
    let store = CaStore::new(
        home.path().join("ca"),
        Arc::new(aegis_ca::SecretServiceKeyring),
    );
    let created = store.create_with_keyring("ss-test").await.unwrap();
    let unlocked = store.unlock(None).await.unwrap();
    assert_eq!(unlocked.fingerprint(), created.fingerprint());
    store.delete().await.unwrap();
    let again = CaStore::new(
        home.path().join("ca2"),
        Arc::new(aegis_ca::SecretServiceKeyring),
    );
    assert_eq!(again.unlock(None).await.unwrap_err(), CaError::Missing);
}
