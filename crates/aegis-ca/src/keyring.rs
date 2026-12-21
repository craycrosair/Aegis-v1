// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Where the key that seals the CA key lives when a desktop keyring exists.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Mutex, PoisonError},
};

use secret_service::{EncryptionType, SecretService};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyringError {
    #[error("no Secret Service is running in this session")]
    Unavailable,
    #[error("the keyring is locked")]
    Locked,
    #[error("the unlock prompt was dismissed")]
    Dismissed,
    #[error("the CA's key is not in the keyring")]
    NotFound,
    #[error("{0}")]
    Other(String),
}

type Boxed<'a, T> = Pin<Box<dyn Future<Output = Result<T, KeyringError>> + Send + 'a>>;

/// A store for one small secret per CA, named by the CA's fingerprint.
pub trait Keyring: Send + Sync {
    fn store<'a>(&'a self, id: &'a str, secret: &'a [u8]) -> Boxed<'a, ()>;
    fn fetch<'a>(&'a self, id: &'a str) -> Boxed<'a, Zeroizing<Vec<u8>>>;
    fn remove<'a>(&'a self, id: &'a str) -> Boxed<'a, ()>;
}

const APPLICATION: &str = "aegis";
const PURPOSE: &str = "ca-key-wrapping";

fn convert(error: secret_service::Error) -> KeyringError {
    match error {
        secret_service::Error::Unavailable => KeyringError::Unavailable,
        secret_service::Error::Locked => KeyringError::Locked,
        secret_service::Error::Prompt | secret_service::Error::PromptDisconnected => {
            KeyringError::Dismissed
        }
        secret_service::Error::NoResult => KeyringError::NotFound,
        secret_service::Error::Zbus(e) => {
            // No session bus, or nothing answering on it.
            let text = e.to_string();
            if text.contains("ServiceUnknown")
                || text.contains("DBUS_SESSION_BUS_ADDRESS")
                || text.contains("No such file")
                || text.contains("Connection refused")
            {
                KeyringError::Unavailable
            } else {
                KeyringError::Other(text)
            }
        }
        other => KeyringError::Other(other.to_string()),
    }
}

/// The freedesktop Secret Service (GNOME Keyring, KWallet, KeePassXC), for
/// the key that seals the CA key.
#[derive(Debug, Default)]
pub struct SecretServiceKeyring;

/// The same Secret Service, for API keys of AI model providers. Kept apart from
/// the CA's item so each shows under its own name in the keyring manager.
#[derive(Debug, Default)]
pub struct ProviderKeyring;

/// The Secret Service, for the poll secrets of out-of-band callback servers
/// (ADR-0038). Kept apart from the CA key and model API keys.
#[derive(Debug, Clone, Copy, Default)]
pub struct CallbackKeyring;

/// The Secret Service, for the user names and passwords of upstream proxies
/// (ADR-0044). Kept apart from every other secret.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpstreamKeyring;

const PROVIDER_PURPOSE: &str = "ai-provider-key";
const CALLBACK_PURPOSE: &str = "oob-poll-secret";
const UPSTREAM_PURPOSE: &str = "upstream-proxy-credentials";

async fn connect() -> Result<SecretService<'static>, KeyringError> {
    SecretService::connect(EncryptionType::Dh)
        .await
        .map_err(convert)
}

async fn store_item(
    purpose: &str,
    label: &str,
    id: &str,
    secret: &[u8],
) -> Result<(), KeyringError> {
    let service = connect().await?;
    let collection = service.get_default_collection().await.map_err(convert)?;
    collection.ensure_unlocked().await.map_err(convert)?;
    let attributes = HashMap::from([
        ("application", APPLICATION),
        ("purpose", purpose),
        ("ca", id),
    ]);
    collection
        .create_item(label, attributes, secret, true, "application/octet-stream")
        .await
        .map_err(convert)?;
    Ok(())
}

async fn fetch_item(purpose: &str, id: &str) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    let service = connect().await?;
    let attributes = HashMap::from([
        ("application", APPLICATION),
        ("purpose", purpose),
        ("ca", id),
    ]);
    let found = service.search_items(attributes).await.map_err(convert)?;
    let item = if let Some(item) = found.unlocked.into_iter().next() {
        item
    } else if let Some(item) = found.locked.into_iter().next() {
        item.unlock().await.map_err(convert)?;
        item
    } else {
        return Err(KeyringError::NotFound);
    };
    item.get_secret().await.map(Zeroizing::new).map_err(convert)
}

async fn remove_items(purpose: &str, id: &str) -> Result<(), KeyringError> {
    let service = connect().await?;
    let attributes = HashMap::from([
        ("application", APPLICATION),
        ("purpose", purpose),
        ("ca", id),
    ]);
    let found = service.search_items(attributes).await.map_err(convert)?;
    for item in found.unlocked.iter().chain(found.locked.iter()) {
        item.delete().await.map_err(convert)?;
    }
    Ok(())
}

impl Keyring for SecretServiceKeyring {
    fn store<'a>(&'a self, id: &'a str, secret: &'a [u8]) -> Boxed<'a, ()> {
        Box::pin(store_item(PURPOSE, "Aegis interception CA key", id, secret))
    }

    fn fetch<'a>(&'a self, id: &'a str) -> Boxed<'a, Zeroizing<Vec<u8>>> {
        Box::pin(fetch_item(PURPOSE, id))
    }

    fn remove<'a>(&'a self, id: &'a str) -> Boxed<'a, ()> {
        Box::pin(remove_items(PURPOSE, id))
    }
}

impl Keyring for CallbackKeyring {
    fn store<'a>(&'a self, id: &'a str, secret: &'a [u8]) -> Boxed<'a, ()> {
        Box::pin(store_item(
            CALLBACK_PURPOSE,
            "Aegis callback server secret",
            id,
            secret,
        ))
    }

    fn fetch<'a>(&'a self, id: &'a str) -> Boxed<'a, Zeroizing<Vec<u8>>> {
        Box::pin(fetch_item(CALLBACK_PURPOSE, id))
    }

    fn remove<'a>(&'a self, id: &'a str) -> Boxed<'a, ()> {
        Box::pin(remove_items(CALLBACK_PURPOSE, id))
    }
}

impl Keyring for UpstreamKeyring {
    fn store<'a>(&'a self, id: &'a str, secret: &'a [u8]) -> Boxed<'a, ()> {
        Box::pin(store_item(
            UPSTREAM_PURPOSE,
            "Aegis upstream proxy",
            id,
            secret,
        ))
    }

    fn fetch<'a>(&'a self, id: &'a str) -> Boxed<'a, Zeroizing<Vec<u8>>> {
        Box::pin(fetch_item(UPSTREAM_PURPOSE, id))
    }

    fn remove<'a>(&'a self, id: &'a str) -> Boxed<'a, ()> {
        Box::pin(remove_items(UPSTREAM_PURPOSE, id))
    }
}

impl Keyring for ProviderKeyring {
    fn store<'a>(&'a self, id: &'a str, secret: &'a [u8]) -> Boxed<'a, ()> {
        Box::pin(store_item(
            PROVIDER_PURPOSE,
            "Aegis AI model API key",
            id,
            secret,
        ))
    }

    fn fetch<'a>(&'a self, id: &'a str) -> Boxed<'a, Zeroizing<Vec<u8>>> {
        Box::pin(fetch_item(PROVIDER_PURPOSE, id))
    }

    fn remove<'a>(&'a self, id: &'a str) -> Boxed<'a, ()> {
        Box::pin(remove_items(PROVIDER_PURPOSE, id))
    }
}

/// A keyring held in memory. For tests only: the application always uses
/// [`SecretServiceKeyring`].
#[derive(Debug, Default)]
pub struct MemoryKeyring {
    items: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    unavailable: bool,
}

impl MemoryKeyring {
    /// A keyring that behaves as if no Secret Service were running.
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            items: Mutex::default(),
            unavailable: true,
        }
    }
}

impl Keyring for MemoryKeyring {
    fn store<'a>(&'a self, id: &'a str, secret: &'a [u8]) -> Boxed<'a, ()> {
        Box::pin(async move {
            if self.unavailable {
                return Err(KeyringError::Unavailable);
            }
            self.items
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id.to_owned(), Zeroizing::new(secret.to_vec()));
            Ok(())
        })
    }

    fn fetch<'a>(&'a self, id: &'a str) -> Boxed<'a, Zeroizing<Vec<u8>>> {
        Box::pin(async move {
            if self.unavailable {
                return Err(KeyringError::Unavailable);
            }
            self.items
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(id)
                .cloned()
                .ok_or(KeyringError::NotFound)
        })
    }

    fn remove<'a>(&'a self, id: &'a str) -> Boxed<'a, ()> {
        Box::pin(async move {
            if self.unavailable {
                return Err(KeyringError::Unavailable);
            }
            self.items
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(id);
            Ok(())
        })
    }
}
