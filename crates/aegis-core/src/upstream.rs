// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! A project's upstream proxies (ADR-0044): settings, the keyring, and the
//! routes the policy hands to `aegis-net`.
//!
//! - Settings live in the project database; user names and passwords live
//!   only in the desktop keyring, never in the project, an export or an
//!   archive.
//! - Routes are read after scope decides and never widen it; `aegis-net`
//!   enforces that, with the address checks and the password rule.
//! - A change to the settings goes through `Inner::changing`, so connections
//!   made under the old route end at once, as after a scope change.
//! - Aelo's model calls and the Collaborator poll do not use an upstream
//!   (ADR-0044 decision 6).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use aegis_ca::{Keyring, KeyringError, Zeroizing};
use aegis_model::{
    ErrorCode, ProjectId, UpstreamCredentialChange, UpstreamCredentials, UpstreamProxy,
    UpstreamProxyInput, UpstreamRuleInput, UpstreamSettings,
};
use aegis_net::{PolicyUnavailable, ProxyCredentials, Routes, UpstreamRoute, UpstreamSecret};
use aegis_store::StoreError;

use crate::{Aegis, Inner, Result, error};

/// How long a route whose password could not be read is kept before the
/// keyring is asked again. Asking on every connection could put an unlock
/// prompt in front of the operator again and again.
const RETRY_UNAVAILABLE: Duration = Duration::from_secs(60);

/// A project's routes as last built, and when to build them again because a
/// password could not be read.
type Built = (Arc<Routes>, Option<Instant>);

/// The keyring and each project's routes as last built.
pub(crate) struct UpstreamState {
    keyring: Arc<dyn Keyring>,
    routes: Mutex<HashMap<ProjectId, Built>>,
}

impl std::fmt::Debug for UpstreamState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UpstreamState")
    }
}

impl UpstreamState {
    pub(crate) fn new(keyring: Arc<dyn Keyring>) -> Self {
        Self {
            keyring,
            routes: Mutex::default(),
        }
    }

    fn forget(&self, id: &ProjectId) {
        self.routes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }

    fn cached(&self, id: &ProjectId) -> Option<Arc<Routes>> {
        let map = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        let (routes, retry_after) = map.get(id)?;
        match retry_after {
            Some(at) if Instant::now() >= *at => None,
            _ => Some(routes.clone()),
        }
    }
}

fn keyring_id(project: &ProjectId, proxy: i64) -> String {
    format!("upstream-{}-{proxy}", project.as_str())
}

/// `user` and `password` joined by a line break, which neither may contain.
fn encode(credentials: &UpstreamCredentials) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        credentials.user.len() + 1 + credentials.password.len(),
    ));
    out.extend_from_slice(credentials.user.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(credentials.password.as_bytes());
    out
}

fn decode(secret: &[u8]) -> Option<ProxyCredentials> {
    let text = std::str::from_utf8(secret).ok()?;
    let (user, password) = text.split_once('\n')?;
    (!user.is_empty() && !password.is_empty())
        .then(|| ProxyCredentials::new(user.to_owned(), password.to_owned()))
}

fn keyring_problem(e: &KeyringError) -> String {
    match e {
        KeyringError::Unavailable => "no desktop keyring (Secret Service) is running; start GNOME Keyring or KWallet".to_owned(),
        KeyringError::Locked | KeyringError::Dismissed => "the desktop keyring is locked; unlock it".to_owned(),
        KeyringError::NotFound => "it is not in this computer's keyring; enter it again in the upstream proxy settings (an imported project never brings passwords with it)".to_owned(),
        other => format!("the keyring refused: {other}"),
    }
}

fn store_problem(e: StoreError) -> aegis_model::AegisError {
    match e {
        StoreError::NameTaken => error(
            ErrorCode::InvalidInput,
            "an upstream proxy with that name already exists",
        ),
        StoreError::InvalidInput => error(
            ErrorCode::InvalidInput,
            "the upstream proxy settings were refused; check each field",
        ),
        StoreError::NotFound => error(ErrorCode::NotFound, "that upstream proxy no longer exists"),
        other => error(other.code(), other.to_string()),
    }
}

/// Builds a project's routes from storage and the keyring. Storage that
/// cannot be read gives no routes at all, so nothing is sent; a password
/// that cannot be read stops only the upstream that needs it.
pub(crate) async fn routes(
    inner: &Arc<Inner>,
    project: &ProjectId,
) -> std::result::Result<Arc<Routes>, PolicyUnavailable> {
    if let Some(routes) = inner.upstream.cached(project) {
        return Ok(routes);
    }
    let settings = {
        let inner = inner.clone();
        let project = project.clone();
        tokio::task::spawn_blocking(move || {
            inner
                .db(&project)
                .and_then(|db| db.upstream_settings())
                .map_err(|_| PolicyUnavailable)
        })
        .await
        .map_err(|_| PolicyUnavailable)??
    };
    let mut retry_after = None;
    let mut proxies = Vec::with_capacity(settings.proxies.len());
    for saved in settings.proxies {
        let secret = if saved.has_credentials {
            match inner
                .upstream
                .keyring
                .fetch(&keyring_id(project, saved.id))
                .await
            {
                Ok(bytes) => match decode(&bytes) {
                    Some(credentials) => UpstreamSecret::Present(credentials),
                    None => UpstreamSecret::Unavailable(
                        "the keyring holds something Aegis cannot read; enter the password again"
                            .to_owned(),
                    ),
                },
                Err(e) => {
                    retry_after = Some(Instant::now() + RETRY_UNAVAILABLE);
                    UpstreamSecret::Unavailable(keyring_problem(&e))
                }
            }
        } else {
            UpstreamSecret::None
        };
        proxies.push(UpstreamRoute {
            id: saved.id,
            proxy: saved.proxy,
            secret,
        });
    }
    let routes = Arc::new(Routes::new(proxies, settings.rules).map_err(|_| PolicyUnavailable)?);
    inner
        .upstream
        .routes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(project.clone(), (routes.clone(), retry_after));
    Ok(routes)
}

/// Removes a deleted project's upstream passwords from the keyring, in the
/// background, as with the callback server's secret.
pub(crate) fn forget_secrets(inner: &Inner, project: &ProjectId, proxies: &[i64]) {
    inner.upstream.forget(project);
    let keyring = inner.upstream.keyring.clone();
    let keys: Vec<String> = proxies.iter().map(|id| keyring_id(project, *id)).collect();
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            for key in keys {
                if let Err(e) = keyring.remove(&key).await
                    && !matches!(e, KeyringError::NotFound)
                {
                    tracing::warn!(error = %e, "a deleted project's upstream password stayed in the keyring");
                }
            }
        });
    }
}

impl Aegis {
    /// A project's upstream proxies and rules. No password is ever returned.
    pub fn upstream_settings(&self, id: &ProjectId) -> Result<UpstreamSettings> {
        self.db(id)?.upstream_settings().map_err(store_problem)
    }

    /// Adds an upstream proxy (`proxy_id` `None`) or changes one, and its
    /// keyring entry. Connections made under the old settings end.
    pub async fn save_upstream_proxy(
        &self,
        id: &ProjectId,
        proxy_id: Option<i64>,
        input: UpstreamProxyInput,
        credentials: UpstreamCredentialChange,
    ) -> Result<UpstreamProxy> {
        let inner = self.inner()?.clone();
        let input = input
            .validated()
            .map_err(|e| error(ErrorCode::InvalidInput, e.to_string()))?;
        let new_credentials = match &credentials {
            UpstreamCredentialChange::Set { user, password } => {
                let c = UpstreamCredentials {
                    user: user.clone(),
                    password: password.clone(),
                };
                c.validate()
                    .map_err(|e| error(ErrorCode::InvalidInput, e.to_string()))?;
                Some(c)
            }
            UpstreamCredentialChange::Keep | UpstreamCredentialChange::Clear => None,
        };
        let db = self.db(id)?;
        let had = match proxy_id {
            Some(pid) => {
                let settings = db.upstream_settings().map_err(store_problem)?;
                settings
                    .proxies
                    .iter()
                    .find(|p| p.id == pid)
                    .ok_or_else(|| store_problem(StoreError::NotFound))?
                    .has_credentials
            }
            None => false,
        };
        let keeps = matches!(credentials, UpstreamCredentialChange::Keep) && had;
        // Saved first without credentials when they change, so a keyring
        // that refuses leaves an upstream that asks for none rather than one
        // that claims a password it does not have.
        let saved = inner.changing(id, || {
            inner.upstream.forget(id);
            db.save_upstream_proxy(proxy_id, &input, keeps)
        });
        let mut saved = saved.map_err(store_problem)?;
        let key = keyring_id(id, saved.id);
        match (&credentials, new_credentials) {
            (UpstreamCredentialChange::Set { .. }, Some(c)) => {
                let _ = inner.upstream.keyring.remove(&key).await;
                inner
                    .upstream
                    .keyring
                    .store(&key, &encode(&c))
                    .await
                    .map_err(|e| {
                        error(
                            ErrorCode::PermissionDenied,
                            format!(
                                "the upstream proxy was saved without its password: {}",
                                keyring_problem(&e)
                            ),
                        )
                    })?;
                db.set_upstream_has_credentials(saved.id, true)
                    .map_err(store_problem)?;
                saved.has_credentials = true;
            }
            (UpstreamCredentialChange::Clear, _) => {
                match inner.upstream.keyring.remove(&key).await {
                    Ok(()) | Err(KeyringError::NotFound) => {}
                    Err(e) => {
                        return Err(error(
                            ErrorCode::PermissionDenied,
                            format!(
                                "Aegis no longer uses the password, but it is still in the keyring: {}",
                                keyring_problem(&e)
                            ),
                        ));
                    }
                }
            }
            _ => {}
        }
        inner.upstream.forget(id);
        tracing::info!(project = ?id, upstream = saved.id, kind = saved.proxy.kind.as_str(), "upstream proxy saved");
        Ok(saved)
    }

    /// Deletes an upstream proxy and its keyring entry. Refused while a rule
    /// names it.
    pub async fn delete_upstream_proxy(&self, id: &ProjectId, proxy_id: i64) -> Result<()> {
        let inner = self.inner()?.clone();
        let db = self.db(id)?;
        let used = db
            .upstream_settings()
            .map_err(store_problem)?
            .rules
            .iter()
            .any(|r| r.upstream == Some(proxy_id));
        if used {
            return Err(error(
                ErrorCode::InvalidInput,
                "a rule still uses this upstream proxy; change or remove that rule first",
            ));
        }
        inner
            .changing(id, || {
                inner.upstream.forget(id);
                db.delete_upstream_proxy(proxy_id)
            })
            .map_err(store_problem)?;
        match inner
            .upstream
            .keyring
            .remove(&keyring_id(id, proxy_id))
            .await
        {
            Ok(()) | Err(KeyringError::NotFound) => Ok(()),
            Err(e) => Err(error(
                ErrorCode::PermissionDenied,
                format!(
                    "the upstream proxy was deleted, but its password is still in the keyring: {}",
                    keyring_problem(&e)
                ),
            )),
        }
    }

    /// Replaces a project's rules, in the order they are tried. Connections
    /// made under the old rules end.
    pub fn set_upstream_rules(
        &self,
        id: &ProjectId,
        rules: Vec<UpstreamRuleInput>,
    ) -> Result<Vec<UpstreamRuleInput>> {
        let inner = self.inner()?.clone();
        let db = self.db(id)?;
        inner
            .changing(id, || {
                inner.upstream.forget(id);
                db.set_upstream_rules(&rules)
            })
            .map_err(|e| match e {
                StoreError::InvalidInput => {
                    // Say which rule, from the model's own check.
                    let ids: Vec<i64> = db
                        .upstream_settings()
                        .map(|s| s.proxies.iter().map(|p| p.id).collect())
                        .unwrap_or_default();
                    let reason = rules
                        .iter()
                        .enumerate()
                        .find_map(|(i, r)| {
                            r.validated(&ids)
                                .err()
                                .map(|e| format!("rule {}: {e}", i + 1))
                        })
                        .unwrap_or_else(|| {
                            format!("at most {} rules", aegis_model::MAX_UPSTREAM_RULES)
                        });
                    error(ErrorCode::InvalidInput, reason)
                }
                other => store_problem(other),
            })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn credentials_round_trip_through_their_keyring_form() {
        let c = UpstreamCredentials {
            user: "alice".to_owned(),
            password: "p:w with spaces".to_owned(),
        };
        let decoded = decode(&encode(&c)).unwrap();
        assert_eq!(format!("{decoded:?}"), "ProxyCredentials(..)");
        assert!(decode(b"no-separator").is_none());
        assert!(decode(b"\npassword").is_none());
        assert!(decode(&[0xFF, b'\n', b'x']).is_none());
    }
}
