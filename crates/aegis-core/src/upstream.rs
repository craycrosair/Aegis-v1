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
//!   (ADR-0044 decision 6). A request that Aelo or an agent proposed and the
//!   operator approved does: it is sent as Repeater sends. Its card shows the
//!   route, and it is sent by that route or not at all.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use aegis_ca::{Keyring, KeyringError, Zeroizing};
use aegis_model::{
    AiRoute, ErrorCode, ProjectId, Scheme, UpstreamCredentialChange, UpstreamCredentials,
    UpstreamProxy, UpstreamProxyInput, UpstreamRuleInput, UpstreamSettings,
};
use aegis_net::{PolicyUnavailable, ProxyCredentials, Routes, UpstreamRoute, UpstreamSecret};
use aegis_scope::Destination;
use aegis_store::StoreError;

use crate::{Aegis, Inner, Result, error};

/// How long a route whose password could not be read is kept before the
/// keyring is asked again. Asking on every connection could put an unlock
/// prompt in front of the operator again and again.
const RETRY_UNAVAILABLE: Duration = Duration::from_secs(60);

/// A project's routes as last built, and when to build them again because a
/// password could not be read.
type Built = (Arc<Routes>, Option<Instant>);

/// The routes built so far. The count goes up at every change of settings, so
/// routes read before a change are not kept after it (E-14).
#[derive(Default)]
struct RouteCache {
    changes: u64,
    built: HashMap<ProjectId, Built>,
}

/// The keyring and each project's routes as last built.
pub(crate) struct UpstreamState {
    keyring: Arc<dyn Keyring>,
    routes: Mutex<RouteCache>,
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

    fn cache(&self) -> std::sync::MutexGuard<'_, RouteCache> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn forget(&self, id: &ProjectId) {
        let mut cache = self.cache();
        cache.changes += 1;
        cache.built.remove(id);
    }

    /// The project's routes if they are built, and otherwise the count of
    /// changes to build them against.
    fn cached(&self, id: &ProjectId) -> std::result::Result<Arc<Routes>, u64> {
        let cache = self.cache();
        match cache.built.get(id) {
            Some((routes, retry_after)) if retry_after.is_none_or(|at| Instant::now() < at) => {
                Ok(routes.clone())
            }
            _ => Err(cache.changes),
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
    loop {
        let changes = match inner.upstream.cached(project) {
            Ok(routes) => return Ok(routes),
            Err(changes) => changes,
        };
        let built = build_routes(inner, project).await?;
        let mut cache = inner.upstream.cache();
        // The settings may have changed while the keyring was answering, for
        // as long as its unlock prompt was open. Then they are read again.
        if cache.changes == changes {
            cache.built.insert(project.clone(), built.clone());
            return Ok(built.0);
        }
    }
}

async fn build_routes(
    inner: &Arc<Inner>,
    project: &ProjectId,
) -> std::result::Result<Built, PolicyUnavailable> {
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
    let mut secrets = HashMap::with_capacity(settings.proxies.len());
    for saved in &settings.proxies {
        if !saved.has_credentials {
            continue;
        }
        let secret = match inner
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
        };
        secrets.insert(saved.id, secret);
    }
    let routes = Routes::from_settings(settings, |saved| {
        secrets.remove(&saved.id).unwrap_or(UpstreamSecret::None)
    })
    .map_err(|_| PolicyUnavailable)?;
    Ok((Arc::new(routes), retry_after))
}

/// A picked route as an approval card shows it and an approval is bound to it.
pub(crate) fn shown_route(picked: Option<&UpstreamRoute>, scheme: Scheme) -> AiRoute {
    picked.map_or(AiRoute::Direct, |route| {
        let proxy = route.proxy();
        AiRoute::Upstream {
            name: proxy.name.clone(),
            kind: proxy.kind,
            host: proxy.host.clone(),
            port: proxy.port,
            readable: scheme == Scheme::Http,
        }
    })
}

/// How the settings, as they are now, would route a request. Holds no
/// password and never asks the keyring, so nothing can be sent with it.
pub(crate) struct RoutesShown(Routes);

impl RoutesShown {
    pub(crate) fn route_to(&self, destination: &Destination) -> AiRoute {
        shown_route(
            self.0
                .pick(destination.host(), destination.port())
                .as_deref(),
            destination.scheme(),
        )
    }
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
    pub(crate) fn routes_shown(&self, id: &ProjectId) -> Result<RoutesShown> {
        Routes::from_settings(self.upstream_settings(id)?, |_| UpstreamSecret::None)
            .map(RoutesShown)
            .map_err(|e| error(ErrorCode::InvalidInput, e.to_string()))
    }

    /// Ends the waiting approvals that a change of the settings would send
    /// another way, at once rather than when somebody next looks. Sending
    /// checks the route again whether or not this ran.
    fn upstream_changed(&self, id: &ProjectId) {
        if let Err(e) = self.ai_sweep(id) {
            tracing::warn!(
                code = e.code.as_str(),
                "waiting approvals were not checked after an upstream change"
            );
        }
    }

    /// A project's upstream proxies and rules. No password is ever returned.
    pub fn upstream_settings(&self, id: &ProjectId) -> Result<UpstreamSettings> {
        self.db(id)?.upstream_settings().map_err(store_problem)
    }

    /// Adds an upstream proxy (`proxy_id` `None`) or changes one, and its
    /// keyring entry. Connections made under the old settings end. Audited,
    /// like a change of scope.
    pub async fn save_upstream_proxy(
        &self,
        id: &ProjectId,
        proxy_id: Option<i64>,
        input: UpstreamProxyInput,
        credentials: UpstreamCredentialChange,
    ) -> Result<UpstreamProxy> {
        let result = self
            .save_upstream_proxy_now(id, proxy_id, input, credentials)
            .await;
        // Also after an error: the settings may be saved without a password.
        self.upstream_changed(id);
        self.audited("upstream_proxy_save", Some(id), result)
    }

    async fn save_upstream_proxy_now(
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
                let saved = settings
                    .proxies
                    .iter()
                    .find(|p| p.id == pid)
                    .ok_or_else(|| store_problem(StoreError::NotFound))?;
                // A password is for the upstream it was given to. Moving it to
                // another host, port or kind is refused, so it is never sent
                // somewhere the operator did not enter it for (review U-2).
                let moved = saved.proxy.host != input.host
                    || saved.proxy.port != input.port
                    || saved.proxy.kind != input.kind;
                if moved
                    && saved.has_credentials
                    && matches!(credentials, UpstreamCredentialChange::Keep)
                {
                    return Err(error(
                        ErrorCode::InvalidInput,
                        "the upstream's host, port or kind changed, so its stored password is not                          kept: enter the user name and password again, or remove them",
                    ));
                }
                saved.has_credentials
            }
            None => false,
        };
        let keeps = matches!(credentials, UpstreamCredentialChange::Keep) && had;
        // Saved first without credentials when they change, so a keyring
        // that refuses leaves an upstream that asks for none rather than one
        // that claims a password it does not have.
        let saved = inner.changing(id, || {
            let done = db.save_upstream_proxy(proxy_id, &input, keeps);
            // Last, so routes read before the write are not kept.
            inner.upstream.forget(id);
            done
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
    /// names it. Audited.
    pub async fn delete_upstream_proxy(&self, id: &ProjectId, proxy_id: i64) -> Result<()> {
        let result = self.delete_upstream_proxy_now(id, proxy_id).await;
        self.audited("upstream_proxy_delete", Some(id), result)
    }

    async fn delete_upstream_proxy_now(&self, id: &ProjectId, proxy_id: i64) -> Result<()> {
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
                let done = db.delete_upstream_proxy(proxy_id);
                // Last, so routes read before the write are not kept.
                inner.upstream.forget(id);
                done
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
    /// made under the old rules end. Audited.
    pub fn set_upstream_rules(
        &self,
        id: &ProjectId,
        rules: Vec<UpstreamRuleInput>,
    ) -> Result<Vec<UpstreamRuleInput>> {
        let result = self.set_upstream_rules_now(id, rules);
        self.upstream_changed(id);
        self.audited("upstream_rules_set", Some(id), result)
    }

    fn set_upstream_rules_now(
        &self,
        id: &ProjectId,
        rules: Vec<UpstreamRuleInput>,
    ) -> Result<Vec<UpstreamRuleInput>> {
        let inner = self.inner()?.clone();
        let db = self.db(id)?;
        inner
            .changing(id, || {
                let done = db.set_upstream_rules(&rules);
                // Last, so routes read before the write are not kept.
                inner.upstream.forget(id);
                done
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

    fn proxy(host: &str) -> UpstreamProxyInput {
        UpstreamProxyInput {
            name: "corp".to_owned(),
            kind: aegis_model::UpstreamKind::Http,
            host: host.to_owned(),
            port: 3128,
            allow_cleartext_credentials: false,
        }
    }

    fn set() -> UpstreamCredentialChange {
        UpstreamCredentialChange::Set {
            user: "alice".to_owned(),
            password: "pw".to_owned(),
        }
    }

    /// Review U-1: every change to upstreams and their rules is in the audit
    /// log, failures too, like scope and match-and-replace changes.
    #[tokio::test]
    async fn upstream_changes_are_audited() {
        let dir = tempfile::tempdir().unwrap();
        let aegis = Aegis::open_with(
            dir.path(),
            Arc::new(aegis_ca::MemoryKeyring::default()),
            Err("no network in this test".to_owned()),
        );
        let id = aegis.create_project("audit").unwrap().id;
        let saved = aegis
            .save_upstream_proxy(&id, None, proxy("127.0.0.1"), set())
            .await
            .unwrap();
        aegis.set_upstream_rules(&id, Vec::new()).unwrap();
        let bad_rule = UpstreamRuleInput {
            host_match: aegis_model::UpstreamHostMatch::Any,
            host: String::new(),
            port: None,
            upstream: Some(saved.id + 1),
            enabled: true,
        };
        assert!(aegis.set_upstream_rules(&id, vec![bad_rule]).is_err());
        aegis.delete_upstream_proxy(&id, saved.id).await.unwrap();
        let entries = aegis.inner().unwrap().store.audit_entries(20).unwrap();
        let seen: Vec<(String, aegis_store::AuditOutcome)> = entries
            .iter()
            .filter(|e| e.action.starts_with("upstream_"))
            .map(|e| (e.action.clone(), e.outcome))
            .rev()
            .collect();
        assert_eq!(
            seen,
            [
                (
                    "upstream_proxy_save".to_owned(),
                    aegis_store::AuditOutcome::Ok
                ),
                (
                    "upstream_rules_set".to_owned(),
                    aegis_store::AuditOutcome::Ok
                ),
                (
                    "upstream_rules_set".to_owned(),
                    aegis_store::AuditOutcome::Failed
                ),
                (
                    "upstream_proxy_delete".to_owned(),
                    aegis_store::AuditOutcome::Ok
                ),
            ]
        );
        assert!(
            entries
                .iter()
                .all(|e| e.project_id.as_ref() == Some(&id) || !e.action.starts_with("upstream_"))
        );
    }

    /// Review U-2: a stored password is never carried to another upstream.
    #[tokio::test]
    async fn moving_an_upstream_asks_for_its_password_again() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(aegis_ca::MemoryKeyring::default());
        let aegis = Aegis::open_with(
            dir.path(),
            keyring.clone(),
            Err("no network in this test".to_owned()),
        );
        let id = aegis.create_project("move").unwrap().id;
        let saved = aegis
            .save_upstream_proxy(&id, None, proxy("127.0.0.1"), set())
            .await
            .unwrap();
        let key = keyring_id(&id, saved.id);

        // A new name with the same address keeps the password.
        let renamed = UpstreamProxyInput {
            name: "office".to_owned(),
            ..proxy("127.0.0.1")
        };
        let kept = aegis
            .save_upstream_proxy(&id, Some(saved.id), renamed, UpstreamCredentialChange::Keep)
            .await
            .unwrap();
        assert!(kept.has_credentials);

        // Another host, port or kind with "keep": refused, nothing changes.
        let elsewhere = [
            proxy("10.0.0.9"),
            UpstreamProxyInput {
                port: 8080,
                ..proxy("127.0.0.1")
            },
            UpstreamProxyInput {
                kind: aegis_model::UpstreamKind::Socks5,
                ..proxy("127.0.0.1")
            },
        ];
        for moved in elsewhere {
            let refused = aegis
                .save_upstream_proxy(&id, Some(saved.id), moved, UpstreamCredentialChange::Keep)
                .await
                .unwrap_err();
            assert_eq!(refused.code, ErrorCode::InvalidInput);
            assert!(
                refused
                    .message
                    .contains("enter the user name and password again")
            );
        }
        let settings = aegis.upstream_settings(&id).unwrap();
        assert_eq!(settings.proxies[0].proxy.host, "127.0.0.1");
        assert!(settings.proxies[0].has_credentials);
        assert!(keyring.fetch(&key).await.is_ok());

        // With the password entered again, or removed, the move is saved.
        let moved = aegis
            .save_upstream_proxy(&id, Some(saved.id), proxy("10.0.0.9"), set())
            .await
            .unwrap();
        assert!(moved.has_credentials);
        let cleared = aegis
            .save_upstream_proxy(
                &id,
                Some(saved.id),
                proxy("10.0.0.8"),
                UpstreamCredentialChange::Clear,
            )
            .await
            .unwrap();
        assert!(!cleared.has_credentials);
        assert!(keyring.fetch(&key).await.is_err());
    }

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
