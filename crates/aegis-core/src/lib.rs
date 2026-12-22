// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Use cases. The single façade behind both the UI and the agent channel, so
//! neither can gain a path the other's checks do not cover.
//!
//! Every operation that depends on a project names it explicitly.

mod access;
mod ai;
mod archive;
mod browsers;
mod capture;
mod crawl;
mod environment;
mod import;
mod interop;
mod intruder;
mod live;
mod oob;
mod organizer;
mod policy;
mod redirect;
mod report;
mod scan;
mod sequencer;
mod session;
mod upstream;
mod ws;

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use aegis_browser::Browsers;
use aegis_ca::{
    CaStore, CallbackKeyring, CertificateAuthority, Keyring, ProviderKeyring, SecretServiceKeyring,
    UpstreamKeyring,
};
use aegis_net::Egress;

use tokio::sync::Semaphore;

use aegis_lease::Authority;
use aegis_model::{
    AGENT_CONTRACT_VERSION, AegisError, AgentStatus, AppInfo, ErrorCode, Project, ProjectDetail,
    ProjectId, ProjectSettings, ScopeRuleInput, ScopeVerdict,
};
use aegis_scope::{Destination, Host, Scope, validate_rule};
use aegis_store::{AuditActor, AuditEvent, AuditOutcome, ProjectDb, Store, StoreError};

pub use aegis_ca::Zeroizing;
pub use ai::{ACTION_LIFETIME, AgentAccess, MAX_PENDING_ACTIONS, PREPARE_WAIT};
pub use archive::ARCHIVE_EXTENSION;
pub use policy::ProjectPolicy;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn app_info() -> AppInfo {
    AppInfo {
        name: "Aegis".to_owned(),
        version: VERSION.to_owned(),
    }
}

/// What the agent may learn about the application. Deliberately minimal: no
/// paths, process identifiers, host details or project data.
pub fn agent_status() -> AgentStatus {
    AgentStatus {
        app_version: VERSION.to_owned(),
        contract_version: AGENT_CONTRACT_VERSION,
        // Filled in by `AgentAccess::status` when a project is shared.
        shared_project: None,
    }
}

type Result<T> = std::result::Result<T, AegisError>;

fn error(code: ErrorCode, message: impl Into<String>) -> AegisError {
    AegisError {
        code,
        message: message.into(),
    }
}

fn from_store(e: StoreError) -> AegisError {
    error(e.code(), e.to_string())
}

#[derive(Debug)]
struct Inner {
    store: Store,
    open: Mutex<HashMap<ProjectId, Arc<ProjectDb>>>,
    /// Permission writes happen one at a time.
    writes: Mutex<()>,
    /// One per project, for as long as the engine lives.
    authorities: Mutex<HashMap<ProjectId, Authority>>,
    /// Bounds the policy reads running on the blocking pool at once.
    policy_reads: Arc<Semaphore>,
    /// The interception CA's files, and its key once unlocked.
    ca: CaStore,
    ca_key: Mutex<Option<Arc<CertificateAuthority>>>,
    /// Every connection the proxy and Repeater make goes through this.
    egress: std::result::Result<Arc<Egress>, String>,
    /// The proxy that is running, if any, and whose it is.
    proxy: Mutex<Option<live::Running>>,
    /// Starting and stopping the proxy happen one at a time.
    proxy_ops: tokio::sync::Mutex<()>,
    /// Bounds the history writes running on the blocking pool at once.
    record_slots: Arc<Semaphore>,
    browsers: Browsers,
    /// Aelo: model settings and the chat of each project.
    ai: ai::AiState,
    /// A running Intruder attack's cancel handle, per project.
    intruder_cancels: Mutex<HashMap<ProjectId, aegis_net::CancellationToken>>,
    /// A running active scan's cancel handle, per project.
    scan_cancels: Mutex<HashMap<ProjectId, aegis_net::CancellationToken>>,
    /// Each running active scan's pause switch: true holds it before its
    /// next probe.
    scan_pauses: Mutex<HashMap<ProjectId, tokio::sync::watch::Sender<bool>>>,
    /// Each running active scan's progress, counted as it goes; the window
    /// reads it when it asks, so a fast scan sends it nothing it did not ask
    /// for.
    scan_progress: Mutex<HashMap<ProjectId, aegis_model::ActiveScanProgress>>,
    /// A running Sequencer collection's cancel handle, per project.
    sequencer_cancels: Mutex<HashMap<ProjectId, aegis_net::CancellationToken>>,
    /// A running crawl's cancel handle, per project.
    crawl_cancels: Mutex<HashMap<ProjectId, aegis_net::CancellationToken>>,
    /// A running crawl's progress, per project, with the number of the run it
    /// belongs to, so a crawl that a newer one replaced clears only its own.
    crawl_progress: Mutex<HashMap<ProjectId, (u64, aegis_model::CrawlProgress)>>,
    /// A running interactive session macro's cancel handle, per project.
    macro_cancels: Mutex<HashMap<ProjectId, (u64, aegis_net::CancellationToken)>>,
    /// What each session rule's last login refresh left, so concurrent
    /// requests share one refresh instead of each running the macro.
    rule_sessions: session::RuleSessions,
    /// Open WebSocket replays, by replay id.
    ws_replays: ws::WsReplays,
    /// The poll secrets of out-of-band callback servers (ADR-0038 rule 7).
    oob_keyring: oob::Secrets,
    /// Upstream proxy passwords and each project's routes (ADR-0044).
    upstream: upstream::UpstreamState,
}

impl Inner {
    fn authority(&self, id: &ProjectId) -> Authority {
        self.authorities
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id.clone())
            .or_default()
            .clone()
    }

    /// The only way this engine changes what a project permits. Requests running
    /// under the old permissions are stopped before `write` touches storage, and
    /// stay stopped even if it fails (SEC-1).
    ///
    /// `write` must do its own checks, such as whether the project is archived:
    /// anything checked before it may have changed.
    fn changing<T>(&self, id: &ProjectId, write: impl FnOnce() -> T) -> T {
        // Taken first and by writers only, so no reader can wait on it.
        let _one_at_a_time = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let _change = self.authority(id).revoke();
        write()
    }

    /// The database of a project that exists and is not archived.
    fn db(&self, id: &ProjectId) -> std::result::Result<Arc<ProjectDb>, StoreError> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if self.store.project(id)?.archived {
            open.remove(id);
            return Err(StoreError::Archived);
        }
        if let Some(db) = open.get(id) {
            return Ok(db.clone());
        }
        let db = Arc::new(self.store.open_project(id)?);
        open.insert(id.clone(), db.clone());
        Ok(db)
    }

    fn forget(&self, id: &ProjectId) {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        self.ws_replays.forget(id);
    }

    /// A scope that cannot be read in full authorises nothing.
    fn scope(&self, db: &ProjectDb) -> Result<Scope> {
        let (revision, rules) = db.scope().map_err(from_store)?;
        Scope::new(db.id().clone(), revision, &rules).map_err(|_| {
            error(
                ErrorCode::OutOfScope,
                "a stored scope rule is invalid, so nothing is allowed",
            )
        })
    }
}

/// The application engine. If storage cannot be opened the app still starts, and
/// every project operation reports why.
#[derive(Debug, Clone)]
pub struct Aegis {
    inner: std::result::Result<Arc<Inner>, AegisError>,
}

impl Aegis {
    /// The engine for the desktop: the Secret Service keyring and the system
    /// resolver and trust store.
    pub fn open(data_dir: &Path) -> Self {
        let egress = Egress::system()
            .map(Arc::new)
            .map_err(|e| format!("the network layer could not start: {e}"));
        Self::open_all(
            data_dir,
            Arc::new(SecretServiceKeyring),
            Arc::new(ProviderKeyring),
            Arc::new(CallbackKeyring),
            Arc::new(UpstreamKeyring),
            egress,
        )
    }

    /// The engine with the given keyring and network layer (tests use local
    /// ones). The keyring holds both the CA key and model API keys.
    pub fn open_with(
        data_dir: &Path,
        keyring: Arc<dyn Keyring>,
        egress: std::result::Result<Arc<Egress>, String>,
    ) -> Self {
        Self::open_with_keyrings(data_dir, keyring.clone(), keyring, egress)
    }

    /// The engine with one keyring for the CA key and one for model API keys,
    /// callback server secrets and upstream proxy passwords.
    pub fn open_with_keyrings(
        data_dir: &Path,
        keyring: Arc<dyn Keyring>,
        ai_keyring: Arc<dyn Keyring>,
        egress: std::result::Result<Arc<Egress>, String>,
    ) -> Self {
        Self::open_all(
            data_dir,
            keyring,
            ai_keyring.clone(),
            ai_keyring.clone(),
            ai_keyring,
            egress,
        )
    }

    fn open_all(
        data_dir: &Path,
        keyring: Arc<dyn Keyring>,
        ai_keyring: Arc<dyn Keyring>,
        oob_keyring: Arc<dyn Keyring>,
        upstream_keyring: Arc<dyn Keyring>,
        egress: std::result::Result<Arc<Egress>, String>,
    ) -> Self {
        let inner = Store::open(data_dir)
            .map(|store| {
                Arc::new(Inner {
                    store,
                    open: Mutex::default(),
                    writes: Mutex::default(),
                    authorities: Mutex::default(),
                    policy_reads: Arc::new(Semaphore::new(policy::MAX_POLICY_READS)),
                    ca: CaStore::new(data_dir.join("ca"), keyring),
                    ca_key: Mutex::default(),
                    egress,
                    proxy: Mutex::default(),
                    proxy_ops: tokio::sync::Mutex::default(),
                    record_slots: Arc::new(Semaphore::new(capture::MAX_RECORD_WRITES)),
                    browsers: Browsers::new(data_dir.join("browsers")),
                    ai: ai::AiState::new(data_dir, ai_keyring),
                    intruder_cancels: Mutex::default(),
                    scan_cancels: Mutex::default(),
                    scan_pauses: Mutex::default(),
                    scan_progress: Mutex::default(),
                    sequencer_cancels: Mutex::default(),
                    crawl_cancels: Mutex::default(),
                    crawl_progress: Mutex::default(),
                    macro_cancels: Mutex::default(),
                    rule_sessions: Mutex::default(),
                    ws_replays: ws::WsReplays::default(),
                    oob_keyring: oob::Secrets(oob_keyring),
                    upstream: upstream::UpstreamState::new(upstream_keyring),
                })
            })
            .map_err(from_store);
        if let Err(e) = &inner {
            tracing::error!(error = %e.message, "storage is unavailable");
        }
        Self { inner }
    }

    /// An engine that has no storage, with the reason the UI should show.
    pub fn unavailable(reason: &str) -> Self {
        Self {
            inner: Err(error(ErrorCode::Internal, reason)),
        }
    }

    /// Why the engine has no storage, when it has none (another Aegis holds
    /// the data folder, unsafe permissions, a newer database, ...).
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<AegisError> {
        self.inner.as_ref().err().cloned()
    }

    /// True when another Aegis process holds this data folder.
    #[must_use]
    pub fn data_folder_in_use(&self) -> bool {
        self.inner
            .as_ref()
            .err()
            .is_some_and(|e| e.message == aegis_store::StoreError::InUse.to_string())
    }

    fn inner(&self) -> Result<&Arc<Inner>> {
        self.inner.as_ref().map_err(Clone::clone)
    }

    fn db(&self, id: &ProjectId) -> Result<Arc<ProjectDb>> {
        self.inner()?.db(id).map_err(from_store)
    }

    /// A failed audit write is reported in the log but does not undo the action.
    fn audit(
        &self,
        actor: AuditActor,
        action: &str,
        project: Option<&ProjectId>,
        outcome: AuditOutcome,
    ) {
        let Ok(inner) = self.inner() else { return };
        let event = AuditEvent {
            actor,
            action: action.to_owned(),
            project_id: project.cloned(),
            operation_id: None,
            approval_ref: None,
            outcome,
        };
        if let Err(e) = inner.store.audit(&event) {
            tracing::warn!(error = %e, action, "audit record not written");
        }
    }

    fn audited<T>(
        &self,
        action: &str,
        project: Option<&ProjectId>,
        result: Result<T>,
    ) -> Result<T> {
        let outcome = if result.is_ok() {
            AuditOutcome::Ok
        } else {
            AuditOutcome::Failed
        };
        self.audit(AuditActor::Operator, action, project, outcome);
        result
    }

    pub fn projects(&self) -> Result<Vec<Project>> {
        self.inner()?.store.list_projects().map_err(from_store)
    }

    pub fn last_opened(&self) -> Result<Option<ProjectId>> {
        self.inner()?.store.last_opened().map_err(from_store)
    }

    pub fn create_project(&self, name: &str) -> Result<Project> {
        let result = self.inner()?.store.create_project(name).map_err(from_store);
        let id = result.as_ref().ok().map(|p| p.id.clone());
        self.audited("project_create", id.as_ref(), result)
    }

    pub fn rename_project(&self, id: &ProjectId, name: &str) -> Result<()> {
        let result = self
            .inner()?
            .store
            .rename_project(id, name)
            .map_err(from_store);
        self.audited("project_rename", Some(id), result)
    }

    pub fn set_archived(&self, id: &ProjectId, archived: bool) -> Result<()> {
        let inner = self.inner()?;
        let result = inner.changing(id, || {
            if archived {
                inner.drop_proxy_of(id);
            }
            let result = inner.store.set_archived(id, archived).map_err(from_store);
            inner.forget(id);
            result
        });
        if archived && result.is_ok() {
            self.ai_project_closed(id);
        }
        let action = if archived {
            "project_archive"
        } else {
            "project_restore"
        };
        self.audited(action, Some(id), result)
    }

    /// Permanent. Needs an archived project and its exact name.
    pub fn delete_project(&self, id: &ProjectId, confirm_name: &str) -> Result<()> {
        let inner = self.inner()?;
        // Which upstream passwords to take out of the keyring afterwards. Only
        // an archived project can be deleted, so it is read from storage
        // directly.
        let upstreams: Vec<i64> = inner
            .store
            .open_project(id)
            .and_then(|db| db.upstream_settings())
            .map(|s| s.proxies.iter().map(|p| p.id).collect())
            .unwrap_or_default();
        let result = inner.changing(id, || {
            inner.drop_proxy_of(id);
            inner.forget(id);
            inner
                .store
                .delete_project(id, confirm_name)
                .map_err(from_store)
        });
        if result.is_ok() {
            // The callback server secret goes with the project (review F-7).
            oob::forget_secret(inner.oob_keyring.0.clone(), id);
            upstream::forget_secrets(inner, id, &upstreams);
            self.ai_project_deleted(id);
        }
        self.audited("project_delete", Some(id), result)
    }

    /// Opens a project and makes it the one to return to next time.
    pub fn open_project(&self, id: &ProjectId) -> Result<ProjectDetail> {
        let inner = self.inner()?;
        inner.forget(id);
        self.project_detail(id)
    }

    pub fn project_detail(&self, id: &ProjectId) -> Result<ProjectDetail> {
        let inner = self.inner()?;
        let db = self.db(id)?;
        let (scope_revision, rules) = db.scope().map_err(from_store)?;
        Ok(ProjectDetail {
            project: inner.store.project(id).map_err(from_store)?,
            settings: db.settings().map_err(from_store)?,
            rules,
            scope_revision,
            history_count: db.history_count().map_err(from_store)?,
        })
    }

    pub fn set_settings(&self, id: &ProjectId, settings: ProjectSettings) -> Result<()> {
        let result = self
            .db(id)
            .and_then(|db| db.set_settings(settings).map_err(from_store));
        self.audited("project_settings", Some(id), result)
    }

    pub fn add_rule(&self, id: &ProjectId, rule: &ScopeRuleInput) -> Result<ProjectDetail> {
        let result = (|| {
            let rule =
                validate_rule(rule).map_err(|e| error(ErrorCode::InvalidInput, e.to_string()))?;
            self.inner()?.changing(id, || {
                let db = self.db(id)?;
                if db.scope().map_err(from_store)?.1.len() >= aegis_scope::MAX_RULES {
                    return Err(error(ErrorCode::LimitExceeded, "too many scope rules"));
                }
                db.add_rule(&rule).map_err(from_store)?;
                self.project_detail(id)
            })
        })();
        self.audited("scope_add_rule", Some(id), result)
    }

    pub fn remove_rule(&self, id: &ProjectId, rule_id: i64) -> Result<ProjectDetail> {
        let result = (|| {
            self.inner()?.changing(id, || {
                self.db(id)?.remove_rule(rule_id).map_err(from_store)?;
                self.project_detail(id)
            })
        })();
        self.audited("scope_remove_rule", Some(id), result)
    }

    /// Reads the whole project database looking for damage. Can take seconds on
    /// a large history.
    pub fn verify_project(&self, id: &ProjectId) -> Result<()> {
        let result = self
            .db(id)
            .and_then(|db| db.integrity_check().map_err(from_store));
        self.audited("project_verify", Some(id), result)
    }

    /// Pure: no name is resolved and nothing is sent.
    pub fn check_scope(&self, id: &ProjectId, url: &str) -> Result<ScopeVerdict> {
        let inner = self.inner()?;
        let scope = inner.scope(&*self.db(id)?)?;
        Ok(verdict(&scope, url))
    }
}

/// The path of a raw request's target, without its query: what a scope rule
/// limited to a path is about. `/` when the target is not a path.
pub(crate) fn request_path(request: &str) -> &str {
    let target = request.split_whitespace().nth(1).unwrap_or("/");
    path_only(target)
}

/// A request target's path without its query, or `/`.
pub(crate) fn path_only(target: &str) -> &str {
    let path = target.split(['?', '#']).next().unwrap_or("/");
    if path.starts_with('/') { path } else { "/" }
}

/// What `scope` says about `url`.
fn verdict(scope: &Scope, url: &str) -> ScopeVerdict {
    let destination = match Destination::parse(url.trim()) {
        Ok(destination) => destination,
        Err(e) => {
            return ScopeVerdict {
                allowed: false,
                canonical: None,
                reason: e.to_string(),
            };
        }
    };
    let decision = scope.admit(&destination).and_then(|scoped| {
        // An address in the URL can be checked now; a name only later.
        match destination.host() {
            Host::Ip(ip) => scoped
                .authorize_addresses(&[*ip], &[])
                .map(|_| "Allowed by the scope.".to_owned()),
            Host::Domain(_) => Ok("Allowed by name. Its addresses are checked when a \
                                       request is made."
                .to_owned()),
        }
    });
    let allowed = decision.is_ok();
    ScopeVerdict {
        allowed,
        canonical: Some(destination.url()),
        reason: decision.unwrap_or_else(|denied| denied.to_string()),
    }
}

impl Aegis {
    /// Scope decisions for many addresses, made on the rules as they are now.
    fn scope_checker(&self, id: &ProjectId) -> Result<impl FnMut(String) -> bool + use<>> {
        let scope = self.inner()?.scope(&*self.db(id)?)?;
        let mut known: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
        Ok(move |url: String| {
            if let Some(allowed) = known.get(&url) {
                return *allowed;
            }
            let allowed = verdict(&scope, &url).allowed;
            known.insert(url, allowed);
            allowed
        })
    }

    /// The rules and limits `aegis-net` applies to this project's requests.
    pub fn policy(&self, id: &ProjectId) -> Result<ProjectPolicy> {
        Ok(ProjectPolicy::new(self.inner()?.clone(), id.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_matches_app_and_shares_nothing() {
        let status = agent_status();
        assert_eq!(status.app_version, app_info().version);
        assert_eq!(status.contract_version, AGENT_CONTRACT_VERSION);
        assert_eq!(status.shared_project, None);
    }
}
