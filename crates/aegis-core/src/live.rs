// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The live side of the engine (M1): the interception CA, the proxy of the
//! project being worked on, Intercept, history views and Repeater.
//!
//! Every call names its project. At most one proxy runs at a time; starting
//! one for another project stops the first, so captures never mix.

use std::sync::{Arc, PoisonError};

use aegis_ca::{CaError, CaInfo, CertificateAuthority, Protection};
use aegis_http::escape_for_display;
use aegis_model::{
    AegisError, CaProtection, CaState, CaStatus, ErrorCode, ExchangeAnnotation, ExchangeView,
    HeldDecision, HeldDetail, HeldDirection, HeldItem, HistoryPage, HistoryQuery, HistoryRow,
    MatchRule, MatchTarget, MatchTestResult, ProjectId, ProxyStatus, RepeaterResponse,
    RepeaterResult, RepeaterTabView, RepeaterVersion, SiteMap, TagCount,
};
use aegis_net::CancellationToken;
use aegis_proxy::repeater::{self, RepeaterProtocol, RepeaterRequest};
use aegis_proxy::{
    DecideError, Decision, Direction, HOLD_TIMEOUT, HeldSummary, Intercept, Proxy, ProxyDeps,
    RewriteRule, RewriteTarget, Rewriter,
};
use aegis_store::{
    Annotation, ExchangeDetail, HistoryCursor, InterceptSettings, ProjectDb, RepeaterTab,
    StoreError,
};

use crate::capture::{StoreRecorder, body_size, exchange_view, filter, header, highlight_in, row};
use crate::environment::expand;
use crate::policy::{ApprovedPolicy, ApprovedRoute};
use crate::session::SessionTool;
use crate::{Aegis, Inner, Result, error, from_store};

/// Name given to the CA certificate.
const CA_LABEL: &str = "Aegis Interception CA";
/// History rows returned at most per page.
const MAX_PAGE: u32 = 500;

/// The proxy that is running, and whose it is.
#[derive(Debug, Clone)]
pub(crate) struct Running {
    project: ProjectId,
    proxy: Arc<Proxy>,
    intercept: Arc<Intercept>,
}

fn rewrite_rules(rules: &[MatchRule]) -> Vec<RewriteRule> {
    rules
        .iter()
        .map(|r| RewriteRule {
            enabled: r.enabled,
            target: match r.target {
                MatchTarget::RequestHead => RewriteTarget::RequestHead,
                MatchTarget::RequestBody => RewriteTarget::RequestBody,
                MatchTarget::ResponseHead => RewriteTarget::ResponseHead,
                MatchTarget::ResponseBody => RewriteTarget::ResponseBody,
            },
            regex: r.regex,
            pattern: r.pattern.clone(),
            replacement: r.replacement.clone(),
        })
        .collect()
}

/// Compiles match-and-replace rules, or says which rule is wrong and why.
fn rewriter(rules: &[MatchRule]) -> Result<Rewriter> {
    Rewriter::new(&rewrite_rules(rules)).map_err(|e| error(ErrorCode::InvalidInput, e.to_string()))
}

fn ca_error(e: CaError) -> AegisError {
    let code = match e {
        CaError::Missing => ErrorCode::NotFound,
        CaError::WrongKey => ErrorCode::PermissionDenied,
        CaError::WeakPassphrase(_) | CaError::Exists | CaError::PassphraseRequired => {
            ErrorCode::InvalidInput
        }
        _ => ErrorCode::Internal,
    };
    error(code, e.to_string())
}

/// Runs storage work on the blocking pool.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work).await.unwrap_or_else(|_| {
        Err(error(
            ErrorCode::Internal,
            "the operation failed unexpectedly",
        ))
    })
}

fn status_of(info: Option<CaInfo>, unlocked: bool) -> CaStatus {
    match info {
        None => CaStatus {
            state: CaState::Missing,
            protection: None,
            fingerprint: None,
            subject: None,
            not_before: None,
            not_after: None,
            root_pem: None,
        },
        Some(info) => CaStatus {
            state: if unlocked {
                CaState::Unlocked
            } else {
                CaState::Locked
            },
            protection: Some(match info.protection {
                Protection::SecretService => CaProtection::SecretService,
                Protection::Passphrase => CaProtection::Passphrase,
            }),
            fingerprint: Some(info.fingerprint),
            subject: Some(info.subject),
            not_before: Some(info.not_before),
            not_after: Some(info.not_after),
            root_pem: Some(info.root_pem),
        },
    }
}

fn held_item(s: HeldSummary) -> HeldItem {
    HeldItem {
        id: s.id,
        direction: match s.direction {
            Direction::Request => HeldDirection::Request,
            Direction::Response => HeldDirection::Response,
            Direction::WsToServer => HeldDirection::WsToServer,
            Direction::WsToClient => HeldDirection::WsToClient,
        },
        exchange_id: s.exchange_id,
        method: s.method,
        url: s.url,
        status: s.status,
        http_version: s.http_version,
        held_at: s.held_at,
        binary_body: s.binary_body,
    }
}

fn tab_view(tab: RepeaterTab) -> Result<RepeaterTabView> {
    Ok(RepeaterTabView {
        id: tab.id,
        position: tab.position,
        title: tab.title,
        scheme: tab.scheme,
        host: tab.host,
        port: tab.port,
        version: match tab.protocol {
            aegis_store::RepeaterProtocol::Http1 => RepeaterVersion::Http1,
            aegis_store::RepeaterProtocol::Http2 => RepeaterVersion::Http2,
        },
        // Tabs are written from text, so this holds unless the file was edited.
        request: String::from_utf8(tab.request)
            .map_err(|_| error(ErrorCode::Internal, "a saved Repeater tab is not text"))?,
        update_length: tab.update_length,
        last_exchange: tab.last_exchange,
    })
}

fn stored_tab(tab: &RepeaterTabView) -> Result<RepeaterTab> {
    let host = tab.host.trim().to_owned();
    if host.is_empty() || tab.port == 0 {
        return Err(error(
            ErrorCode::InvalidInput,
            "a Repeater tab needs a host and a port",
        ));
    }
    Ok(RepeaterTab {
        id: tab.id,
        position: tab.position,
        title: tab.title.chars().take(200).collect(),
        scheme: tab.scheme,
        host,
        port: tab.port,
        protocol: match tab.version {
            RepeaterVersion::Http1 => aegis_store::RepeaterProtocol::Http1,
            RepeaterVersion::Http2 => aegis_store::RepeaterProtocol::Http2,
        },
        request: tab.request.as_bytes().to_vec(),
        update_length: tab.update_length,
        last_exchange: tab.last_exchange,
    })
}

/// A stored request as Repeater text. The stored body has its transfer coding
/// removed, so a chunked request becomes one with a Content-Length.
/// The request of a history entry as Repeater text, if it can be resent as
/// it was: its whole body kept, and text.
pub(crate) fn replay_text(detail: &ExchangeDetail) -> Result<(String, bool)> {
    let body = match &detail.request_body {
        Some(body) if body.truncated => {
            return Err(error(
                ErrorCode::LimitExceeded,
                "only the start of this request's body was kept, so it cannot be resent",
            ));
        }
        Some(body) => body.data.clone(),
        None if body_size(&detail.request_head, Some(detail.entry.request_size)) > 0 => {
            return Err(error(
                ErrorCode::LimitExceeded,
                "this request's body was not stored, so it cannot be resent",
            ));
        }
        None => Vec::new(),
    };
    let (text, update_length) = request_text(&detail.request_head, &body);
    let request = String::from_utf8(text).map_err(|_| {
        error(
            ErrorCode::InvalidInput,
            "this request is not text (it has a binary body), so it cannot be edited in Repeater",
        )
    })?;
    Ok((request, update_length))
}

/// The version that sends a recorded request as it was sent: history keeps an
/// HTTP/2 request's first line as `GET /x HTTP/2`, which HTTP/1.1 refuses.
pub(crate) fn recorded_protocol(http_version: &str) -> RepeaterProtocol {
    if http_version == "HTTP/2" {
        RepeaterProtocol::Http2
    } else {
        RepeaterProtocol::Http1
    }
}

pub(crate) fn request_text(head: &[u8], body: &[u8]) -> (Vec<u8>, bool) {
    let chunked = header(head, "transfer-encoding").is_some_and(|v| {
        String::from_utf8_lossy(&v)
            .to_ascii_lowercase()
            .contains("chunked")
    });
    if !chunked {
        let mut text = head.to_vec();
        text.extend_from_slice(body);
        return (text, false);
    }
    let mut text = Vec::with_capacity(head.len() + body.len());
    for line in head.split_inclusive(|&b| b == b'\n') {
        let name = line.split(|&b| b == b':').next().unwrap_or_default();
        if line.contains(&b':') && name.trim_ascii().eq_ignore_ascii_case(b"transfer-encoding") {
            continue;
        }
        text.extend_from_slice(line);
    }
    text.extend_from_slice(body);
    (text, true)
}

impl Inner {
    fn running(&self) -> Option<Running> {
        self.proxy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn running_for(&self, id: &ProjectId) -> Option<Running> {
        self.running().filter(|r| r.project == *id)
    }

    pub(crate) fn key(&self) -> Option<Arc<CertificateAuthority>> {
        self.ca_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_key(&self, key: Option<Arc<CertificateAuthority>>) {
        *self.ca_key.lock().unwrap_or_else(PoisonError::into_inner) = key.clone();
        if let Some(running) = self.running() {
            running.proxy.set_ca(key);
        }
    }

    /// Stops the proxy of `id` at once, without waiting. For archive and
    /// delete, which must not leave it writing to the project.
    pub(crate) fn drop_proxy_of(&self, id: &ProjectId) {
        let mut slot = self.proxy.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.as_ref().is_some_and(|r| r.project == *id) {
            *slot = None;
        }
    }

    fn ca_status(&self) -> Result<CaStatus> {
        let info = self.ca.info().map_err(ca_error)?;
        Ok(status_of(info, self.key().is_some()))
    }
}

impl Aegis {
    // ---- Interception CA -------------------------------------------------

    pub fn ca_status(&self) -> Result<CaStatus> {
        self.inner()?.ca_status()
    }

    /// Creates the CA. Without a passphrase its key is sealed with a secret
    /// kept in the desktop keyring; with one, under the passphrase.
    pub async fn ca_create(&self, passphrase: Option<String>) -> Result<CaStatus> {
        let inner = self.inner()?.clone();
        let result = async {
            let key = match passphrase.as_deref() {
                None => inner.ca.create_with_keyring(CA_LABEL).await,
                Some(p) => inner.ca.create_with_passphrase(CA_LABEL, p).await,
            }
            .map_err(ca_error)?;
            inner.set_key(Some(key));
            inner.ca_status()
        }
        .await;
        self.audited("ca_create", None, result)
    }

    pub async fn ca_unlock(&self, passphrase: Option<String>) -> Result<CaStatus> {
        let inner = self.inner()?.clone();
        let result = async {
            let key = inner
                .ca
                .unlock(passphrase.as_deref())
                .await
                .map_err(ca_error)?;
            inner.set_key(Some(key));
            inner.ca_status()
        }
        .await;
        self.audited("ca_unlock", None, result)
    }

    /// Forgets the unlocked key; HTTPS is tunnelled-or-refused until unlocked.
    pub fn ca_lock(&self) -> Result<CaStatus> {
        let inner = self.inner()?;
        inner.set_key(None);
        let result = inner.ca_status();
        self.audited("ca_lock", None, result)
    }

    /// Removes the CA from Aegis's browser profiles, then deletes it and its
    /// keyring entry. Permanent: browsers must trust a new CA afterwards.
    pub async fn ca_delete(&self) -> Result<CaStatus> {
        let inner = self.inner()?.clone();
        let result = async {
            crate::browsers::remove_trust_everywhere(&inner).await?;
            inner.set_key(None);
            inner.ca.delete().await.map_err(ca_error)?;
            inner.ca_status()
        }
        .await;
        self.audited("ca_delete", None, result)
    }

    // ---- Proxy -------------------------------------------------------------

    pub fn proxy_status(&self, id: &ProjectId) -> Result<ProxyStatus> {
        let inner = self.inner()?;
        let db = self.db(id)?;
        let running = inner.running_for(id);
        let (requests, responses, websockets) = match &running {
            Some(r) => {
                let (requests, responses) = r.intercept.settings();
                (requests, responses, r.intercept.websockets())
            }
            None => {
                let s = db.intercept_settings().map_err(from_store)?;
                (s.requests, s.responses, s.websockets)
            }
        };
        let held = running.as_ref().map_or(0, |r| {
            u32::try_from(r.intercept.list().len()).unwrap_or(u32::MAX)
        });
        Ok(ProxyStatus {
            running: running.is_some(),
            address: running.as_ref().map(|r| r.proxy.address().to_string()),
            problem: running
                .as_ref()
                .and_then(|r| r.proxy.problems().borrow().clone()),
            intercept_requests: requests,
            intercept_responses: responses,
            intercept_websockets: websockets,
            held,
            ca_needed: inner.key().is_none(),
        })
    }

    /// Starts this project's proxy on `127.0.0.1:port`, stopping any other.
    pub async fn proxy_start(&self, id: &ProjectId, port: u16) -> Result<ProxyStatus> {
        let inner = self.inner()?.clone();
        let _one_at_a_time = inner.proxy_ops.lock().await;
        let result = async {
            let egress = inner
                .egress
                .clone()
                .map_err(|reason| error(ErrorCode::Network, reason))?;
            if let Some(running) = inner.running() {
                if running.project == *id && running.proxy.address().port() == port {
                    return self.proxy_status(id);
                }
                *inner.proxy.lock().unwrap_or_else(PoisonError::into_inner) = None;
                running.proxy.stop().await;
            }
            let this = self.clone();
            let owned = id.clone();
            let (db, settings, rules) = blocking(move || {
                let db = this.db(&owned)?;
                let settings = db.intercept_settings().map_err(from_store)?;
                let rules = db.match_rules().map_err(from_store)?;
                Ok((db, settings, rules))
            })
            .await?;
            let intercept = Arc::new(Intercept::new(HOLD_TIMEOUT));
            intercept.set(settings.requests, settings.responses);
            intercept.set_websockets(settings.websockets);
            intercept
                .set_rules(&rewrite_rules(&rules))
                .map_err(|e| error(ErrorCode::InvalidInput, e.to_string()))?;
            let deps = ProxyDeps {
                egress,
                policy: Arc::new(self.policy(id)?),
                recorder: Arc::new(StoreRecorder::new(db, inner.record_slots.clone())),
                intercept: intercept.clone(),
            };
            let proxy = Proxy::start(deps, inner.key(), port).await.map_err(|e| {
                tracing::warn!(port, error = %e, "the proxy could not start");
                let code = match e {
                    aegis_proxy::ProxyError::PortInUse { .. } => ErrorCode::InvalidInput,
                    aegis_proxy::ProxyError::PortNeedsRights { .. } => ErrorCode::PermissionDenied,
                    aegis_proxy::ProxyError::Bind { .. } => ErrorCode::Network,
                };
                error(code, e.to_string())
            })?;
            tracing::info!(port = proxy.address().port(), "proxy started");
            *inner.proxy.lock().unwrap_or_else(PoisonError::into_inner) = Some(Running {
                project: id.clone(),
                proxy: Arc::new(proxy),
                intercept,
            });
            self.proxy_status(id)
        }
        .await;
        self.audited("proxy_start", Some(id), result)
    }

    /// Stops this project's proxy. Held messages are forwarded unchanged.
    pub async fn proxy_stop(&self, id: &ProjectId) -> Result<ProxyStatus> {
        let inner = self.inner()?.clone();
        let _one_at_a_time = inner.proxy_ops.lock().await;
        let running = {
            let mut slot = inner.proxy.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.as_ref().is_some_and(|r| r.project == *id) {
                slot.take()
            } else {
                None
            }
        };
        if let Some(running) = running {
            running.proxy.stop().await;
        }
        let result = self.proxy_status(id);
        self.audited("proxy_stop", Some(id), result)
    }

    /// Stops everything that runs in the background before the app exits:
    /// cancels running tool jobs, closes WebSocket replays and stops the
    /// proxy (which passes on anything held in Intercept unchanged and waits
    /// for its connections, recording included, to end). Safe to call more
    /// than once.
    pub async fn shutdown(&self) {
        let Ok(inner) = self.inner() else { return };
        let inner = inner.clone();
        let cancelled = inner.intruder_runs.cancel_all()
            + inner.scan_runs.cancel_all()
            + inner.sequencer_runs.cancel_all()
            + inner.crawl_runs.cancel_all()
            + inner.macro_runs.cancel_all();
        inner.ws_replays.close_all();
        // Hosted agents and their sandboxes end with the engine (ADR-0043).
        self.ai_agents_stop_all();
        let running = {
            let _one_at_a_time = inner.proxy_ops.lock().await;
            inner
                .proxy
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        };
        let proxy = running.is_some();
        if let Some(running) = running {
            running.proxy.stop().await;
        }
        tracing::info!(
            cancelled_jobs = cancelled,
            proxy_stopped = proxy,
            "engine stopped"
        );
    }

    /// Call after a scope change: closes tunnels the new scope now includes,
    /// so the browser reconnects and is intercepted.
    pub async fn scope_changed(&self, id: &ProjectId) {
        if let Some(running) = self.inner.as_ref().ok().and_then(|i| i.running_for(id)) {
            running.proxy.scope_changed().await;
        }
    }

    // ---- Intercept ---------------------------------------------------------

    /// Saved with the project and applied at once if its proxy runs. Turning
    /// interception off forwards what is held, unchanged.
    pub fn intercept_set(
        &self,
        id: &ProjectId,
        requests: bool,
        responses: bool,
    ) -> Result<ProxyStatus> {
        let result = (|| {
            let db = self.db(id)?;
            let websockets = db.intercept_settings().map_err(from_store)?.websockets;
            db.set_intercept_settings(InterceptSettings {
                requests,
                responses,
                websockets,
            })
            .map_err(from_store)?;
            if let Some(running) = self.inner()?.running_for(id) {
                running.intercept.set(requests, responses);
            }
            self.proxy_status(id)
        })();
        self.audited("intercept_set", Some(id), result)
    }

    /// Holds WebSocket messages, both directions, or stops. Saved with the
    /// project and applied at once if its proxy runs. Turning it off forwards
    /// what is held, unchanged. A connection opened while it is on is offered
    /// no compression, so its messages can be held and edited.
    pub fn intercept_set_websockets(&self, id: &ProjectId, on: bool) -> Result<ProxyStatus> {
        let result = (|| {
            let db = self.db(id)?;
            let mut settings = db.intercept_settings().map_err(from_store)?;
            settings.websockets = on;
            db.set_intercept_settings(settings).map_err(from_store)?;
            if let Some(running) = self.inner()?.running_for(id) {
                running.intercept.set_websockets(on);
            }
            self.proxy_status(id)
        })();
        self.audited("intercept_set_websockets", Some(id), result)
    }

    // ---- Match and replace -------------------------------------------------

    /// The project's match-and-replace rules, in the order they apply.
    pub fn match_rules(&self, id: &ProjectId) -> Result<Vec<MatchRule>> {
        self.db(id)?.match_rules().map_err(from_store)
    }

    /// Checks, saves and, if the project's proxy runs, applies the rules at
    /// once. Nothing is saved when a rule is wrong.
    pub fn match_rules_set(&self, id: &ProjectId, rules: Vec<MatchRule>) -> Result<Vec<MatchRule>> {
        let result = (|| {
            let compiled = rewrite_rules(&rules);
            Rewriter::new(&compiled).map_err(|e| error(ErrorCode::InvalidInput, e.to_string()))?;
            let db = self.db(id)?;
            db.set_match_rules(&rules).map_err(from_store)?;
            if let Some(running) = self.inner()?.running_for(id) {
                running
                    .intercept
                    .set_rules(&compiled)
                    .map_err(|e| error(ErrorCode::InvalidInput, e.to_string()))?;
            }
            Ok(rules)
        })();
        self.audited("match_rules_set", Some(id), result)
    }

    /// What the rules, saved or not, make of a sample message. Sends nothing.
    pub fn match_rules_test(
        &self,
        rules: &[MatchRule],
        direction: HeldDirection,
        sample: &str,
    ) -> Result<MatchTestResult> {
        let engine = rewriter(rules)?;
        let direction = match direction {
            HeldDirection::Request => Direction::Request,
            HeldDirection::Response => Direction::Response,
            HeldDirection::WsToServer => Direction::WsToServer,
            HeldDirection::WsToClient => Direction::WsToClient,
        };
        let changed = engine
            .apply(direction, sample.as_bytes())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        Ok(MatchTestResult { changed })
    }

    pub fn intercept_list(&self, id: &ProjectId) -> Result<Vec<HeldItem>> {
        self.db(id)?;
        Ok(self
            .inner()?
            .running_for(id)
            .map(|r| r.intercept.list().into_iter().map(held_item).collect())
            .unwrap_or_default())
    }

    pub fn intercept_get(&self, id: &ProjectId, held: u64) -> Result<HeldDetail> {
        self.db(id)?;
        let message = self
            .inner()?
            .running_for(id)
            .and_then(|r| r.intercept.get(held))
            .ok_or_else(|| error(ErrorCode::NotFound, "that message is no longer held"))?;
        let text = if message.summary.binary_body {
            escape_for_display(&message.text)
        } else {
            String::from_utf8(message.text).map_err(|_| {
                error(
                    ErrorCode::Internal,
                    "a held message marked as text is not text",
                )
            })?
        };
        Ok(HeldDetail {
            item: held_item(message.summary),
            text,
        })
    }

    /// Forwards, edits or drops the message held as `held` since `held_at`.
    /// `NotFound` when that very message is no longer held.
    pub fn intercept_decide(
        &self,
        id: &ProjectId,
        held: u64,
        held_at: i64,
        decision: HeldDecision,
    ) -> Result<()> {
        let result = (|| {
            self.db(id)?;
            let running = self
                .inner()?
                .running_for(id)
                .ok_or_else(|| error(ErrorCode::NotFound, "that message is no longer held"))?;
            let decision = match decision {
                HeldDecision::Forward => Decision::Forward,
                HeldDecision::Drop => Decision::Drop,
                HeldDecision::Edit {
                    text,
                    update_length,
                } => Decision::Edited {
                    text: text.into_bytes(),
                    update_length,
                },
            };
            running
                .intercept
                .decide(held, held_at, decision)
                .map_err(|e| match e {
                    DecideError::NotHeld => error(ErrorCode::NotFound, e.to_string()),
                    DecideError::Invalid(_) => error(ErrorCode::InvalidInput, e.to_string()),
                })
        })();
        self.audited("intercept_decide", Some(id), result)
    }

    // ---- History -----------------------------------------------------------

    pub fn history(
        &self,
        id: &ProjectId,
        query: HistoryQuery,
        cursor: Option<String>,
        limit: u32,
    ) -> Result<HistoryPage> {
        let filter = filter(query)?;
        let cursor = match cursor {
            None => None,
            Some(token) => Some(HistoryCursor::from_token(&token).ok_or_else(|| {
                error(
                    ErrorCode::InvalidInput,
                    "that page of history no longer exists",
                )
            })?),
        };
        let page = self
            .db(id)?
            .history(&filter, cursor, limit.clamp(1, MAX_PAGE))
            .map_err(|e| match e {
                StoreError::InvalidInput => error(
                    ErrorCode::InvalidInput,
                    "a search needs at least three characters",
                ),
                e => from_store(e),
            })?;
        Ok(HistoryPage {
            rows: page.entries.into_iter().map(row).collect(),
            next: page.next.map(|c| c.to_token()),
            total: page.total,
        })
    }

    pub fn exchange(&self, id: &ProjectId, exchange_id: i64) -> Result<ExchangeView> {
        let detail = self
            .db(id)?
            .exchange_detail(exchange_id)
            .map_err(from_store)?;
        Ok(exchange_view(detail))
    }

    /// Replaces the operator's comment, highlight and tags on one exchange and
    /// returns its updated history row.
    pub fn annotate(
        &self,
        id: &ProjectId,
        exchange_id: i64,
        annotation: ExchangeAnnotation,
    ) -> Result<HistoryRow> {
        let result = (|| {
            let annotation = Annotation {
                comment: annotation.comment,
                highlight: annotation.highlight.map(highlight_in),
                tags: annotation.tags,
            }
            .normalized()
            .map_err(|reason| error(ErrorCode::InvalidInput, reason))?;
            let db = self.db(id)?;
            db.set_annotation(exchange_id, annotation)
                .map_err(from_store)?;
            Ok(row(db
                .exchange_detail(exchange_id)
                .map_err(from_store)?
                .entry))
        })();
        self.audited("history_annotate", Some(id), result)
    }

    /// Tags in use in the project, alphabetically, with their counts.
    pub fn history_tags(&self, id: &ProjectId) -> Result<Vec<TagCount>> {
        Ok(self
            .db(id)?
            .tag_counts()
            .map_err(from_store)?
            .into_iter()
            .map(|t| TagCount {
                tag: t.tag,
                count: t.count,
            })
            .collect())
    }

    /// Every endpoint in the project's history, grouped by origin, method and
    /// path without its query string.
    pub fn site_map(&self, id: &ProjectId) -> Result<SiteMap> {
        let (entries, truncated) = self.db(id)?.site_map().map_err(from_store)?;
        Ok(SiteMap { entries, truncated })
    }

    // ---- Repeater ----------------------------------------------------------

    pub fn repeater_tabs(&self, id: &ProjectId) -> Result<Vec<RepeaterTabView>> {
        self.db(id)?
            .repeater_tabs()
            .map_err(from_store)?
            .into_iter()
            .map(tab_view)
            .collect()
    }

    /// Saves a tab (a new one when its id is 0) and returns it as stored.
    pub fn repeater_save(&self, id: &ProjectId, tab: RepeaterTabView) -> Result<RepeaterTabView> {
        let db = self.db(id)?;
        save_tab(&db, tab)
    }

    pub fn repeater_delete(&self, id: &ProjectId, tab_id: i64) -> Result<()> {
        self.db(id)?.delete_repeater_tab(tab_id).map_err(from_store)
    }

    /// A new tab holding the request of a history entry, as it was sent.
    pub fn repeater_from_exchange(
        &self,
        id: &ProjectId,
        exchange_id: i64,
    ) -> Result<RepeaterTabView> {
        let db = self.db(id)?;
        let detail = db.exchange_detail(exchange_id).map_err(from_store)?;
        let (request, update_length) = replay_text(&detail)?;
        let entry = detail.entry;
        let version = if entry.http_version == "HTTP/2" {
            RepeaterVersion::Http2
        } else {
            RepeaterVersion::Http1
        };
        let position = db
            .repeater_tabs()
            .map_err(from_store)?
            .iter()
            .map(|t| t.position)
            .max()
            .map_or(0, |p| p.saturating_add(1));
        let port = if entry.port == entry.scheme.default_port() {
            String::new()
        } else {
            format!(":{}", entry.port)
        };
        let title: String = format!("{} {}{port}{}", entry.method, entry.host, entry.path)
            .chars()
            .take(80)
            .collect();
        save_tab(
            &db,
            RepeaterTabView {
                id: 0,
                position,
                title,
                scheme: entry.scheme,
                host: entry.host,
                port: entry.port,
                version,
                request,
                update_length,
                last_exchange: None,
            },
        )
    }

    /// Saves the tab, writes the active environment's variables into it, then
    /// sends it if the scope allows. The saved tab keeps its `{{name}}`
    /// markers. A refused send sends nothing and records nothing.
    pub async fn repeater_send(
        &self,
        id: &ProjectId,
        tab: RepeaterTabView,
    ) -> Result<RepeaterResult> {
        self.send_tab(id, tab, None).await
    }

    /// Saves and sends a tab. With `approved` it is an action the operator
    /// approved by its hash: sent exactly as given, and by the route its card
    /// showed or not at all.
    pub(crate) async fn send_tab(
        &self,
        id: &ProjectId,
        tab: RepeaterTabView,
        approved: Option<Arc<ApprovedRoute>>,
    ) -> Result<RepeaterResult> {
        let variables = approved.is_none();
        let inner = self.inner()?.clone();
        let result = async {
            let egress = inner
                .egress
                .clone()
                .map_err(|reason| error(ErrorCode::Network, reason))?;
            let this = self.clone();
            let owned = id.clone();
            let (db, saved, env) = blocking(move || {
                let db = this.db(&owned)?;
                let saved = save_tab(&db, tab)?;
                let env = if variables {
                    Some(db.active_environment().map_err(from_store)?)
                } else {
                    None
                };
                Ok((db, saved, env))
            })
            .await?;
            let (mut used, mut unset) = (Vec::new(), Vec::new());
            let (host, text) = match &env {
                Some(active) => {
                    let vars = active.as_ref().map_or(&[][..], |e| e.variables.as_slice());
                    (
                        expand(&saved.host, vars, &mut used, &mut unset)
                            .trim()
                            .to_owned(),
                        expand(&saved.request, vars, &mut used, &mut unset),
                    )
                }
                None => (saved.host.clone(), saved.request.clone()),
            };
            if host.is_empty() {
                return Err(error(
                    ErrorCode::InvalidInput,
                    "the host is empty once the environment's variables are written in",
                ));
            }
            // References an agent put in the tab are filled in here, on the
            // operator's send, for the tab's own origin only (ADR-0042).
            let text = if variables {
                self.ai_fill_references(id, saved.scheme, &host, saved.port, &text)?
            } else {
                text
            };
            let request = RepeaterRequest {
                scheme: saved.scheme,
                host,
                port: saved.port,
                protocol: match saved.version {
                    RepeaterVersion::Http1 => RepeaterProtocol::Http1,
                    RepeaterVersion::Http2 => RepeaterProtocol::Http2,
                },
                request: text.into_bytes(),
                update_length: saved.update_length,
                note: None,
            };
            let recorder = StoreRecorder::new(db.clone(), inner.record_slots.clone());
            let cancel = CancellationToken::new();
            let sent = if let Some(approved) = approved {
                let policy = ApprovedPolicy {
                    policy: self.policy(id)?,
                    scheme: request.scheme,
                    approved,
                };
                repeater::send_as(
                    aegis_proxy::Origin::Repeater,
                    &egress,
                    &policy,
                    &recorder,
                    &request,
                    &cancel,
                )
                .await
            } else {
                self.send_with_session(id, SessionTool::Repeater, &recorder, request, &[], &cancel)
                    .await
            }
            .map_err(|e| crate::redirect::sent_error(&e))?;
            // Only the operator's own send follows on its own; a send an agent
            // asked for is the one request that was approved.
            let (hops, redirect, follow_note) = if variables && sent.response.is_ok() {
                self.follow_on_their_own(id, &db, &recorder, sent.exchange_id, &cancel)
                    .await?
            } else {
                (Vec::new(), None, None)
            };
            // Only the exchange: the tab may have been edited or closed while
            // the answer was awaited (E-11). The request has gone out: a tab
            // that cannot be updated is said beside the answer, never in place
            // of it (T8-1).
            let (tab_id, exchange_id) = (saved.id, sent.exchange_id);
            let updated = blocking(move || {
                db.set_repeater_last_exchange(tab_id, exchange_id)
                    .map_err(from_store)
            })
            .await;
            let follow_note = match updated {
                Ok(true) => follow_note,
                failed => {
                    let why = match failed {
                        Err(e) => {
                            tracing::warn!(
                                code = e.code.as_str(),
                                "a sent Repeater tab was not saved"
                            );
                            e.message
                        }
                        _ => "the tab was closed while the answer was awaited".to_owned(),
                    };
                    let note =
                        format!("It was sent, but its Repeater tab could not be saved: {why}");
                    Some(
                        follow_note.map_or_else(|| note.clone(), |first| format!("{first} {note}")),
                    )
                }
            };
            let (response, error_text) = match sent.response {
                Ok(r) => (
                    Some(RepeaterResponse {
                        http_version: r.http_version,
                        status: r.status,
                        text: escape_for_display(&r.text),
                        body_size: r.body_size,
                        body_truncated: r.body_truncated,
                    }),
                    r.incomplete,
                ),
                Err(reason) => (None, Some(reason)),
            };
            Ok(RepeaterResult {
                tab_id,
                exchange_id: sent.exchange_id,
                duration_ms: sent.duration_ms,
                response,
                error: error_text,
                variables_used: used,
                variables_unset: unset,
                hops,
                redirect,
                follow_note,
            })
        }
        .await;
        self.audited("repeater_send", Some(id), result)
    }
}

fn save_tab(db: &ProjectDb, tab: RepeaterTabView) -> Result<RepeaterTabView> {
    let stored = stored_tab(&tab)?;
    let id = db.save_repeater_tab(&stored).map_err(from_store)?;
    Ok(RepeaterTabView { id, ..tab })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_requests_become_length_delimited_in_repeater() {
        let head = b"POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nX: y\r\n\r\n";
        let (text, update) = request_text(head, b"body");
        assert_eq!(text, b"POST /a HTTP/1.1\r\nHost: h\r\nX: y\r\n\r\nbody");
        assert!(update);
        let head = b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n";
        let (text, update) = request_text(head, b"body");
        assert!(text.ends_with(b"Content-Length: 4\r\n\r\nbody"));
        assert!(!update);
    }
}
