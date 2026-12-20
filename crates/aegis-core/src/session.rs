// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Session handling engine (WP B2): per-project cookie jar, login/refresh
//! macros with dynamic CSRF/token extraction, and session validity rules.
//!
//! Every macro step and retry travels through `repeater::send_as`, so the
//! project scope gate, lease revocation, rate limits, and history recording
//! hold without exception.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_http::decode_content;
use aegis_model::{
    ErrorCode, ExtractedVar, MacroExtractSource, MacroRunReport, MacroStepOutcome, ProjectId,
    RepeaterVersion, Scheme, SessionCookie, SessionMacro, SessionRule,
};
use aegis_net::CancellationToken;
use aegis_proxy::Origin;
use aegis_proxy::repeater::{self, RepeaterError, RepeaterProtocol, RepeaterRequest};
use aegis_proxy::session::{
    cookie_matches, extract_macro_vars_checked, inject_cookies, parse_set_cookies_for_scheme,
    response_triggers_validity, rule_matches_host, validate_extractor_regex,
};
use aegis_store::{ProjectDb, StoreError, normalize_cookie, normalize_macro, normalize_rule};

use crate::capture::{StoreRecorder, header};
use crate::environment::expand;
use crate::live::blocking;
use crate::{Aegis, Result, error, from_store};

const DECODE_LIMIT: usize = 8 * 1024 * 1024;
const MAX_SESSION_RETRIES: usize = 1;
static NEXT_MACRO_RUN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionTool {
    Repeater,
    Scanner,
    Intruder,
    Crawler,
}

/// What one session rule's last login refresh left, kept in memory while the
/// engine runs. A refresh runs only when the rule has no valid session, and
/// one at a time per rule: requests that arrive meanwhile wait on the lock and
/// reuse the result.
#[derive(Debug, Default)]
pub(crate) struct RuleSession {
    /// Counts successful refreshes, so a request that failed on an older
    /// session knows another request has already refreshed it.
    generation: u64,
    valid: bool,
    vars: HashMap<String, String>,
    /// The jar cookies (domain, path, name) the last refresh set. The session
    /// is treated as gone once any of them is missing or expired.
    cookies: Vec<(String, String, String)>,
}

pub(crate) type RuleSessions =
    Mutex<HashMap<(ProjectId, i64), Arc<tokio::sync::Mutex<RuleSession>>>>;

fn rule_applies_to_tool(rule: &SessionRule, tool: SessionTool) -> bool {
    match tool {
        SessionTool::Repeater => rule.apply_repeater,
        SessionTool::Scanner => rule.apply_scanner,
        SessionTool::Intruder => rule.apply_intruder,
        SessionTool::Crawler => rule.apply_crawler,
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn split_message(msg: &[u8]) -> (&[u8], &[u8]) {
    let at = msg
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| msg.windows(3).position(|w| w == b"\n\r\n").map(|i| i + 3))
        .or_else(|| msg.windows(2).position(|w| w == b"\n\n").map(|i| i + 2));
    match at {
        Some(at) => msg.split_at(at),
        None => (msg, &[]),
    }
}

fn request_path_of(bytes: &[u8]) -> String {
    let line_end = bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len());
    let first = &bytes[..line_end];
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    let mut parts = first.splitn(3, |&b| b == b' ');
    let _method = parts.next();
    let target = parts.next().unwrap_or(b"/");
    String::from_utf8_lossy(target).into_owned()
}

/// Substitutes `{{macro.<name>}}` markers in text using extracted variables.
/// When `sanitize_head` is true, CR/LF/NUL characters are stripped from
/// substituted values to prevent response-to-request header injection.
fn expand_macro_markers(text: &str, vars: &HashMap<String, String>, sanitize_head: bool) -> String {
    if vars.is_empty() || !text.contains("{{macro.") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{macro.") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 8..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = &after[..end];
        if let Some(val) = vars.get(key) {
            if sanitize_head {
                for ch in val.chars() {
                    if ch != '\r' && ch != '\n' && ch != '\0' {
                        out.push(ch);
                    }
                }
            } else {
                out.push_str(val);
            }
            rest = &after[end + 2..];
        } else {
            out.push_str("{{macro.");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Applies `{{macro.<name>}}` substitution and injects matching cookies into an
/// outgoing request, preserving any binary body past the head separator.
fn prepare_outgoing(
    raw: &[u8],
    vars: &HashMap<String, String>,
    cookies: &[&SessionCookie],
) -> Vec<u8> {
    let (head, body) = split_message(raw);
    let head_str = String::from_utf8_lossy(head);
    let head_expanded = expand_macro_markers(&head_str, vars, true);
    let head_with_cookies = inject_cookies(&head_expanded, cookies);
    let mut out = head_with_cookies.into_bytes();
    if !body.is_empty() {
        if let Ok(body_str) = std::str::from_utf8(body) {
            out.extend_from_slice(expand_macro_markers(body_str, vars, false).as_bytes());
        } else {
            out.extend_from_slice(body);
        }
    }
    out
}

pub(crate) fn record_set_cookies(
    db: &ProjectDb,
    head: &[u8],
    scheme: Scheme,
    host: &str,
    path: &str,
) -> u32 {
    let cookies = parse_set_cookies_for_scheme(head, scheme == Scheme::Https, host, path, now_ms());
    let mut updated = 0u32;
    for cookie in cookies {
        if db.upsert_session_cookie(cookie).is_ok() {
            updated = updated.saturating_add(1);
        }
    }
    updated
}

fn matching_cookies<'a>(
    all: &'a [SessionCookie],
    scheme: Scheme,
    host: &str,
    path: &str,
) -> Vec<&'a SessionCookie> {
    let https = scheme == Scheme::Https;
    let now = now_ms();
    all.iter()
        .filter(|c| cookie_matches(c, https, host, path, now))
        .collect()
}

fn active_rules_for(db: &ProjectDb, tool: SessionTool, host: &str) -> Result<Vec<SessionRule>> {
    let rules = db.session_rules().map_err(from_store)?;
    Ok(rules
        .into_iter()
        .filter(|r| {
            r.enabled && rule_applies_to_tool(r, tool) && rule_matches_host(&r.host_pattern, host)
        })
        .collect())
}

impl Aegis {
    pub fn session_cookies(&self, id: &ProjectId) -> Result<Vec<SessionCookie>> {
        self.db(id)?.session_cookies().map_err(from_store)
    }

    pub fn session_cookie_save(
        &self,
        id: &ProjectId,
        cookie: SessionCookie,
    ) -> Result<Vec<SessionCookie>> {
        let result = (|| {
            let cookie =
                normalize_cookie(cookie).map_err(|msg| error(ErrorCode::InvalidInput, msg))?;
            if aegis_scope::is_public_suffix(cookie.domain.trim_start_matches('.')) {
                return Err(error(
                    ErrorCode::InvalidInput,
                    "a cookie cannot target a public suffix",
                ));
            }
            let db = self.db(id)?;
            db.upsert_session_cookie(cookie).map_err(from_store)?;
            db.session_cookies().map_err(from_store)
        })();
        // The jar, a macro or a rule changed: the next request decides
        // afresh whether its session is still good.
        self.forget_rule_sessions(id);
        self.audited("session_cookie_save", Some(id), result)
    }

    pub fn session_cookie_delete(
        &self,
        id: &ProjectId,
        cookie_id: i64,
    ) -> Result<Vec<SessionCookie>> {
        let result = self
            .db(id)
            .and_then(|db| db.delete_session_cookie(cookie_id).map_err(from_store))
            .and_then(|()| self.session_cookies(id));
        // The jar, a macro or a rule changed: the next request decides
        // afresh whether its session is still good.
        self.forget_rule_sessions(id);
        self.audited("session_cookie_delete", Some(id), result)
    }

    pub fn session_cookies_clear(&self, id: &ProjectId) -> Result<()> {
        let result = self
            .db(id)
            .and_then(|db| db.clear_session_cookies().map_err(from_store));
        // The jar, a macro or a rule changed: the next request decides
        // afresh whether its session is still good.
        self.forget_rule_sessions(id);
        self.audited("session_cookies_clear", Some(id), result)
    }

    pub fn session_macros(&self, id: &ProjectId) -> Result<Vec<SessionMacro>> {
        self.db(id)?.session_macros().map_err(from_store)
    }

    pub fn session_macro_save(
        &self,
        id: &ProjectId,
        item: SessionMacro,
    ) -> Result<Vec<SessionMacro>> {
        let result = (|| {
            let item = normalize_macro(item).map_err(|msg| error(ErrorCode::InvalidInput, msg))?;
            for (idx, step) in item.steps.iter().enumerate() {
                for ex in &step.extractors {
                    if ex.source == MacroExtractSource::BodyRegex {
                        validate_extractor_regex(&ex.pattern).map_err(|msg| {
                            error(
                                ErrorCode::InvalidInput,
                                format!("step {} extractor '{}': {msg}", idx + 1, ex.name),
                            )
                        })?;
                    }
                }
            }
            let db = self.db(id)?;
            db.save_session_macro(item).map_err(|e| match e {
                StoreError::NameTaken => error(
                    ErrorCode::InvalidInput,
                    "another macro already has that name",
                ),
                other => from_store(other),
            })?;
            db.session_macros().map_err(from_store)
        })();
        // The jar, a macro or a rule changed: the next request decides
        // afresh whether its session is still good.
        self.forget_rule_sessions(id);
        self.audited("session_macro_save", Some(id), result)
    }

    pub fn session_macro_delete(&self, id: &ProjectId, macro_id: i64) -> Result<Vec<SessionMacro>> {
        let result = self
            .db(id)
            .and_then(|db| db.delete_session_macro(macro_id).map_err(from_store))
            .and_then(|()| self.session_macros(id));
        // The jar, a macro or a rule changed: the next request decides
        // afresh whether its session is still good.
        self.forget_rule_sessions(id);
        self.audited("session_macro_delete", Some(id), result)
    }

    /// Cancels an interactive `session_macro_run` for `id`, if one is running.
    pub fn session_macro_cancel(&self, id: &ProjectId) {
        if let Ok(inner) = self.inner()
            && let Some((_, token)) = inner
                .macro_cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(id)
        {
            token.cancel();
        }
    }

    pub async fn session_macro_run(&self, id: &ProjectId, macro_id: i64) -> Result<MacroRunReport> {
        let inner = self.inner()?.clone();
        let run_id = NEXT_MACRO_RUN_ID.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        {
            let mut map = inner
                .macro_cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((_, old)) = map.insert(id.clone(), (run_id, cancel.clone())) {
                old.cancel();
            }
        }
        let result = self
            .run_macro_inner(id, macro_id, &cancel)
            .await
            .map(|(report, _)| report);
        {
            let mut map = inner
                .macro_cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if map.get(id).is_some_and(|(cur, _)| *cur == run_id) {
                map.remove(id);
            }
        }
        self.audited("session_macro_run", Some(id), result)
    }

    pub fn session_rules(&self, id: &ProjectId) -> Result<Vec<SessionRule>> {
        self.db(id)?.session_rules().map_err(from_store)
    }

    pub fn session_rule_save(&self, id: &ProjectId, rule: SessionRule) -> Result<Vec<SessionRule>> {
        let result = (|| {
            let rule = normalize_rule(rule).map_err(|msg| error(ErrorCode::InvalidInput, msg))?;
            let db = self.db(id)?;
            db.save_session_rule(rule).map_err(|e| match e {
                StoreError::NameTaken => error(
                    ErrorCode::InvalidInput,
                    "another session rule already has that name",
                ),
                other => from_store(other),
            })?;
            db.session_rules().map_err(from_store)
        })();
        // The jar, a macro or a rule changed: the next request decides
        // afresh whether its session is still good.
        self.forget_rule_sessions(id);
        self.audited("session_rule_save", Some(id), result)
    }

    pub fn session_rule_delete(&self, id: &ProjectId, rule_id: i64) -> Result<Vec<SessionRule>> {
        let result = self
            .db(id)
            .and_then(|db| db.delete_session_rule(rule_id).map_err(from_store))
            .and_then(|()| self.session_rules(id));
        // The jar, a macro or a rule changed: the next request decides
        // afresh whether its session is still good.
        self.forget_rule_sessions(id);
        self.audited("session_rule_delete", Some(id), result)
    }

    async fn run_macro_inner(
        &self,
        id: &ProjectId,
        macro_id: i64,
        cancel: &CancellationToken,
    ) -> Result<(MacroRunReport, HashMap<String, String>)> {
        let inner = self.inner()?.clone();
        let egress = inner
            .egress
            .clone()
            .map_err(|reason| error(ErrorCode::Network, reason))?;
        let this = self.clone();
        let owned = id.clone();
        let (db, item, env) = blocking(move || {
            let db = this.db(&owned)?;
            let item = db
                .session_macros()
                .map_err(from_store)?
                .into_iter()
                .find(|m| m.id == macro_id)
                .ok_or_else(|| error(ErrorCode::NotFound, "session macro not found"))?;
            let env = db.active_environment().map_err(from_store)?;
            Ok((db, item, env))
        })
        .await?;

        let policy = self.policy(id)?;
        let recorder = StoreRecorder::new(db.clone(), inner.record_slots.clone());
        let env_vars = env.as_ref().map_or(&[][..], |e| e.variables.as_slice());

        let mut vars: HashMap<String, String> = HashMap::new();
        let mut outcomes = Vec::with_capacity(item.steps.len());
        let mut cookies_updated = 0u32;
        let mut succeeded = true;

        for (idx, step) in item.steps.iter().enumerate() {
            let step_num = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            if cancel.is_cancelled() {
                succeeded = false;
                outcomes.push(MacroStepOutcome {
                    step: step_num,
                    exchange_id: None,
                    status: None,
                    error: Some("macro run was cancelled".to_owned()),
                    extracted: Vec::new(),
                });
                break;
            }
            let (mut used, mut unset) = (Vec::new(), Vec::new());
            let host = expand(&step.host, env_vars, &mut used, &mut unset)
                .trim()
                .to_owned();
            if host.is_empty() {
                succeeded = false;
                outcomes.push(MacroStepOutcome {
                    step: step_num,
                    exchange_id: None,
                    status: None,
                    error: Some("step host is empty after variable expansion".to_owned()),
                    extracted: Vec::new(),
                });
                break;
            }
            let expanded_req = expand(&step.request, env_vars, &mut used, &mut unset);
            let req_path = request_path_of(expanded_req.as_bytes());
            let db_clone = db.clone();
            let all_cookies =
                blocking(move || db_clone.session_cookies().map_err(from_store)).await?;
            let matched = matching_cookies(&all_cookies, step.scheme, &host, &req_path);
            let wire = prepare_outgoing(expanded_req.as_bytes(), &vars, &matched);
            let req = RepeaterRequest {
                scheme: step.scheme,
                host: host.clone(),
                port: step.port,
                protocol: match step.protocol {
                    RepeaterVersion::Http1 => RepeaterProtocol::Http1,
                    RepeaterVersion::Http2 => RepeaterProtocol::Http2,
                },
                request: wire,
                update_length: true,
                note: Some(format!("Session macro: {} #{}", item.name, idx + 1)),
            };
            let sent = match repeater::send_as(
                Origin::Repeater,
                &egress,
                &policy,
                &recorder,
                &req,
                cancel,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    succeeded = false;
                    outcomes.push(MacroStepOutcome {
                        step: step_num,
                        exchange_id: None,
                        status: None,
                        error: Some(e.to_string()),
                        extracted: Vec::new(),
                    });
                    break;
                }
            };

            let mut step_extracted: Vec<ExtractedVar> = Vec::new();
            let mut status = None;
            let mut step_err = None;
            match sent.response {
                Ok(resp) => {
                    status = Some(resp.status);
                    let (head, raw_body) = split_message(&resp.text);
                    let head_owned = head.to_vec();
                    let db_for_cookies = db.clone();
                    let host_owned = host.clone();
                    let path_owned = req_path.clone();
                    let scheme = step.scheme;
                    let added = blocking(move || {
                        Ok(record_set_cookies(
                            &db_for_cookies,
                            &head_owned,
                            scheme,
                            &host_owned,
                            &path_owned,
                        ))
                    })
                    .await?;
                    cookies_updated = cookies_updated.saturating_add(added);

                    if !step.extractors.is_empty() {
                        let coding = header(head, "content-encoding");
                        let decoded = decode_content(coding.as_deref(), raw_body, DECODE_LIMIT)
                            .ok()
                            .flatten();
                        let body = decoded.as_deref().unwrap_or(raw_body);
                        let (extracted, failures) =
                            extract_macro_vars_checked(&step.extractors, head, body);
                        for v in &extracted {
                            vars.insert(v.name.clone(), v.value.clone());
                        }
                        step_extracted = extracted;
                        if !failures.is_empty() {
                            succeeded = false;
                            step_err = Some(failures.join("; "));
                        }
                    }
                }
                Err(reason) => {
                    succeeded = false;
                    step_err = Some(reason);
                }
            }
            outcomes.push(MacroStepOutcome {
                step: step_num,
                exchange_id: Some(sent.exchange_id),
                status,
                error: step_err,
                extracted: step_extracted,
            });
            if !succeeded {
                break;
            }
        }

        Ok((
            MacroRunReport {
                macro_id,
                succeeded,
                steps: outcomes,
                cookies_updated,
            },
            vars,
        ))
    }

    /// Drops every remembered rule session of a project.
    pub(crate) fn forget_rule_sessions(&self, id: &ProjectId) {
        if let Ok(inner) = self.inner() {
            inner
                .rule_sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|(project, _), _| project != id);
        }
    }

    fn rule_slot(
        &self,
        id: &ProjectId,
        rule_id: i64,
    ) -> std::result::Result<Arc<tokio::sync::Mutex<RuleSession>>, RepeaterError> {
        let inner = self.inner().map_err(|_| RepeaterError::PolicyUnavailable)?;
        let mut map = inner
            .rule_sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(map.entry((id.clone(), rule_id)).or_default().clone())
    }

    /// The rule's current session: its generation, and its variables when it
    /// is valid. Waits while a refresh of this rule is running.
    async fn rule_session_now(
        &self,
        id: &ProjectId,
        rule_id: i64,
        cancel: &CancellationToken,
    ) -> std::result::Result<(u64, Option<HashMap<String, String>>), RepeaterError> {
        let slot = self.rule_slot(id, rule_id)?;
        let state = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(RepeaterError::Cancelled),
            state = slot.lock() => state,
        };
        Ok((state.generation, state.valid.then(|| state.vars.clone())))
    }

    /// Makes sure the rule has a valid session, running its login macro only
    /// when it has none: never refreshed, its last refresh or validity check
    /// failed (`failed_on` names the generation a request found invalid), or a
    /// cookie that refresh set is gone or expired from the jar. Only one
    /// refresh per rule runs at a time; callers waiting on the lock reuse it.
    async fn ensure_rule_session(
        &self,
        id: &ProjectId,
        rule: &SessionRule,
        macro_id: i64,
        failed_on: Option<u64>,
        db: &Arc<ProjectDb>,
        cancel: &CancellationToken,
    ) -> std::result::Result<(u64, HashMap<String, String>), RepeaterError> {
        let slot = self.rule_slot(id, rule.id)?;
        let mut state = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(RepeaterError::Cancelled),
            state = slot.lock() => state,
        };
        let mut stale = !state.valid || failed_on.is_some_and(|g| g >= state.generation);
        if !stale && rule.use_cookie_jar && !state.cookies.is_empty() {
            let reader = db.clone();
            let jar = blocking(move || reader.session_cookies().map_err(from_store))
                .await
                .map_err(|_| RepeaterError::PolicyUnavailable)?;
            stale = state.cookies.iter().any(|(d, p, n)| {
                !jar.iter()
                    .any(|c| &c.domain == d && &c.path == p && &c.name == n)
            });
        }
        if stale {
            state.valid = false;
            let started = now_ms();
            let (report, vars) = self
                .run_macro_inner(id, macro_id, cancel)
                .await
                .map_err(|e| map_macro_aegis_err(&e, cancel))?;
            if !report.succeeded {
                return Err(map_macro_report_failure(&report, cancel));
            }
            let reader = db.clone();
            let jar = blocking(move || reader.session_cookies().map_err(from_store))
                .await
                .map_err(|_| RepeaterError::PolicyUnavailable)?;
            state.cookies = jar
                .into_iter()
                .filter(|c| c.updated_at >= started)
                .map(|c| (c.domain, c.path, c.name))
                .collect();
            state.vars = vars;
            state.valid = true;
            state.generation += 1;
        }
        Ok((state.generation, state.vars.clone()))
    }

    /// Sends one tool request with active session rules applied: injects matching
    /// cookies, captures `Set-Cookie` headers, and if a response triggers a rule's
    /// validity failure check, runs its login macro and retries at most once.
    pub(crate) async fn send_with_session(
        &self,
        id: &ProjectId,
        origin: Origin,
        tool: SessionTool,
        recorder: &StoreRecorder,
        request: RepeaterRequest,
        cancel: &CancellationToken,
    ) -> std::result::Result<repeater::Sent, RepeaterError> {
        if cancel.is_cancelled() {
            return Err(RepeaterError::Cancelled);
        }
        let inner = self.inner().map_err(|_| RepeaterError::PolicyUnavailable)?;
        let egress = inner
            .egress
            .as_ref()
            .map_err(|_| RepeaterError::PolicyUnavailable)?;
        let policy = self
            .policy(id)
            .map_err(|_| RepeaterError::PolicyUnavailable)?;
        let db = self.db(id).map_err(|_| RepeaterError::PolicyUnavailable)?;
        let host = request.host.clone();
        let db_rules = db.clone();
        let rules = blocking(move || active_rules_for(&db_rules, tool, &host))
            .await
            .map_err(|_| RepeaterError::PolicyUnavailable)?;

        if rules.is_empty() {
            return repeater::send_as(origin, egress, &policy, recorder, &request, cancel).await;
        }

        // Each rule's session: refreshed first where the rule asks for that
        // and has no valid session, otherwise the last good one is reused.
        let mut macro_vars: HashMap<String, String> = HashMap::new();
        let mut used_generation: HashMap<i64, u64> = HashMap::new();
        for rule in &rules {
            let Some(mid) = rule.macro_id else {
                if rule.refresh_before_send {
                    return Err(RepeaterError::Invalid(format!(
                        "session rule '{}' requires refresh before send, but has no macro assigned",
                        rule.name
                    )));
                }
                continue;
            };
            if rule.refresh_before_send {
                let (generation, vars) = self
                    .ensure_rule_session(id, rule, mid, None, &db, cancel)
                    .await?;
                used_generation.insert(rule.id, generation);
                macro_vars.extend(vars);
            } else {
                let (generation, vars) = self.rule_session_now(id, rule.id, cancel).await?;
                used_generation.insert(rule.id, generation);
                if let Some(vars) = vars {
                    macro_vars.extend(vars);
                }
            }
        }

        if cancel.is_cancelled() {
            return Err(RepeaterError::Cancelled);
        }

        let use_jar = rules.iter().any(|r| r.use_cookie_jar);
        let original_bytes = request.request.clone();
        let req_path = request_path_of(&original_bytes);
        let prepared_bytes = if use_jar || !macro_vars.is_empty() {
            let all_cookies = if use_jar {
                let db_c = db.clone();
                blocking(move || db_c.session_cookies().map_err(from_store))
                    .await
                    .map_err(|_| RepeaterError::PolicyUnavailable)?
            } else {
                Vec::new()
            };
            let matched = matching_cookies(&all_cookies, request.scheme, &request.host, &req_path);
            prepare_outgoing(&original_bytes, &macro_vars, &matched)
        } else {
            original_bytes.clone()
        };

        let first_req = RepeaterRequest {
            request: prepared_bytes,
            ..request.clone()
        };
        let sent = repeater::send_as(origin, egress, &policy, recorder, &first_req, cancel).await?;
        if cancel.is_cancelled() {
            return Err(RepeaterError::Cancelled);
        }

        let Ok(ref resp) = sent.response else {
            return Ok(sent);
        };

        let (head, raw_body) = split_message(&resp.text);
        if use_jar {
            let head_owned = head.to_vec();
            let db_c = db.clone();
            let host_owned = request.host.clone();
            let path_owned = req_path.clone();
            let scheme = request.scheme;
            let _ = blocking(move || {
                record_set_cookies(&db_c, &head_owned, scheme, &host_owned, &path_owned);
                Ok(())
            })
            .await;
        }

        let coding = header(head, "content-encoding");
        let decoded = decode_content(coding.as_deref(), raw_body, DECODE_LIMIT)
            .ok()
            .flatten();
        let body = decoded.as_deref().unwrap_or(raw_body);

        let triggered = rules.iter().find_map(|r| {
            let mid = r.macro_id?;
            let check = r.validity.as_ref()?;
            response_triggers_validity(check, resp.status, head, body).then_some((r, mid))
        });

        let Some((rule, macro_id)) = triggered else {
            return Ok(sent);
        };
        if MAX_SESSION_RETRIES == 0 {
            return Ok(sent);
        }

        // The session this request used is no longer good. If another request
        // has refreshed it since, that refresh is reused; otherwise this one
        // runs it, and the rest wait.
        let failed_on = used_generation.get(&rule.id).copied().unwrap_or(0);
        let retry_vars = match self
            .ensure_rule_session(id, rule, macro_id, Some(failed_on), &db, cancel)
            .await
        {
            Ok((_, vars)) => vars,
            Err(e) => {
                return match e {
                    RepeaterError::Cancelled | RepeaterError::OutOfScope(_) => Err(e),
                    _ => Ok(sent),
                };
            }
        };
        if cancel.is_cancelled() {
            return Err(RepeaterError::Cancelled);
        }
        macro_vars.extend(retry_vars);

        let retry_bytes = {
            let all_cookies = if use_jar {
                let db_c = db.clone();
                blocking(move || db_c.session_cookies().map_err(from_store))
                    .await
                    .map_err(|_| RepeaterError::PolicyUnavailable)?
            } else {
                Vec::new()
            };
            let matched = matching_cookies(&all_cookies, request.scheme, &request.host, &req_path);
            prepare_outgoing(&original_bytes, &macro_vars, &matched)
        };
        let retry_note = match &request.note {
            Some(n) => Some(format!("{n} (after session refresh)")),
            None => Some("after session refresh".to_owned()),
        };
        let retry_req = RepeaterRequest {
            request: retry_bytes,
            note: retry_note,
            ..request
        };
        let retried =
            repeater::send_as(origin, egress, &policy, recorder, &retry_req, cancel).await?;
        if use_jar && let Ok(ref resp2) = retried.response {
            let (head2, _) = split_message(&resp2.text);
            let head_owned = head2.to_vec();
            let db_c = db;
            let host_owned = retry_req.host.clone();
            let path_owned = req_path;
            let scheme = retry_req.scheme;
            let _ = blocking(move || {
                record_set_cookies(&db_c, &head_owned, scheme, &host_owned, &path_owned);
                Ok(())
            })
            .await;
        }
        Ok(retried)
    }
}

fn map_macro_aegis_err(e: &aegis_model::AegisError, cancel: &CancellationToken) -> RepeaterError {
    if cancel.is_cancelled() || e.code == ErrorCode::Cancelled {
        return RepeaterError::Cancelled;
    }
    match e.code {
        ErrorCode::OutOfScope => RepeaterError::OutOfScope(e.message.clone()),
        _ => RepeaterError::Invalid(format!("session refresh failed: {}", e.message)),
    }
}

fn map_macro_report_failure(report: &MacroRunReport, cancel: &CancellationToken) -> RepeaterError {
    if cancel.is_cancelled() {
        return RepeaterError::Cancelled;
    }
    let reason = report
        .steps
        .iter()
        .find_map(|s| s.error.as_deref())
        .unwrap_or("macro step failed");
    if reason.contains("cancelled") {
        RepeaterError::Cancelled
    } else if let Some(rest) = reason.strip_prefix("out of scope:") {
        RepeaterError::OutOfScope(rest.trim().to_owned())
    } else {
        RepeaterError::Invalid(format!("session refresh failed: {reason}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_macro_markers_and_keeps_unknown_or_binary_safe() {
        let mut vars = HashMap::new();
        vars.insert("csrf".to_owned(), "tok-123".to_owned());
        vars.insert("evil".to_owned(), "val\r\nX-Injected: yes".to_owned());
        let raw = b"POST /go HTTP/1.1\r\nHost: a.test\r\nX-CSRF: {{macro.csrf}}\r\nX-Test: {{macro.evil}}\r\n\r\nt={{macro.csrf}}&u={{macro.missing}}";
        let cookie = SessionCookie {
            id: 1,
            domain: "a.test".to_owned(),
            path: "/".to_owned(),
            name: "sid".to_owned(),
            value: "s1".to_owned(),
            secure: false,
            http_only: true,
            expires_at: None,
            updated_at: 1,
        };
        let out = String::from_utf8(prepare_outgoing(raw, &vars, &[&cookie])).unwrap();
        assert!(out.contains("X-CSRF: tok-123\r\n"));
        assert!(out.contains("X-Test: valX-Injected: yes\r\n"), "{out}");
        assert!(!out.contains("\r\nX-Injected: yes"), "{out}");
        assert!(out.contains("Cookie: sid=s1\r\n"));
        assert!(out.ends_with("\r\n\r\nt=tok-123&u={{macro.missing}}"));
    }
}
