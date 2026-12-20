// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Kiro, the assistant in the side panel (D10, D11, D18).
//!
//! - The operator adds models in Settings. Model settings live in `ai.json`
//!   (no secrets); API keys live only in the desktop keyring.
//! - Local models (an endpoint on this machine or a private address) are the
//!   default. A cloud model is used for a project only after the operator
//!   allows it for that project, and then cookies and authorisation headers
//!   are masked before anything is sent to it.
//! - Kiro reads the project through tools. Anything that would touch a target
//!   or change what is allowed becomes an action card. Nothing happens until
//!   the operator approves the exact content shown (bound by its digest), and
//!   a send still goes through the scope gate.

use std::{
    collections::HashMap,
    fmt::Write as _,
    io::Write as _,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aegis_ai::{BoxFuture, HttpCall, Provider, ToolSpec, Toolbox, Transport, Turn};
use aegis_ca::{Keyring, KeyringError};
use aegis_model::{
    AiAction, AiActionKind, AiActionState, AiModel, AiModelInput, AiProviderKind, AiSettings,
    ChatContext, ChatEntry, ChatRole, ChatView, ErrorCode, HistoryQuery, HostKind, ProjectId,
    RepeaterTabView, RepeaterVersion, RuleAction, Scheme, ScopeRuleInput,
};
use aegis_net::{Egress, ServiceCall, ServiceMethod};
use aegis_scope::{AddressClass, Destination, Host, classify};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Aegis, Result, error};

const SETTINGS_FILE: &str = "ai.json";
const MAX_MODELS: usize = 50;
const MAX_MESSAGE_CHARS: usize = 20_000;
const MAX_TOOL_CHARS: usize = 12_000;
const MAX_BODY_CHARS: usize = 4_000;
/// Turns kept for the model; older ones are dropped from what is sent.
const MAX_TURNS: usize = 60;
const CALL_TIMEOUT: Duration = Duration::from_secs(300);
const LIST_TIMEOUT: Duration = Duration::from_secs(20);
const MASK: &str = "[masked by Aegis]";
/// Headers whose values never go to a cloud model.
const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
];

const SYSTEM_PROMPT: &str = "You are Kiro, the assistant inside Aegis, a web security testing \
workbench (like Burp Suite) used by a professional penetration tester on targets they are \
authorised to test.

How you work:
- Be concise and practical. Lead with the answer. Use short paragraphs, lists and fenced code \
blocks (```http for requests).
- Use your tools to look at the project: its scope, its captured HTTP history, single exchanges \
and Repeater tabs. Never invent requests, responses, findings or history you have not seen.
- You cannot send traffic yourself. To test something, call propose_request with the exact \
request: the operator sees it as a card and decides. Never claim a request was sent unless a \
result came back.
- To change the scope, call propose_scope_rule; the operator decides. Only suggest targets the \
operator is clearly allowed to test.
- To hand a request to the operator for manual work, call open_in_repeater.
- Explain findings with evidence (exchange ids, status codes, the relevant lines), impact, and \
next steps. Rate severity honestly and say when something is only a lead.
- Values shown as [masked by Aegis] were removed before reaching you. Keep that marker as is \
in requests you propose; Aegis puts the real value back.";

/// What `ai.json` holds. No secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Stored {
    models: Vec<StoredModel>,
    active: Option<String>,
    /// Projects whose operator allowed cloud models.
    cloud_projects: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredModel {
    id: String,
    name: String,
    kind: AiProviderKind,
    base_url: String,
    model: String,
    has_key: bool,
}

impl StoredModel {
    fn view(&self) -> AiModel {
        AiModel {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            has_key: self.has_key,
            local: is_local(self.kind, &self.base_url),
        }
    }
}

/// An action waiting for the operator, with what approval will use.
#[derive(Debug, Clone)]
enum Plan {
    Send {
        tab: RepeaterTabView,
        /// Proposed through the agent channel, not by Kiro.
        agent: bool,
    },
    Rule {
        rule: ScopeRuleInput,
    },
}

#[derive(Debug, Default)]
struct Chat {
    turns: Vec<Turn>,
    entries: Vec<ChatEntry>,
    busy: bool,
    /// Bumped by a clear, so an answer to a cleared chat is dropped.
    generation: u64,
    plans: HashMap<u32, Plan>,
    /// Real values of headers masked for a cloud model, by lower-case name.
    masked: HashMap<String, String>,
    /// Told to Kiro with the operator's next message.
    notes: Vec<String>,
}

/// Kiro's state in the engine.
pub(crate) struct AiState {
    path: PathBuf,
    keyring: Arc<dyn Keyring>,
    stored: Mutex<Stored>,
    chats: Mutex<HashMap<ProjectId, Chat>>,
    next_id: Mutex<u32>,
    /// The one project the operator shared with outside agents, if any. Kept
    /// in memory only: sharing ends when the app closes.
    shared: Mutex<Option<ProjectId>>,
}

impl std::fmt::Debug for AiState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiState")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl AiState {
    pub(crate) fn new(data_dir: &std::path::Path, keyring: Arc<dyn Keyring>) -> Self {
        let path = data_dir.join(SETTINGS_FILE);
        let stored = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "ai.json could not be read; starting with no models");
                Stored::default()
            }),
            Err(_) => Stored::default(),
        };
        Self {
            path,
            keyring,
            stored: Mutex::new(stored),
            chats: Mutex::default(),
            next_id: Mutex::new(1),
            shared: Mutex::default(),
        }
    }

    fn id(&self) -> u32 {
        let mut next = self.next_id.lock().unwrap_or_else(PoisonError::into_inner);
        let id = *next;
        *next = next.wrapping_add(1).max(1);
        id
    }

    fn save(&self, stored: &Stored) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(stored)
            .map_err(|e| error(ErrorCode::Internal, e.to_string()))?;
        let dir = self
            .path
            .parent()
            .ok_or_else(|| error(ErrorCode::Internal, "no data directory"))?;
        let write = || -> std::io::Result<()> {
            let mut file = tempfile::NamedTempFile::new_in(dir)?;
            file.write_all(&bytes)?;
            file.as_file().sync_all()?;
            file.persist(&self.path).map_err(|e| e.error)?;
            Ok(())
        };
        write().map_err(|e| {
            error(
                ErrorCode::Internal,
                format!("the AI settings could not be saved: {e}"),
            )
        })
    }

    fn with_chat<T>(&self, project: &ProjectId, f: impl FnOnce(&mut Chat) -> T) -> T {
        let mut chats = self.chats.lock().unwrap_or_else(PoisonError::into_inner);
        f(chats.entry(project.clone()).or_default())
    }

    fn view(&self, project: &ProjectId) -> ChatView {
        let cloud_allowed = self.cloud_allowed(project);
        self.with_chat(project, |chat| ChatView {
            entries: chat.entries.clone(),
            busy: chat.busy,
            cloud_allowed,
        })
    }

    fn cloud_allowed(&self, project: &ProjectId) -> bool {
        self.stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cloud_projects
            .iter()
            .any(|p| p == project.as_str())
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The endpoint is this machine or a private address written as a literal.
/// A name that only resolves to one is still treated as cloud: what a name
/// resolves to can change.
fn is_local(kind: AiProviderKind, base_url: &str) -> bool {
    if kind == AiProviderKind::Anthropic {
        return false;
    }
    match Destination::parse(base_url).map(|d| d.host().clone()) {
        Ok(Host::Ip(ip)) => matches!(
            classify(ip.to_canonical()),
            AddressClass::Loopback | AddressClass::Private
        ),
        Ok(Host::Domain(name)) => name == "localhost" || name.ends_with(".localhost"),
        Err(_) => false,
    }
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max).collect();
    let _ = write!(
        out,
        "\n[… cut by Aegis: {} more characters]",
        text.chars().count() - max
    );
    out
}

/// Replaces the values of secret headers, remembering them so a request Kiro
/// proposes can have them put back.
fn mask_headers(text: &str, remembered: &mut HashMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (content, ending) = match line.strip_suffix("\r\n") {
            Some(c) => (c, "\r\n"),
            None => match line.strip_suffix('\n') {
                Some(c) => (c, "\n"),
                None => (line, ""),
            },
        };
        if let Some((name, value)) = content.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if !name.contains(' ') && SECRET_HEADERS.contains(&lower.as_str()) {
                let value = value.trim();
                if !value.is_empty() && value != MASK {
                    remembered.insert(lower, value.to_owned());
                }
                out.push_str(name);
                out.push_str(": ");
                out.push_str(MASK);
                out.push_str(ending);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

/// Puts back values masked by [`mask_headers`].
fn unmask_headers(text: &str, remembered: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if let Some((name, value)) = line.split_once(':')
            && value.trim() == MASK
            && let Some(real) = remembered.get(&name.trim().to_ascii_lowercase())
        {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(real);
            if line.ends_with("\r\n") {
                out.push_str("\r\n");
            } else if line.ends_with('\n') {
                out.push('\n');
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

/// Line endings as HTTP/1.1 wants them, and a blank line after the headers.
fn normalise_request(text: &str) -> String {
    let unified = text.replace("\r\n", "\n");
    let (head, body) = match unified.split_once("\n\n") {
        Some((h, b)) => (h.to_owned(), Some(b.to_owned())),
        None => (unified.trim_end_matches('\n').to_owned(), None),
    };
    let mut out = head.replace('\n', "\r\n");
    out.push_str("\r\n\r\n");
    if let Some(body) = body {
        out.push_str(&body);
    }
    out
}

fn digest(kind: AiActionKind, title: &str, detail: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{kind:?}\n{title}\n{detail}").as_bytes());
    hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Sends model requests through `aegis-net`'s service path.
struct EgressTransport {
    egress: Arc<Egress>,
    timeout: Duration,
}

impl Transport for EgressTransport {
    fn send(&self, call: HttpCall) -> BoxFuture<'_, std::result::Result<(u16, Vec<u8>), String>> {
        Box::pin(async move {
            let reply = self
                .egress
                .service_call(ServiceCall {
                    method: if call.get {
                        ServiceMethod::Get
                    } else {
                        ServiceMethod::Post
                    },
                    url: call.url,
                    headers: call.headers,
                    body: call.body,
                    timeout: self.timeout,
                    max_response: aegis_ai::MAX_RESPONSE_BYTES,
                    refuse: None,
                })
                .await
                .map_err(|e| e.to_string())?;
            Ok((reply.status, reply.body))
        })
    }
}

/// The tools Kiro has in one project.
struct Tools {
    aegis: Aegis,
    project: ProjectId,
    /// The model is a cloud service: mask secret headers in everything shown.
    mask: bool,
}

fn arg<'a>(arguments: &'a Value, name: &str) -> Option<&'a str> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

impl Tools {
    fn shown(&self, text: &str) -> String {
        if !self.mask {
            return text.to_owned();
        }
        let Ok(state) = self.aegis.ai() else {
            return text.to_owned();
        };
        state.with_chat(&self.project, |chat| mask_headers(text, &mut chat.masked))
    }

    fn note(&self, text: String) {
        if let Ok(state) = self.aegis.ai() {
            let id = state.id();
            state.with_chat(&self.project, |chat| {
                chat.entries.push(ChatEntry {
                    id,
                    role: ChatRole::Notice,
                    text,
                    at: now_ms(),
                    action: None,
                });
            });
        }
    }

    fn project_summary(&self) -> Result<String> {
        let detail = self.aegis.project_detail(&self.project)?;
        let mut out = format!(
            "Project: {}\nCaptured exchanges: {}\nScope revision: {}\nScope rules:\n",
            detail.project.name, detail.history_count, detail.scope_revision
        );
        if detail.rules.is_empty() {
            out.push_str("  (none: nothing is in scope, so no request can be sent)\n");
        }
        for rule in &detail.rules {
            let r = &rule.rule;
            let _ = writeln!(
                out,
                "  #{} {:?} {:?} {}{}{}{}",
                rule.id,
                r.action,
                r.host_kind,
                r.host,
                r.port.map(|p| format!(":{p}")).unwrap_or_default(),
                r.path_prefix.clone().unwrap_or_default(),
                if r.allow_private {
                    " (private addresses allowed)"
                } else {
                    ""
                },
            );
        }
        if let Ok(proxy) = self.aegis.proxy_status(&self.project) {
            let _ = writeln!(
                out,
                "Proxy: {}",
                if proxy.running {
                    proxy.address.unwrap_or_default()
                } else {
                    "stopped".to_owned()
                }
            );
        }
        Ok(out)
    }

    fn search(&self, arguments: &Value) -> Result<String> {
        let limit = arguments
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(25, |l| l.clamp(1, 100));
        let query = HistoryQuery {
            host: arg(arguments, "host").map(str::to_owned),
            method: arg(arguments, "method").map(str::to_ascii_uppercase),
            status: arguments
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|s| u16::try_from(s).ok()),
            status_class: None,
            mime: None,
            in_scope: arguments
                .get("in_scope_only")
                .and_then(Value::as_bool)
                .filter(|b| *b),
            from: None,
            to: None,
            url_contains: arg(arguments, "url_contains").map(str::to_owned),
            text: arg(arguments, "text").map(str::to_owned),
            tag: arg(arguments, "tag").map(str::to_owned),
            highlight: None,
            annotated: None,
            source: None,
        };
        let page = self.aegis.history(
            &self.project,
            query,
            None,
            u32::try_from(limit).unwrap_or(25),
        )?;
        if page.rows.is_empty() {
            return Ok("No exchanges match.".to_owned());
        }
        let mut out = String::from("id | method | url | status | type | response bytes\n");
        for r in page.rows {
            let default_port = matches!(
                (r.scheme, r.port),
                (Scheme::Http, 80) | (Scheme::Https, 443)
            );
            let _ = writeln!(
                out,
                "{} | {} | {}://{}{}{} | {} | {} | {}{}",
                r.id,
                r.method,
                if r.scheme == Scheme::Https {
                    "https"
                } else {
                    "http"
                },
                r.host,
                if default_port {
                    String::new()
                } else {
                    format!(":{}", r.port)
                },
                r.path,
                r.status.map_or_else(|| "-".to_owned(), |s| s.to_string()),
                r.mime.unwrap_or_default(),
                r.response_size
                    .map_or_else(|| "-".to_owned(), |s| s.to_string()),
                r.error
                    .map(|e| format!(" (error: {e})"))
                    .unwrap_or_default(),
            );
        }
        Ok(out)
    }

    fn exchange_text(&self, exchange_id: i64, body_chars: usize) -> Result<String> {
        let view = self.aegis.exchange(&self.project, exchange_id)?;
        let body = |b: &Option<aegis_model::BodyView>| -> String {
            match b {
                None => String::new(),
                Some(b) if b.binary => format!("[binary body, {} bytes]", b.size),
                Some(b) => clip(b.decoded.as_deref().unwrap_or(&b.raw), body_chars),
            }
        };
        let mut out = format!(
            "Exchange {} ({:?}, {} in scope)\n--- request ---\n{}{}\n",
            exchange_id,
            view.row.source,
            if view.row.in_scope { "" } else { "not" },
            view.request.head,
            body(&view.request.body),
        );
        match &view.response {
            Some(r) => {
                let _ = write!(out, "--- response ---\n{}{}\n", r.head, body(&r.body));
            }
            None => {
                let _ = writeln!(
                    out,
                    "--- no response{} ---",
                    view.row.error.map(|e| format!(": {e}")).unwrap_or_default()
                );
            }
        }
        Ok(out)
    }

    fn repeater_list(&self) -> Result<String> {
        let tabs = self.aegis.repeater_tabs(&self.project)?;
        if tabs.is_empty() {
            return Ok("No Repeater tabs.".to_owned());
        }
        let mut out = String::new();
        for t in tabs {
            let first = t.request.lines().next().unwrap_or_default();
            let _ = writeln!(
                out,
                "tab {}: \"{}\" → {}://{}:{} | {}",
                t.id,
                t.title,
                if t.scheme == Scheme::Https {
                    "https"
                } else {
                    "http"
                },
                t.host,
                t.port,
                first
            );
        }
        Ok(out)
    }

    fn tab_from(&self, arguments: &Value, title_prefix: &str) -> Result<RepeaterTabView> {
        let target = arg(arguments, "target").ok_or_else(|| {
            error(
                ErrorCode::InvalidInput,
                "target is required, such as https://app.test",
            )
        })?;
        let request = arg(arguments, "request")
            .ok_or_else(|| error(ErrorCode::InvalidInput, "request is required"))?;
        let destination = Destination::parse(target).map_err(|e| {
            error(
                ErrorCode::InvalidInput,
                format!("the target is not a URL: {e}"),
            )
        })?;
        let mut request = normalise_request(request);
        if let Ok(state) = self.aegis.ai() {
            request = state.with_chat(&self.project, |chat| unmask_headers(&request, &chat.masked));
        }
        let first = request.lines().next().unwrap_or_default().to_owned();
        let version = if arguments.get("http2").and_then(Value::as_bool) == Some(true) {
            RepeaterVersion::Http2
        } else {
            RepeaterVersion::Http1
        };
        let host = match destination.host() {
            Host::Domain(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        };
        Ok(RepeaterTabView {
            id: 0,
            position: 0,
            title: clip(&format!("{title_prefix}{first}"), 60)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned(),
            scheme: destination.scheme(),
            host,
            port: destination.port(),
            version,
            request,
            update_length: true,
            last_exchange: None,
        })
    }

    fn propose(
        &self,
        kind: AiActionKind,
        title: String,
        detail: String,
        note: String,
        plan: Plan,
    ) -> Result<String> {
        let state = self.aegis.ai()?;
        let id = state.id();
        let digest = digest(kind, &title, &detail);
        let action = AiAction {
            id,
            kind,
            title: title.clone(),
            detail,
            digest,
            state: AiActionState::Pending,
            outcome: None,
            exchange_id: None,
        };
        state.with_chat(&self.project, |chat| {
            chat.plans.insert(id, plan);
            chat.entries.push(ChatEntry {
                id: state.id(),
                role: ChatRole::Kiro,
                text: note,
                at: now_ms(),
                action: Some(action),
            });
        });
        Ok(format!(
            "Queued as action #{id} ({title}). The operator approves or rejects it in the chat. \
             You will be told the result; do not assume it was sent."
        ))
    }

    async fn run_tool(&self, name: &str, arguments: Value) -> Result<String> {
        match name {
            "get_project" => self.project_summary(),
            "check_scope" => {
                let url = arg(&arguments, "url")
                    .ok_or_else(|| error(ErrorCode::InvalidInput, "url is required"))?;
                let verdict = self.aegis.check_scope(&self.project, url)?;
                Ok(format!(
                    "{}: {}{}",
                    if verdict.allowed {
                        "In scope"
                    } else {
                        "Not in scope"
                    },
                    verdict.reason,
                    verdict
                        .canonical
                        .map(|c| format!(" ({c})"))
                        .unwrap_or_default()
                ))
            }
            "search_history" => {
                self.note("Searched the HTTP history".to_owned());
                self.search(&arguments)
            }
            "get_exchange" => {
                let id = arguments
                    .get("id")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| error(ErrorCode::InvalidInput, "id is required"))?;
                self.note(format!("Read exchange #{id}"));
                self.exchange_text(id, MAX_BODY_CHARS)
            }
            "list_repeater_tabs" => self.repeater_list(),
            "open_in_repeater" => {
                let tab = self.tab_from(&arguments, "Kiro: ")?;
                let aegis = self.aegis.clone();
                let project = self.project.clone();
                let saved = crate::live::blocking(move || {
                    let position = i64::try_from(aegis.repeater_tabs(&project)?.len()).unwrap_or(0);
                    aegis.repeater_save(&project, RepeaterTabView { position, ..tab })
                })
                .await?;
                self.note(format!("Opened \"{}\" in Repeater", saved.title));
                Ok(format!(
                    "Saved as Repeater tab {}. Nothing was sent.",
                    saved.id
                ))
            }
            "propose_request" => {
                let tab = self.tab_from(&arguments, "")?;
                let url = format!(
                    "{}://{}:{}",
                    if tab.scheme == Scheme::Https {
                        "https"
                    } else {
                        "http"
                    },
                    tab.host,
                    tab.port
                );
                let verdict = self.aegis.check_scope(&self.project, &url)?;
                let first = tab.request.lines().next().unwrap_or_default().to_owned();
                let title = format!("{first}  →  {url}");
                let mut detail = tab.request.clone();
                if !verdict.allowed {
                    let _ = write!(
                        detail,
                        "\n\n[Aegis: this target is not in scope ({}); approving it will be refused.]",
                        verdict.reason
                    );
                }
                let why = arg(&arguments, "why")
                    .map(str::to_owned)
                    .unwrap_or_default();
                self.propose(
                    AiActionKind::SendRequest,
                    title,
                    detail,
                    why,
                    Plan::Send { tab, agent: false },
                )
            }
            "propose_scope_rule" => {
                let host = arg(&arguments, "host")
                    .ok_or_else(|| error(ErrorCode::InvalidInput, "host is required"))?;
                let subdomains =
                    arguments.get("include_subdomains").and_then(Value::as_bool) == Some(true);
                let allow_private =
                    arguments.get("allow_private").and_then(Value::as_bool) == Some(true);
                let rule = ScopeRuleInput {
                    action: RuleAction::Include,
                    scheme: None,
                    host_kind: if subdomains {
                        HostKind::Subdomains
                    } else {
                        HostKind::Exact
                    },
                    host: host.to_owned(),
                    port: None,
                    path_prefix: None,
                    allow_private,
                    note: Some("Added from Kiro's suggestion".to_owned()),
                };
                aegis_scope::validate_rule(&rule).map_err(|e| {
                    error(
                        ErrorCode::InvalidInput,
                        format!("that rule is not valid: {e}"),
                    )
                })?;
                let title = format!(
                    "Include {}{}{}",
                    if subdomains { "*." } else { "" },
                    host,
                    if allow_private {
                        " (private addresses allowed)"
                    } else {
                        ""
                    }
                );
                let detail = format!(
                    "Scope rule: include {} {}\nPrivate and loopback addresses: {}",
                    if subdomains {
                        "the host and every subdomain of"
                    } else {
                        "exactly"
                    },
                    host,
                    if allow_private { "allowed" } else { "refused" }
                );
                self.propose(
                    AiActionKind::AddScopeRule,
                    title,
                    detail,
                    String::new(),
                    Plan::Rule { rule },
                )
            }
            other => Err(error(
                ErrorCode::InvalidInput,
                format!("there is no tool called {other}"),
            )),
        }
    }
}

impl Toolbox for Tools {
    fn specs(&self) -> Vec<ToolSpec> {
        let target = json!({"type": "string", "description": "Scheme, host and optional port, such as https://app.test or http://10.0.0.5:8080"});
        let request = json!({"type": "string", "description": "The full raw HTTP/1.1 request: request line, headers, blank line, body. Include the Host header."});
        vec![
            ToolSpec {
                name: "get_project",
                description: "The project's name, scope rules, number of captured exchanges and proxy state.",
                parameters: json!({"type": "object", "properties": {}}),
            },
            ToolSpec {
                name: "check_scope",
                description: "Whether a URL is in the project's scope.",
                parameters: json!({"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}),
            },
            ToolSpec {
                name: "search_history",
                description: "Searches captured HTTP history. All filters are optional; text is a full-text search (3+ characters) over URLs, headers and bodies.",
                parameters: json!({"type": "object", "properties": {
                    "text": {"type": "string"},
                    "host": {"type": "string"},
                    "method": {"type": "string"},
                    "status": {"type": "integer"},
                    "url_contains": {"type": "string"},
                    "in_scope_only": {"type": "boolean"},
                    "tag": {"type": "string", "description": "Only exchanges the operator tagged with this"},
                    "limit": {"type": "integer", "description": "1 to 100, default 25"}
                }}),
            },
            ToolSpec {
                name: "get_exchange",
                description: "One captured exchange: request and response, headers and body (long bodies are cut).",
                parameters: json!({"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}),
            },
            ToolSpec {
                name: "list_repeater_tabs",
                description: "The project's Repeater tabs.",
                parameters: json!({"type": "object", "properties": {}}),
            },
            ToolSpec {
                name: "open_in_repeater",
                description: "Saves a request as a new Repeater tab for the operator. Sends nothing.",
                parameters: json!({"type": "object", "properties": {"target": target, "request": request, "http2": {"type": "boolean"}}, "required": ["target", "request"]}),
            },
            ToolSpec {
                name: "propose_request",
                description: "Proposes sending one request to the target. The operator sees the exact request and approves or rejects it; the result is reported back to you. Only in-scope targets can be sent.",
                parameters: json!({"type": "object", "properties": {"target": target, "request": request, "http2": {"type": "boolean"}, "why": {"type": "string", "description": "One line on what this tests"}}, "required": ["target", "request"]}),
            },
            ToolSpec {
                name: "propose_scope_rule",
                description: "Proposes adding a host to the project's scope. The operator decides.",
                parameters: json!({"type": "object", "properties": {
                    "host": {"type": "string"},
                    "include_subdomains": {"type": "boolean"},
                    "allow_private": {"type": "boolean", "description": "Allow loopback and private addresses (lab targets)"}
                }, "required": ["host"]}),
            },
        ]
    }

    fn call<'a>(&'a self, name: &'a str, arguments: Value) -> BoxFuture<'a, String> {
        Box::pin(async move {
            match self.run_tool(name, arguments).await {
                Ok(text) => clip(&self.shown(&text), MAX_TOOL_CHARS),
                Err(e) => format!("Error: {}", e.message),
            }
        })
    }
}

/// Keeps the newest turns, starting at an operator message so no tool result
/// is left without the call that asked for it.
fn trimmed(turns: &[Turn]) -> Vec<Turn> {
    if turns.len() <= MAX_TURNS {
        return turns.to_vec();
    }
    let start = turns.len() - MAX_TURNS;
    let first_user = turns[start..]
        .iter()
        .position(|t| matches!(t, Turn::User(_)))
        .map_or(turns.len(), |p| start + p);
    turns[first_user..].to_vec()
}

fn keyring_message(e: &KeyringError) -> String {
    match e {
        KeyringError::Unavailable => "No desktop keyring (Secret Service) is running, so Aegis cannot store an API key safely. Start GNOME Keyring or KWallet and try again, or use a local model.".to_owned(),
        KeyringError::Locked | KeyringError::Dismissed => "The desktop keyring is locked. Unlock it and try again.".to_owned(),
        other => format!("The desktop keyring refused: {other}"),
    }
}

impl Aegis {
    pub(crate) fn ai(&self) -> Result<&AiState> {
        Ok(&self.inner()?.ai)
    }

    // ---- Model settings -------------------------------------------------------

    pub fn ai_settings(&self) -> Result<AiSettings> {
        let stored = self
            .ai()?
            .stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Ok(AiSettings {
            models: stored.models.iter().map(StoredModel::view).collect(),
            active: stored.active,
        })
    }

    fn validate_model(input: &AiModelInput) -> Result<()> {
        let name = input.name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(error(
                ErrorCode::InvalidInput,
                "give the model a name of up to 80 characters",
            ));
        }
        if input.model.trim().is_empty() || input.model.len() > 200 {
            return Err(error(
                ErrorCode::InvalidInput,
                "enter the provider's model name",
            ));
        }
        let url = Destination::parse(input.base_url.trim()).map_err(|e| {
            error(
                ErrorCode::InvalidInput,
                format!("the base URL is not valid: {e}"),
            )
        })?;
        if url.scheme() == Scheme::Http && !is_local(input.kind, input.base_url.trim()) {
            return Err(error(
                ErrorCode::InvalidInput,
                "plain http is only allowed to this machine or a private address; use https",
            ));
        }
        if input.kind == AiProviderKind::Anthropic
            && input.api_key.as_deref().is_none_or(str::is_empty)
            && input.id.is_none()
        {
            return Err(error(
                ErrorCode::InvalidInput,
                "Anthropic models need an API key",
            ));
        }
        Ok(())
    }

    /// Adds or changes a model. A key, when given, goes to the keyring only.
    pub async fn ai_model_save(&self, input: AiModelInput) -> Result<AiSettings> {
        Self::validate_model(&input)?;
        let state = self.ai()?;
        let existing = input.id.as_ref().and_then(|id| {
            state
                .stored
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .models
                .iter()
                .find(|m| &m.id == id)
                .cloned()
        });
        if input.id.is_some() && existing.is_none() {
            return Err(error(ErrorCode::NotFound, "that model no longer exists"));
        }
        let id = existing
            .as_ref()
            .map_or_else(|| format!("model-{}", uuid_like()), |m| m.id.clone());
        let mut has_key = existing.as_ref().is_some_and(|m| m.has_key);
        if input.clear_key && has_key {
            match state.keyring.remove(&id).await {
                Ok(()) | Err(KeyringError::NotFound) => has_key = false,
                Err(e) => return Err(error(ErrorCode::Internal, keyring_message(&e))),
            }
        }
        if let Some(key) = input
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            if key.len() > 4096 {
                return Err(error(ErrorCode::InvalidInput, "that key is too long"));
            }
            // Replace, never duplicate.
            let _ = state.keyring.remove(&id).await;
            state
                .keyring
                .store(&id, key.as_bytes())
                .await
                .map_err(|e| error(ErrorCode::PermissionDenied, keyring_message(&e)))?;
            has_key = true;
        }
        let model = StoredModel {
            id: id.clone(),
            name: input.name.trim().to_owned(),
            kind: input.kind,
            base_url: input.base_url.trim().trim_end_matches('/').to_owned(),
            model: input.model.trim().to_owned(),
            has_key,
        };
        let mut stored = state
            .stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(slot) = stored.models.iter_mut().find(|m| m.id == id) {
            *slot = model;
        } else {
            if stored.models.len() >= MAX_MODELS {
                return Err(error(
                    ErrorCode::LimitExceeded,
                    "remove a model before adding another",
                ));
            }
            stored.models.push(model);
        }
        if stored.active.is_none() {
            stored.active = Some(id);
        }
        state.save(&stored)?;
        *state.stored.lock().unwrap_or_else(PoisonError::into_inner) = stored;
        self.audited("ai_model_save", None, Ok(()))?;
        self.ai_settings()
    }

    pub async fn ai_model_delete(&self, id: &str) -> Result<AiSettings> {
        let state = self.ai()?;
        let mut stored = state
            .stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(index) = stored.models.iter().position(|m| m.id == id) else {
            return Err(error(ErrorCode::NotFound, "that model no longer exists"));
        };
        if stored.models[index].has_key {
            match state.keyring.remove(id).await {
                Ok(()) | Err(KeyringError::NotFound) => {}
                Err(e) => return Err(error(ErrorCode::Internal, keyring_message(&e))),
            }
        }
        stored.models.remove(index);
        if stored.active.as_deref() == Some(id) {
            stored.active = stored.models.first().map(|m| m.id.clone());
        }
        state.save(&stored)?;
        *state.stored.lock().unwrap_or_else(PoisonError::into_inner) = stored;
        self.audited("ai_model_delete", None, Ok(()))?;
        self.ai_settings()
    }

    pub fn ai_set_active(&self, id: &str) -> Result<AiSettings> {
        let state = self.ai()?;
        let mut stored = state
            .stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if !stored.models.iter().any(|m| m.id == id) {
            return Err(error(ErrorCode::NotFound, "that model no longer exists"));
        }
        stored.active = Some(id.to_owned());
        state.save(&stored)?;
        *state.stored.lock().unwrap_or_else(PoisonError::into_inner) = stored;
        self.ai_settings()
    }

    /// Lists the models a server offers, for the model form. Uses the key
    /// typed in the form, or else the stored one.
    pub async fn ai_models_discover(&self, input: AiModelInput) -> Result<Vec<String>> {
        let url = Destination::parse(input.base_url.trim()).map_err(|e| {
            error(
                ErrorCode::InvalidInput,
                format!("the base URL is not valid: {e}"),
            )
        })?;
        if url.scheme() == Scheme::Http && !is_local(input.kind, input.base_url.trim()) {
            return Err(error(
                ErrorCode::InvalidInput,
                "plain http is only allowed to this machine or a private address; use https",
            ));
        }
        let state = self.ai()?;
        let typed = input.api_key.clone().filter(|k| !k.trim().is_empty());
        let api_key = match (typed, &input.id) {
            (Some(key), _) => Some(key),
            (None, Some(id)) => self.stored_key(state, id).await?,
            (None, None) => None,
        };
        let provider = Provider {
            kind: input.kind,
            base_url: input.base_url.trim().to_owned(),
            model: String::new(),
            api_key,
        };
        let transport = self.transport(LIST_TIMEOUT)?;
        let (status, body) = transport
            .send(aegis_ai::models_request(&provider))
            .await
            .map_err(|e| error(ErrorCode::Network, e))?;
        aegis_ai::parse_models(status, &body).map_err(|e| error(ErrorCode::Network, e.to_string()))
    }

    async fn stored_key(&self, state: &AiState, id: &str) -> Result<Option<String>> {
        let has_key = state
            .stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .models
            .iter()
            .any(|m| m.id == id && m.has_key);
        if !has_key {
            return Ok(None);
        }
        let secret = state
            .keyring
            .fetch(id)
            .await
            .map_err(|e| error(ErrorCode::PermissionDenied, keyring_message(&e)))?;
        String::from_utf8(secret.to_vec())
            .map(Some)
            .map_err(|_| error(ErrorCode::Internal, "the stored key is not text"))
    }

    fn transport(&self, timeout: Duration) -> Result<EgressTransport> {
        let egress = self
            .inner()?
            .egress
            .clone()
            .map_err(|reason| error(ErrorCode::Network, reason))?;
        Ok(EgressTransport { egress, timeout })
    }

    // ---- Chat -----------------------------------------------------------------

    pub fn ai_chat(&self, project: &ProjectId) -> Result<ChatView> {
        self.db(project)?;
        Ok(self.ai()?.view(project))
    }

    pub fn ai_chat_clear(&self, project: &ProjectId) -> Result<ChatView> {
        let state = self.ai()?;
        state.with_chat(project, |chat| {
            let generation = chat.generation + 1;
            *chat = Chat {
                generation,
                ..Chat::default()
            };
        });
        Ok(state.view(project))
    }

    pub fn ai_set_cloud_allowed(&self, project: &ProjectId, allowed: bool) -> Result<ChatView> {
        self.db(project)?;
        let state = self.ai()?;
        let mut stored = state
            .stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        stored.cloud_projects.retain(|p| p != project.as_str());
        if allowed {
            stored.cloud_projects.push(project.as_str().to_owned());
        }
        state.save(&stored)?;
        *state.stored.lock().unwrap_or_else(PoisonError::into_inner) = stored;
        self.audited(
            if allowed {
                "ai_cloud_allow"
            } else {
                "ai_cloud_disallow"
            },
            Some(project),
            Ok(()),
        )?;
        Ok(state.view(project))
    }

    /// The operator's message, with what they are looking at.
    pub async fn ai_chat_send(
        &self,
        project: &ProjectId,
        text: String,
        context: Option<ChatContext>,
    ) -> Result<ChatView> {
        let text = text.trim().to_owned();
        if text.is_empty() {
            return Err(error(ErrorCode::InvalidInput, "type a message first"));
        }
        if text.chars().count() > MAX_MESSAGE_CHARS {
            return Err(error(ErrorCode::LimitExceeded, "that message is too long"));
        }
        self.db(project)?;
        let state = self.ai()?;
        let id = state.id();
        state.with_chat(project, |chat| {
            chat.entries.push(ChatEntry {
                id,
                role: ChatRole::User,
                text: text.clone(),
                at: now_ms(),
                action: None,
            });
        });
        let context_text = match context {
            Some(c) => self.context_text(project, &c),
            None => String::new(),
        };
        self.converse(project, format!("{context_text}{text}"))
            .await
    }

    fn context_text(&self, project: &ProjectId, context: &ChatContext) -> String {
        let mut out = format!(
            "[Aegis context: the operator is on the {} tab.",
            context.tool
        );
        if let Some(id) = context.exchange_id {
            let tools = Tools {
                aegis: self.clone(),
                project: project.clone(),
                mask: false,
            };
            if let Ok(text) = tools.exchange_text(id, 2_000) {
                let _ = write!(out, " Selected exchange:\n{text}");
            }
        }
        if let Some(request) = context
            .request_text
            .as_deref()
            .filter(|r| !r.trim().is_empty())
        {
            let _ = write!(
                out,
                " Request in the editor{}:\n```http\n{}\n```\n",
                context
                    .target
                    .as_deref()
                    .map(|t| format!(" (target {t})"))
                    .unwrap_or_default(),
                clip(request, 6_000)
            );
        }
        out.push_str("]\n\n");
        out
    }

    /// Runs one message (from the operator, or a report from Aegis) through the
    /// model and records the answer.
    async fn converse(&self, project: &ProjectId, message: String) -> Result<ChatView> {
        let state = self.ai()?;
        let (model, cloud_allowed) = {
            let stored = state.stored.lock().unwrap_or_else(PoisonError::into_inner);
            let model = stored
                .active
                .as_ref()
                .and_then(|id| stored.models.iter().find(|m| &m.id == id))
                .cloned();
            (
                model,
                stored.cloud_projects.iter().any(|p| p == project.as_str()),
            )
        };
        let notice = |text: String| {
            let id = state.id();
            state.with_chat(project, |chat| {
                chat.entries.push(ChatEntry {
                    id,
                    role: ChatRole::Notice,
                    text,
                    at: now_ms(),
                    action: None,
                });
            });
            state.view(project)
        };
        let Some(model) = model else {
            return Ok(notice(
                "No model yet. Add one in Settings › AI models: a local Ollama model works with no key."
                    .to_owned(),
            ));
        };
        let local = is_local(model.kind, &model.base_url);
        if !local && !cloud_allowed {
            return Ok(notice(format!(
                "{} is a cloud model, and this project does not allow cloud models yet. Allow them from the chat menu, or pick a local model.",
                model.name
            )));
        }
        let api_key = match self.stored_key(state, &model.id).await {
            Ok(key) => key,
            Err(e) => return Ok(notice(e.message)),
        };
        let (turns, generation) = {
            let mut chats = state.chats.lock().unwrap_or_else(PoisonError::into_inner);
            let chat = chats.entry(project.clone()).or_default();
            if chat.busy {
                return Err(error(ErrorCode::LimitExceeded, "Kiro is still answering"));
            }
            chat.busy = true;
            let mut message = message;
            if !chat.notes.is_empty() {
                message = format!("{}\n\n{message}", chat.notes.join("\n"));
                chat.notes.clear();
            }
            if !local {
                message = mask_headers(&message, &mut chat.masked);
            }
            chat.turns.push(Turn::User(message));
            (trimmed(&chat.turns), chat.generation)
        };
        let provider = Provider {
            kind: model.kind,
            base_url: model.base_url.clone(),
            model: model.model.clone(),
            api_key,
        };
        let tools = Tools {
            aegis: self.clone(),
            project: project.clone(),
            mask: !local,
        };
        let mut working = turns;
        let outcome = match self.transport(CALL_TIMEOUT) {
            Ok(transport) => {
                aegis_ai::run(&provider, SYSTEM_PROMPT, &mut working, &tools, &transport)
                    .await
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e.message),
        };
        let id = state.id();
        state.with_chat(project, |chat| {
            chat.busy = false;
            if chat.generation != generation {
                return;
            }
            // Keep what was done, even when the run failed part way.
            let base = trimmed(&chat.turns).len();
            if working.len() > base {
                chat.turns.extend(working[base..].iter().cloned());
            }
            let (role, text) = match outcome {
                Ok(text) if text.trim().is_empty() => (ChatRole::Kiro, "Done.".to_owned()),
                Ok(text) => (ChatRole::Kiro, text),
                Err(reason) => (
                    ChatRole::Notice,
                    format!("{} could not answer: {reason}", model.name),
                ),
            };
            chat.entries.push(ChatEntry {
                id,
                role,
                text,
                at: now_ms(),
                action: None,
            });
        });
        self.audited("ai_chat", Some(project), Ok(()))?;
        Ok(state.view(project))
    }

    /// The operator's decision on an action card. Approval must name the
    /// digest the card showed.
    pub async fn ai_action_decide(
        &self,
        project: &ProjectId,
        action_id: u32,
        digest_shown: &str,
        approve: bool,
    ) -> Result<ChatView> {
        let state = self.ai()?;
        let plan = state.with_chat(project, |chat| -> Result<Plan> {
            let entry = chat
                .entries
                .iter_mut()
                .find_map(|e| e.action.as_mut().filter(|a| a.id == action_id))
                .ok_or_else(|| error(ErrorCode::NotFound, "that action no longer exists"))?;
            if entry.state != AiActionState::Pending {
                return Err(error(
                    ErrorCode::InvalidInput,
                    "that action was already decided",
                ));
            }
            if entry.digest != digest_shown {
                return Err(error(
                    ErrorCode::ApprovalRequired,
                    "the action changed after it was shown; look at it again",
                ));
            }
            let plan = chat
                .plans
                .remove(&action_id)
                .ok_or_else(|| error(ErrorCode::NotFound, "that action no longer exists"))?;
            if !approve {
                entry.state = AiActionState::Rejected;
                chat.notes.push(format!(
                    "[Aegis: the operator rejected action #{action_id}.]"
                ));
            }
            Ok(plan)
        })?;
        self.audit(
            crate::AuditActor::Operator,
            if approve {
                "ai_action_approve"
            } else {
                "ai_action_reject"
            },
            Some(project),
            crate::AuditOutcome::Ok,
        );
        if !approve {
            return Ok(state.view(project));
        }
        let mut from_agent = false;
        let (result_state, outcome, exchange, report) = match plan {
            Plan::Send { tab, agent } => {
                from_agent = agent;
                let position = self
                    .repeater_tabs(project)
                    .map_or(0, |t| i64::try_from(t.len()).unwrap_or(0));
                let tab = RepeaterTabView {
                    position,
                    title: format!("Kiro #{action_id}"),
                    ..tab
                };
                match self.send_tab(project, tab, false).await {
                    Ok(result) => match result.response {
                        Some(response) => {
                            let summary = format!(
                                "HTTP {} in {} ms, {} bytes",
                                response.status, result.duration_ms, response.body_size
                            );
                            let report = format!(
                                "[Aegis: the operator approved action #{action_id}. It was sent and recorded as exchange {}. {summary}. Response:\n{}]",
                                result.exchange_id,
                                clip(&response.text, MAX_BODY_CHARS)
                            );
                            (
                                AiActionState::Done,
                                summary,
                                Some(result.exchange_id),
                                report,
                            )
                        }
                        None => {
                            let reason = result.error.unwrap_or_else(|| "no response".to_owned());
                            let report = format!(
                                "[Aegis: action #{action_id} was sent (exchange {}) but no response came back: {reason}]",
                                result.exchange_id
                            );
                            (
                                AiActionState::Failed,
                                reason,
                                Some(result.exchange_id),
                                report,
                            )
                        }
                    },
                    Err(e) => {
                        let report = format!(
                            "[Aegis: action #{action_id} was approved but not sent: {}]",
                            e.message
                        );
                        (AiActionState::Failed, e.message, None, report)
                    }
                }
            }
            Plan::Rule { rule } => {
                let aegis = self.clone();
                let owned = project.clone();
                let added = crate::live::blocking(move || aegis.add_rule(&owned, &rule)).await;
                match added {
                    Ok(_) => {
                        self.scope_changed(project).await;
                        (
                            AiActionState::Done,
                            "Added to the scope".to_owned(),
                            None,
                            format!(
                                "[Aegis: the operator approved action #{action_id}; the rule is now in the scope.]"
                            ),
                        )
                    }
                    Err(e) => {
                        let report = format!(
                            "[Aegis: action #{action_id} was approved but the rule was refused: {}]",
                            e.message
                        );
                        (AiActionState::Failed, e.message, None, report)
                    }
                }
            }
        };
        let idle = state.with_chat(project, |chat| {
            if let Some(action) = chat
                .entries
                .iter_mut()
                .find_map(|e| e.action.as_mut().filter(|a| a.id == action_id))
            {
                action.state = result_state;
                action.outcome = Some(outcome.clone());
                action.exchange_id = exchange;
            }
            !chat.busy
        });
        // An outside agent reads its result with `agent_action_status`.
        if from_agent {
            return Ok(state.view(project));
        }
        if result_state == AiActionState::Done && idle {
            // Kiro reads the result at once, as an agent would.
            return self
                .converse(
                    project,
                    format!(
                        "{report}\nTell the operator briefly what this result shows and what to try next."
                    ),
                )
                .await;
        }
        state.with_chat(project, |chat| chat.notes.push(report));
        Ok(state.view(project))
    }
}

/// Agent answers must fit one IPC frame with room for JSON escaping.
const MAX_AGENT_CHARS: usize = 10_000;

impl Aegis {
    // ---- The agent channel (G-1) ------------------------------------------------
    //
    // Outside agents (Claude Code, Antigravity) reach these through `aegis-mcp`
    // and the agent socket. They see only the project the operator shared, with
    // secret header values masked, and can propose a request but never send
    // one: a proposal is a card in the Kiro panel that the operator decides.

    /// Shares one project with outside agents, or none.
    pub fn agent_share(&self, project: Option<ProjectId>) -> Result<Option<ProjectId>> {
        if let Some(id) = &project {
            self.db(id)?;
        }
        let state = self.ai()?;
        *state.shared.lock().unwrap_or_else(PoisonError::into_inner) = project.clone();
        self.audited(
            if project.is_some() {
                "agent_share"
            } else {
                "agent_unshare"
            },
            project.as_ref(),
            Ok(()),
        )?;
        Ok(project)
    }

    pub fn agent_shared(&self) -> Option<ProjectId> {
        self.ai().ok().and_then(|s| {
            s.shared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    /// The shared project's name, for the agent's status.
    pub(crate) fn agent_shared_name(&self) -> Option<String> {
        let id = self.agent_shared()?;
        self.inner().ok()?.store.project(&id).ok().map(|p| p.name)
    }

    fn agent_tools(&self, action: &str) -> Result<Tools> {
        let shared = self.agent_shared();
        let outcome = if shared.is_some() {
            crate::AuditOutcome::Ok
        } else {
            crate::AuditOutcome::Failed
        };
        self.audit(crate::AuditActor::Agent, action, shared.as_ref(), outcome);
        let project = shared.ok_or_else(|| {
            error(
                ErrorCode::NoSharedProject,
                "no project is shared with agents. In Aegis, open the project and choose \
                 Share with agents in the Kiro panel.",
            )
        })?;
        self.db(&project)?;
        Ok(Tools {
            aegis: self.clone(),
            project,
            mask: true,
        })
    }

    async fn agent_tool(&self, action: &str, tool: &str, arguments: Value) -> Result<String> {
        let tools = self.agent_tools(action)?;
        let text = tools.run_tool(tool, arguments).await?;
        Ok(clip(&tools.shown(&text), MAX_AGENT_CHARS))
    }

    pub async fn agent_project(&self) -> Result<String> {
        self.agent_tool("agent_project", "get_project", json!({}))
            .await
    }

    pub async fn agent_history(
        &self,
        text: Option<String>,
        host: Option<String>,
        method: Option<String>,
        status: Option<u16>,
        limit: Option<u32>,
    ) -> Result<String> {
        let arguments = json!({
            "text": text, "host": host, "method": method, "status": status,
            "limit": limit.map(|l| l.min(50)),
        });
        self.agent_tool("agent_history", "search_history", arguments)
            .await
    }

    pub async fn agent_exchange(&self, id: i64) -> Result<String> {
        self.agent_tool("agent_exchange", "get_exchange", json!({ "id": id }))
            .await
    }

    pub async fn agent_check_scope(&self, url: String) -> Result<String> {
        self.agent_tool("agent_check_scope", "check_scope", json!({ "url": url }))
            .await
    }

    /// Queues a request for the operator to approve. Returns the action's
    /// number for [`Aegis::agent_action_status`].
    pub async fn agent_propose(
        &self,
        target: String,
        request: String,
        why: Option<String>,
        http2: bool,
    ) -> Result<String> {
        let tools = self.agent_tools("agent_propose_request")?;
        let arguments = json!({ "target": target, "request": request, "http2": http2 });
        let tab = tools.tab_from(&arguments, "Agent: ")?;
        let url = format!(
            "{}://{}:{}",
            if tab.scheme == Scheme::Https {
                "https"
            } else {
                "http"
            },
            tab.host,
            tab.port
        );
        let verdict = self.check_scope(&tools.project, &url)?;
        if !verdict.allowed {
            return Err(error(
                ErrorCode::OutOfScope,
                format!(
                    "{url} is not in the shared project's scope: {}",
                    verdict.reason
                ),
            ));
        }
        let first = tab.request.lines().next().unwrap_or_default().to_owned();
        let note = format!(
            "An outside agent asks to send this request.{}",
            why.map(|w| format!(" Its reason: {}", clip(&w, 300)))
                .unwrap_or_default()
        );
        let reply = tools.propose(
            AiActionKind::SendRequest,
            format!("Agent request: {first}  →  {url}"),
            tab.request.clone(),
            note,
            Plan::Send { tab, agent: true },
        )?;
        let id = self.ai()?.with_chat(&tools.project, |chat| {
            chat.entries
                .iter()
                .rev()
                .find_map(|e| e.action.as_ref().map(|a| a.id))
        });
        Ok(match id {
            Some(id) => format!(
                "Action {id} is waiting for the operator in the Aegis window. Check it with \
                 aegis_action_status. Nothing has been sent."
            ),
            None => reply,
        })
    }

    pub fn agent_action_status(&self, action_id: u32) -> Result<String> {
        let tools = self.agent_tools("agent_action_status")?;
        let action = self
            .ai()?
            .with_chat(&tools.project, |chat| {
                chat.entries
                    .iter()
                    .find_map(|e| e.action.clone().filter(|a| a.id == action_id))
            })
            .ok_or_else(|| error(ErrorCode::NotFound, "there is no such action"))?;
        let state = match action.state {
            AiActionState::Pending => "waiting for the operator",
            AiActionState::Done => "approved and sent",
            AiActionState::Failed => "approved but it failed",
            AiActionState::Rejected => "rejected by the operator",
        };
        let mut out = format!("Action {action_id}: {state}.");
        if let Some(outcome) = action.outcome {
            let _ = write!(out, " {outcome}.");
        }
        if let Some(exchange) = action.exchange_id {
            let _ = write!(
                out,
                " Recorded as exchange {exchange}; read it with aegis_get_exchange."
            );
        }
        Ok(out)
    }
}

/// A random id for a model, from the system's random source.
fn uuid_like() -> String {
    let mut bytes = [0_u8; 8];
    if getrandom_fill(&mut bytes).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        bytes = u64::try_from(nanos % u128::from(u64::MAX))
            .unwrap_or_default()
            .to_le_bytes();
    }
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn getrandom_fill(bytes: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read as _;
    std::fs::File::open("/dev/urandom")?.read_exact(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_headers_are_masked_and_put_back() {
        let mut remembered = HashMap::new();
        let shown = mask_headers(
            "GET / HTTP/1.1\r\nHost: a.test\r\nCookie: sid=abc\r\nAuthorization: Bearer t\r\n\r\nbody: x",
            &mut remembered,
        );
        assert!(!shown.contains("sid=abc"));
        assert!(!shown.contains("Bearer t"));
        assert!(shown.contains("Cookie: [masked by Aegis]\r\n"));
        assert!(shown.contains("Host: a.test\r\n"));
        // A body line that merely contains a colon is left alone.
        assert!(shown.ends_with("body: x"));
        let restored = unmask_headers(
            "POST /x HTTP/1.1\r\nCookie: [masked by Aegis]\r\nX: y\r\n\r\n",
            &remembered,
        );
        assert_eq!(
            restored,
            "POST /x HTTP/1.1\r\nCookie: sid=abc\r\nX: y\r\n\r\n"
        );
    }

    #[test]
    fn local_means_this_machine_or_a_private_literal() {
        assert!(is_local(
            AiProviderKind::Ollama,
            "http://127.0.0.1:11434/v1"
        ));
        assert!(is_local(
            AiProviderKind::OpenaiCompatible,
            "http://localhost:1234/v1"
        ));
        assert!(is_local(
            AiProviderKind::OpenaiCompatible,
            "http://192.168.1.9:8000/v1"
        ));
        assert!(!is_local(
            AiProviderKind::OpenaiCompatible,
            "https://api.openai.com/v1"
        ));
        assert!(!is_local(
            AiProviderKind::OpenaiCompatible,
            "http://gpu.lan:8000/v1"
        ));
        assert!(!is_local(AiProviderKind::Anthropic, "http://127.0.0.1:1"));
    }

    #[test]
    fn requests_get_crlf_and_a_blank_line() {
        assert_eq!(
            normalise_request("GET / HTTP/1.1\nHost: a"),
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        assert_eq!(
            normalise_request("POST / HTTP/1.1\nHost: a\n\n{\"a\":1}"),
            "POST / HTTP/1.1\r\nHost: a\r\n\r\n{\"a\":1}"
        );
    }

    #[test]
    fn trimming_starts_at_an_operator_message() {
        let mut turns = Vec::new();
        for i in 0..40 {
            turns.push(Turn::User(format!("u{i}")));
            turns.push(Turn::ToolResult {
                call_id: "c".into(),
                name: "n".into(),
                content: "x".into(),
            });
        }
        let kept = trimmed(&turns);
        assert!(kept.len() <= MAX_TURNS);
        assert!(matches!(kept[0], Turn::User(_)));
    }

    #[test]
    fn digests_change_with_the_content() {
        let a = digest(AiActionKind::SendRequest, "t", "GET / HTTP/1.1");
        let b = digest(AiActionKind::SendRequest, "t", "GET /admin HTTP/1.1");
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
    }
}
