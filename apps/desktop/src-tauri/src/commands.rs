// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Project, scope, CA, proxy, Intercept, history, Repeater, browser and
//! Aelo commands. Each is a thin call into `aegis-core`, run off
//! the UI thread because it touches disk.
//!
//! These exist only on the UI interface: the agent socket protocol has no
//! message for any of them.

use aegis_core::Aegis;
use aegis_model::{
    AccessReport, AccessRoleView, ActiveRuns, ActiveScanProgress, ActiveScanReport, AegisError,
    AiFilledSecret, AiModelInput, AiSettings, BrowserKind, BrowserStatus, CaStatus, ChatContext,
    ChatView, CrawlProgress, CrawlReport, EnvironmentView, Environments, ErrorCode,
    ExchangeAnnotation, ExchangeView, HeldDecision, HeldDetail, HeldDirection, HeldItem,
    HistoryImportReport, HistoryPage, HistoryQuery, HistoryRow, ImportPreview, IntruderConfig,
    IntruderReport, MacroRunReport, MatchRule, MatchTestResult, OobInteractionView, OobPayloadView,
    OobPollReport, OobSettingsInput, OobSettingsView, OrganizerItem, OrganizerState, Project,
    ProjectDetail, ProjectId, ProjectSettings, ProxyStatus, RepeaterResult, RepeaterTabView,
    SandboxStep, ScanInsertionPoints, ScanIssue, ScanIssueType, ScanOccurrence, ScanOobState,
    ScanTier, ScopeRuleInput, ScopeVerdict, SequencerConfig, SequencerReport, SessionCookie,
    SessionMacro, SessionRule, SiteMap, TagCount, UpstreamCredentialChange, UpstreamProxy,
    UpstreamProxyInput, UpstreamRuleInput, UpstreamSettings, WsMessagePage, WsReplayMessage,
    WsReplayView,
};
use tauri::State;

use crate::file_dialog;

async fn run<T: Send + 'static>(
    aegis: State<'_, Aegis>,
    work: impl FnOnce(Aegis) -> Result<T, AegisError> + Send + 'static,
) -> Result<T, AegisError> {
    let command = command_of(std::any::type_name_of_val(&work));
    let aegis = aegis.inner().clone();
    tauri::async_runtime::spawn_blocking(move || work(aegis))
        .await
        .unwrap_or_else(|_| {
            Err(AegisError {
                code: ErrorCode::Internal,
                message: "the operation failed unexpectedly".to_owned(),
            })
        })
        .noted(command)
}

/// The command a closure is written in, from its type's name
/// (`…::commands::project_open::{{closure}}::{{closure}}`).
fn command_of(closure: &'static str) -> &'static str {
    closure
        .split("::")
        .take_while(|part| !part.starts_with('{'))
        .last()
        .unwrap_or("a command")
}

/// Writes a command that failed to the log: its name and the kind of error.
/// Never the message, which can quote a target, traffic or what was typed.
/// Arguments the page sent in the wrong shape are refused before a command
/// starts, so those are not seen here; the page reports them (`page_error`).
trait Noted {
    fn noted(self, command: &'static str) -> Self;
}

impl<T> Noted for Result<T, AegisError> {
    fn noted(self, command: &'static str) -> Self {
        if let Err(e) = &self
            && !repeats(command, e.code.as_str())
        {
            tracing::warn!(command, code = e.code.as_str(), "command failed");
        }
        self
    }
}

/// Whether this failure was noted less than half a minute ago: the page asks
/// for some things every second, and two that take turns must not fill the log
/// either. Both parts come from fixed lists, so the map stays small.
fn repeats(command: &'static str, code: &'static str) -> bool {
    use std::{collections::BTreeMap, time::Instant};
    static NOTED: std::sync::Mutex<BTreeMap<(&str, &str), Instant>> =
        std::sync::Mutex::new(BTreeMap::new());
    let mut noted = NOTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if noted
        .get(&(command, code))
        .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(30))
    {
        return true;
    }
    noted.insert((command, code), Instant::now());
    false
}

/// Every command there is, from the list `build.rs` declares to Tauri.
fn declared() -> impl Iterator<Item = &'static str> {
    env!("AEGIS_COMMANDS").split(' ')
}

/// Why the page could not call a command. A fixed set: whatever else the page
/// hands over is "other", so the error's own text cannot get through.
const PAGE_ERROR_KINDS: [&str; 4] = ["bad_arguments", "not_allowed", "unknown_command", "other"];

/// Writes to the log that the page could not call a command: a declared
/// command's name and a kind, both from the lists above. Anything else the page
/// sends is not repeated, since it could be anything.
#[tauri::command]
pub(crate) fn page_error(command: &str, kind: &str) {
    let command = declared()
        .find(|known| *known == command)
        .unwrap_or("not a command");
    let code = PAGE_ERROR_KINDS
        .into_iter()
        .find(|known| *known == kind)
        .unwrap_or("other");
    if !repeats(command, code) {
        tracing::warn!(command, code, "command not started");
    }
}

#[tauri::command]
pub(crate) async fn project_list(aegis: State<'_, Aegis>) -> Result<Vec<Project>, AegisError> {
    run(aegis, |a| a.projects()).await
}

#[tauri::command]
pub(crate) async fn project_last_opened(
    aegis: State<'_, Aegis>,
) -> Result<Option<ProjectId>, AegisError> {
    run(aegis, |a| a.last_opened()).await
}

#[tauri::command]
pub(crate) async fn project_create(
    aegis: State<'_, Aegis>,
    name: String,
) -> Result<Project, AegisError> {
    run(aegis, move |a| a.create_project(&name)).await
}

#[tauri::command]
pub(crate) async fn project_open(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ProjectDetail, AegisError> {
    run(aegis, move |a| a.open_project(&id)).await
}

#[tauri::command]
pub(crate) async fn project_rename(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    name: String,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.rename_project(&id, &name)).await
}

#[tauri::command]
pub(crate) async fn project_set_archived(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    archived: bool,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.set_archived(&id, archived)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn project_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    confirm_name: String,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.delete_project(&id, &confirm_name)).await
}

#[tauri::command]
pub(crate) async fn project_set_settings(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    settings: ProjectSettings,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.set_settings(&id, settings)).await
}

#[tauri::command]
pub(crate) async fn project_verify(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.verify_project(&id)).await
}

#[tauri::command]
pub(crate) async fn scope_add_rule(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    rule: ScopeRuleInput,
) -> Result<ProjectDetail, AegisError> {
    let changed = id.clone();
    let detail = run(aegis.clone(), move |a| a.add_rule(&id, &rule)).await?;
    // Tunnels to hosts the new scope includes close, so they are intercepted.
    aegis.scope_changed(&changed).await;
    Ok(detail)
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scope_remove_rule(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    rule_id: i64,
) -> Result<ProjectDetail, AegisError> {
    let changed = id.clone();
    let detail = run(aegis.clone(), move |a| a.remove_rule(&id, rule_id)).await?;
    aegis.scope_changed(&changed).await;
    Ok(detail)
}

#[tauri::command]
pub(crate) async fn scope_check(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    url: String,
) -> Result<ScopeVerdict, AegisError> {
    run(aegis, move |a| a.check_scope(&id, &url)).await
}

// ---- M1: CA, proxy, Intercept, history, Repeater, browsers -----------------
//
// Engine calls that wait on the network or the keyring are async; the rest
// touch disk and run off the UI thread through `run`.

#[tauri::command]
pub(crate) async fn ca_status(aegis: State<'_, Aegis>) -> Result<CaStatus, AegisError> {
    run(aegis, |a| a.ca_status()).await
}

#[tauri::command]
pub(crate) async fn ca_create(
    aegis: State<'_, Aegis>,
    passphrase: Option<String>,
) -> Result<CaStatus, AegisError> {
    aegis.ca_create(passphrase).await.noted("ca_create")
}

#[tauri::command]
pub(crate) async fn ca_unlock(
    aegis: State<'_, Aegis>,
    passphrase: Option<String>,
) -> Result<CaStatus, AegisError> {
    aegis.ca_unlock(passphrase).await.noted("ca_unlock")
}

#[tauri::command]
pub(crate) async fn ca_lock(aegis: State<'_, Aegis>) -> Result<CaStatus, AegisError> {
    run(aegis, |a| a.ca_lock()).await
}

#[tauri::command]
pub(crate) async fn ca_delete(aegis: State<'_, Aegis>) -> Result<CaStatus, AegisError> {
    aegis.ca_delete().await.noted("ca_delete")
}

#[tauri::command]
pub(crate) async fn proxy_status(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ProxyStatus, AegisError> {
    run(aegis, move |a| a.proxy_status(&id)).await
}

#[tauri::command]
pub(crate) async fn proxy_start(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    port: u16,
) -> Result<ProxyStatus, AegisError> {
    aegis.proxy_start(&id, port).await.noted("proxy_start")
}

#[tauri::command]
pub(crate) async fn proxy_stop(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ProxyStatus, AegisError> {
    aegis.proxy_stop(&id).await.noted("proxy_stop")
}

#[tauri::command]
pub(crate) async fn intercept_set(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    requests: bool,
    responses: bool,
) -> Result<ProxyStatus, AegisError> {
    run(aegis, move |a| a.intercept_set(&id, requests, responses)).await
}

/// Holds WebSocket messages, both directions, or stops.
#[tauri::command]
pub(crate) async fn intercept_set_websockets(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    on: bool,
) -> Result<ProxyStatus, AegisError> {
    run(aegis, move |a| a.intercept_set_websockets(&id, on)).await
}

#[tauri::command]
pub(crate) async fn intercept_list(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<HeldItem>, AegisError> {
    run(aegis, move |a| a.intercept_list(&id)).await
}

#[tauri::command]
pub(crate) async fn intercept_get(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    held: u64,
) -> Result<HeldDetail, AegisError> {
    run(aegis, move |a| a.intercept_get(&id, held)).await
}

#[tauri::command]
pub(crate) async fn intercept_decide(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    held: u64,
    held_at: i64,
    decision: HeldDecision,
) -> Result<(), AegisError> {
    run(aegis, move |a| {
        a.intercept_decide(&id, held, held_at, decision)
    })
    .await
}

#[tauri::command]
pub(crate) async fn history_query(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    query: HistoryQuery,
    cursor: Option<String>,
    limit: u32,
) -> Result<HistoryPage, AegisError> {
    run(aegis, move |a| a.history(&id, query, cursor, limit)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn history_exchange(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_id: i64,
) -> Result<ExchangeView, AegisError> {
    run(aegis, move |a| a.exchange(&id, exchange_id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn history_annotate(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_id: i64,
    annotation: ExchangeAnnotation,
) -> Result<HistoryRow, AegisError> {
    run(aegis, move |a| a.annotate(&id, exchange_id, annotation)).await
}

#[tauri::command]
pub(crate) async fn history_tags(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<TagCount>, AegisError> {
    run(aegis, move |a| a.history_tags(&id)).await
}

#[tauri::command]
pub(crate) async fn site_map(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<SiteMap, AegisError> {
    run(aegis, move |a| a.site_map(&id)).await
}

#[tauri::command]
pub(crate) async fn match_rules(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<MatchRule>, AegisError> {
    run(aegis, move |a| a.match_rules(&id)).await
}

#[tauri::command]
pub(crate) async fn match_rules_set(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    rules: Vec<MatchRule>,
) -> Result<Vec<MatchRule>, AegisError> {
    run(aegis, move |a| a.match_rules_set(&id, rules)).await
}

#[tauri::command]
pub(crate) async fn match_rules_test(
    aegis: State<'_, Aegis>,
    rules: Vec<MatchRule>,
    direction: HeldDirection,
    sample: String,
) -> Result<MatchTestResult, AegisError> {
    run(aegis, move |a| {
        a.match_rules_test(&rules, direction, &sample)
    })
    .await
}

#[tauri::command]
pub(crate) async fn env_list(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Environments, AegisError> {
    run(aegis, move |a| a.environments(&id)).await
}

#[tauri::command]
pub(crate) async fn env_save(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    environment: EnvironmentView,
) -> Result<Environments, AegisError> {
    run(aegis, move |a| a.environment_save(&id, environment)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn env_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    environment_id: i64,
) -> Result<Environments, AegisError> {
    run(aegis, move |a| a.environment_delete(&id, environment_id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn env_set_active(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    environment_id: Option<i64>,
) -> Result<Environments, AegisError> {
    run(aegis, move |a| {
        a.environment_set_active(&id, environment_id)
    })
    .await
}

/// Reads an OpenAPI, Swagger or Postman description. Sends and saves nothing.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn import_parse(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    text: String,
    base_url: Option<String>,
) -> Result<ImportPreview, AegisError> {
    run(aegis, move |a| {
        a.import_parse(&id, &text, base_url.as_deref())
    })
    .await
}

#[tauri::command]
pub(crate) async fn access_roles(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<AccessRoleView>, AegisError> {
    run(aegis, move |a| a.access_roles(&id)).await
}

#[tauri::command]
pub(crate) async fn access_role_save(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    role: AccessRoleView,
) -> Result<Vec<AccessRoleView>, AegisError> {
    run(aegis, move |a| a.access_role_save(&id, role)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn access_role_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    role_id: i64,
) -> Result<Vec<AccessRoleView>, AegisError> {
    run(aegis, move |a| a.access_role_delete(&id, role_id)).await
}

/// Replays history requests as each role; each send passes the scope gate.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn access_run(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_ids: Vec<i64>,
    role_ids: Vec<i64>,
) -> Result<AccessReport, AegisError> {
    aegis
        .access_run(&id, &exchange_ids, &role_ids)
        .await
        .noted("access_run")
}

#[tauri::command]
pub(crate) async fn repeater_tabs(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<RepeaterTabView>, AegisError> {
    run(aegis, move |a| a.repeater_tabs(&id)).await
}

#[tauri::command]
pub(crate) async fn repeater_save(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    tab: RepeaterTabView,
) -> Result<RepeaterTabView, AegisError> {
    run(aegis, move |a| a.repeater_save(&id, tab)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn repeater_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    tab_id: i64,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.repeater_delete(&id, tab_id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn repeater_from_exchange(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_id: i64,
) -> Result<RepeaterTabView, AegisError> {
    run(aegis, move |a| a.repeater_from_exchange(&id, exchange_id)).await
}

#[tauri::command]
pub(crate) async fn repeater_send(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    tab: RepeaterTabView,
) -> Result<RepeaterResult, AegisError> {
    aegis.repeater_send(&id, tab).await.noted("repeater_send")
}

/// Follows the redirect a Repeater response asks for: one hop, checked
/// against the scope and paced when it is sent.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn repeater_follow(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_id: i64,
) -> Result<aegis_model::RepeaterFollowed, AegisError> {
    aegis
        .repeater_follow(&id, exchange_id)
        .await
        .noted("repeater_follow")
}

#[tauri::command]
pub(crate) async fn repeater_settings(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<aegis_model::RepeaterSettings, AegisError> {
    run(aegis, move |a| a.repeater_settings(&id)).await
}

#[tauri::command]
pub(crate) async fn repeater_settings_set(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    settings: aegis_model::RepeaterSettings,
) -> Result<aegis_model::RepeaterSettings, AegisError> {
    run(aegis, move |a| a.set_repeater_settings(&id, settings)).await
}

#[tauri::command]
pub(crate) async fn browser_status(
    aegis: State<'_, Aegis>,
) -> Result<Vec<BrowserStatus>, AegisError> {
    run(aegis, |a| a.browser_status()).await
}

#[tauri::command]
pub(crate) async fn browser_open(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    kind: BrowserKind,
    url: Option<String>,
) -> Result<Vec<BrowserStatus>, AegisError> {
    aegis
        .browser_open(&id, kind, url)
        .await
        .noted("browser_open")
}

#[tauri::command]
pub(crate) async fn browser_remove_trust(
    aegis: State<'_, Aegis>,
) -> Result<Vec<BrowserStatus>, AegisError> {
    aegis
        .browser_remove_trust()
        .await
        .noted("browser_remove_trust")
}

// ---- Aelo ------------------------------------------------------------------

#[tauri::command]
pub(crate) async fn ai_settings_get(aegis: State<'_, Aegis>) -> Result<AiSettings, AegisError> {
    run(aegis, |a| a.ai_settings()).await
}

#[tauri::command]
pub(crate) async fn ai_model_save(
    aegis: State<'_, Aegis>,
    model: AiModelInput,
) -> Result<AiSettings, AegisError> {
    aegis.ai_model_save(model).await.noted("ai_model_save")
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn ai_model_delete(
    aegis: State<'_, Aegis>,
    model_id: String,
) -> Result<AiSettings, AegisError> {
    aegis
        .ai_model_delete(&model_id)
        .await
        .noted("ai_model_delete")
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn ai_set_active(
    aegis: State<'_, Aegis>,
    model_id: String,
) -> Result<AiSettings, AegisError> {
    run(aegis, move |a| a.ai_set_active(&model_id)).await
}

#[tauri::command]
pub(crate) async fn ai_models_discover(
    aegis: State<'_, Aegis>,
    model: AiModelInput,
) -> Result<Vec<String>, AegisError> {
    aegis
        .ai_models_discover(model)
        .await
        .noted("ai_models_discover")
}

#[tauri::command]
pub(crate) async fn ai_set_cloud_allowed(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    allowed: bool,
) -> Result<ChatView, AegisError> {
    run(aegis, move |a| a.ai_set_cloud_allowed(&id, allowed)).await
}

#[tauri::command]
pub(crate) async fn ai_chat_get(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ChatView, AegisError> {
    run(aegis, move |a| a.ai_chat(&id)).await
}

#[tauri::command]
pub(crate) async fn ai_chat_send(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    text: String,
    context: Option<ChatContext>,
) -> Result<ChatView, AegisError> {
    aegis
        .ai_chat_send(&id, text, context)
        .await
        .noted("ai_chat_send")
}

#[tauri::command]
pub(crate) async fn ai_chat_clear(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ChatView, AegisError> {
    run(aegis, move |a| a.ai_chat_clear(&id)).await
}

/// The hidden values a Repeater send of `tab` would fill in, by reference,
/// field and origin, never by value.
#[tauri::command]
pub(crate) async fn ai_references_describe(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    tab: RepeaterTabView,
) -> Result<Vec<AiFilledSecret>, AegisError> {
    run(aegis, move |a| a.ai_references_describe(&id, &tab)).await
}

/// Asks the project's hosted agent to stop its current turn.
#[tauri::command]
pub(crate) async fn ai_chat_cancel(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ChatView, AegisError> {
    aegis.ai_chat_cancel(&id).await.noted("ai_chat_cancel")
}

/// Checks that the sandbox for the operator's own agents works here.
#[tauri::command]
pub(crate) async fn ai_agent_sandbox_check(
    aegis: State<'_, Aegis>,
) -> Result<Vec<SandboxStep>, AegisError> {
    aegis
        .ai_agent_sandbox_check()
        .await
        .noted("ai_agent_sandbox_check")
}

/// Ends the project's hosted agent and its sandbox.
#[tauri::command]
pub(crate) async fn ai_agent_stop(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ChatView, AegisError> {
    run(aegis, move |a| a.ai_agent_stop(&id)).await
}

/// Waits for the chat to change after `revision` (about 25 seconds at most)
/// and returns it. The window keeps one open, so approval cards appear as
/// they are proposed, with no polling.
#[tauri::command]
pub(crate) async fn ai_chat_watch(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    revision: u32,
) -> Result<ChatView, AegisError> {
    aegis
        .ai_chat_watch(&id, revision)
        .await
        .noted("ai_chat_watch")
}

/// One exchange exactly as Aelo and outside agents are shown it.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn ai_preview_exchange(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_id: i64,
) -> Result<String, AegisError> {
    run(aegis, move |a| a.ai_preview_exchange(&id, exchange_id)).await
}

/// The operator's decision on one of Aelo's action cards. Approval must name
/// the digest of the content the card showed.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn ai_action_decide(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    action_id: u32,
    digest: String,
    approve: bool,
) -> Result<ChatView, AegisError> {
    aegis
        .ai_action_decide(&id, action_id, &digest, approve)
        .await
        .noted("ai_action_decide")
}

/// Shares one project with outside agents (Claude Code, Antigravity), or none.
#[tauri::command]
pub(crate) async fn agent_share(
    aegis: State<'_, Aegis>,
    id: Option<ProjectId>,
) -> Result<Option<ProjectId>, AegisError> {
    run(aegis, move |a| a.agent_share(id)).await
}

#[tauri::command]
pub(crate) async fn agent_shared(aegis: State<'_, Aegis>) -> Result<Option<ProjectId>, AegisError> {
    run(aegis, |a| Ok(a.agent_shared())).await
}

/// Counts an Intruder attack's requests and checks its grep, sending nothing.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn intruder_preview(
    aegis: State<'_, Aegis>,
    cfg: IntruderConfig,
) -> Result<IntruderReport, AegisError> {
    run(aegis, move |a| a.intruder_preview(&cfg)).await
}

/// Runs an Intruder attack; every request passes the scope gate and is
/// recorded as Intruder.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn intruder_run(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    cfg: IntruderConfig,
) -> Result<IntruderReport, AegisError> {
    aegis.intruder_run(&id, cfg).await.noted("intruder_run")
}

/// Cancels this project's running Intruder attack.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn intruder_cancel(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<(), AegisError> {
    run(aegis, move |a| {
        a.intruder_cancel(&id);
        Ok(())
    })
    .await
}

/// Reads exchanges from history and records the issues their responses reveal.
/// Sends nothing. With no ids, scans all of history.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_passive(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_ids: Option<Vec<i64>>,
) -> Result<Vec<ScanIssue>, AegisError> {
    aegis
        .scan_passive(&id, exchange_ids)
        .await
        .noted("scan_passive")
}

/// Every scan finding the project holds, worst first.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_findings(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<ScanIssue>, AegisError> {
    aegis.scan_findings(&id).await.noted("scan_findings")
}

/// Every kept sighting of one scan issue, strongest first.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_occurrences(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    issue_id: i64,
) -> Result<Vec<ScanOccurrence>, AegisError> {
    aegis
        .scan_occurrences(&id, issue_id)
        .await
        .noted("scan_occurrences")
}

/// Removes every scan finding.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_clear(aegis: State<'_, Aegis>, id: ProjectId) -> Result<(), AegisError> {
    aegis.scan_clear(&id).await.noted("scan_clear")
}

/// Probes the chosen recorded requests at their own method (or recent GET
/// history with no ids): sends crafted values through the scope gate as
/// Scanner, reads the answers, and records a finding when a probe lands.
/// `points` chooses where payloads go (parameters, JSON and XML values when
/// absent); `tier` chooses how many payloads each point gets (normal when
/// absent). Returns what was sent, what failed and why, and every finding.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_active(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_ids: Option<Vec<i64>>,
    points: Option<ScanInsertionPoints>,
    tier: Option<ScanTier>,
) -> Result<ActiveScanReport, AegisError> {
    aegis
        .scan_active(&id, exchange_ids, points, tier)
        .await
        .noted("scan_active")
}

/// Cancels this project's running active scan. What was sent stays in history.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_cancel(aegis: State<'_, Aegis>, id: ProjectId) -> Result<(), AegisError> {
    aegis.scan_cancel(&id);
    Ok(())
}

/// Pauses (true) or resumes (false) this project's running active scan.
/// Returns whether a scan was running.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_pause(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    paused: bool,
) -> Result<bool, AegisError> {
    Ok(aegis.scan_pause(&id, paused))
}

/// What each kind of scanner finding is: background, usual fix and CWE.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_issue_types(
    aegis: State<'_, Aegis>,
) -> Result<Vec<ScanIssueType>, AegisError> {
    Ok(aegis.scan_issue_types())
}

/// Whether an active scan started now would place Collaborator payloads.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_oob_state(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ScanOobState, AegisError> {
    Ok(aegis.scan_oob_state(&id))
}

/// How far this project's running active scan has got, or `None` when none
/// is running. The window asks while a scan runs; the engine sends nothing
/// on its own.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_progress(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Option<ActiveScanProgress>, AegisError> {
    Ok(aegis.scan_progress(&id))
}

/// Which of the project's tools have a run that has not ended, so a window
/// that opens a tool again can offer Stop.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn active_runs(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ActiveRuns, AegisError> {
    Ok(aegis.active_runs(&id))
}

/// Marks an issue as fixed, on the tester's word. A later scan that finds it
/// again opens it. `scan_issue_dismiss` with dismissed false takes it back.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_issue_mark_fixed(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    issue_id: i64,
) -> Result<(), AegisError> {
    aegis
        .scan_issue_mark_fixed(&id, issue_id)
        .await
        .noted("scan_issue_mark_fixed")
}

/// Dismisses an issue (dismissed true) or reopens it; reopening also clears
/// "marked as fixed" and "not found in last scan". The issue and its
/// occurrences stay.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_issue_dismiss(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    issue_id: i64,
    dismissed: bool,
) -> Result<(), AegisError> {
    aegis
        .scan_issue_dismiss(&id, issue_id, dismissed)
        .await
        .noted("scan_issue_dismiss")
}

/// Sends the request many times, takes a token from each response, and
/// measures how much the tokens vary.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn sequencer_run(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    config: SequencerConfig,
) -> Result<SequencerReport, AegisError> {
    aegis
        .sequencer_run(&id, config)
        .await
        .noted("sequencer_run")
}

/// Cancels this project's running Sequencer collection.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn sequencer_cancel(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<(), AegisError> {
    aegis.sequencer_cancel(&id);
    Ok(())
}

/// Crawls from the given seeds (or the in-scope site map when none), follows
/// same-origin links, records every page and reports what the passive checks
/// found.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn crawl_run(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    seeds: Vec<String>,
    max_pages: u32,
    max_depth: u32,
) -> Result<CrawlReport, AegisError> {
    aegis
        .crawl_run(&id, seeds, max_pages, max_depth)
        .await
        .noted("crawl_run")
}

/// How far this project's running crawl has got, or `None` when none is
/// running. The window asks while a crawl runs.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn crawl_progress(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Option<CrawlProgress>, AegisError> {
    Ok(aegis.crawl_progress(&id))
}

/// Cancels this project's running crawl. What was fetched stays in history.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn crawl_cancel(aegis: State<'_, Aegis>, id: ProjectId) -> Result<(), AegisError> {
    aegis.crawl_cancel(&id);
    Ok(())
}

/// Saves an exchange to the Organizer worklist.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn organizer_add(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_id: i64,
    title: Option<String>,
) -> Result<OrganizerItem, AegisError> {
    aegis
        .organizer_add(&id, exchange_id, title)
        .await
        .noted("organizer_add")
}

/// Every Organizer item for the project, newest first.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn organizer_items(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<OrganizerItem>, AegisError> {
    aegis.organizer_items(&id).await.noted("organizer_items")
}

/// Changes an Organizer item's title, note or state.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn organizer_edit(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    item_id: i64,
    title: Option<String>,
    note: Option<String>,
    state: Option<OrganizerState>,
) -> Result<OrganizerItem, AegisError> {
    aegis
        .organizer_edit(&id, item_id, title, note, state)
        .await
        .noted("organizer_edit")
}

/// Removes an item from the Organizer.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn organizer_remove(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    item_id: i64,
) -> Result<(), AegisError> {
    aegis
        .organizer_remove(&id, item_id)
        .await
        .noted("organizer_remove")
}

/// Records a HAR or Burp saved-items file in history as imported traffic.
/// `format` is `"har"`, `"burp-xml"` or absent to detect it. Nothing is sent.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn history_import(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    format: Option<String>,
    text: String,
) -> Result<HistoryImportReport, AegisError> {
    aegis
        .history_import(&id, format, text)
        .await
        .noted("history_import")
}

/// Writes the given exchanges, or the whole history, as HAR (`"har"`) or
/// Burp saved-items XML (`"burp-xml"`).
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn history_export(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_ids: Option<Vec<i64>>,
    format: String,
) -> Result<String, AegisError> {
    aegis
        .history_export(&id, exchange_ids, format)
        .await
        .noted("history_export")
}

/// The WebSocket messages recorded on the connection an exchange upgraded
/// to, oldest first, after the message id `after`.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn ws_messages(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_id: i64,
    after: Option<i64>,
    limit: u32,
) -> Result<WsMessagePage, AegisError> {
    aegis
        .ws_messages(&id, exchange_id, after, limit)
        .await
        .noted("ws_messages")
}

/// The project's out-of-band (Collaborator) client settings.
#[tauri::command]
pub(crate) async fn oob_settings(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<OobSettingsView, AegisError> {
    aegis.oob_settings(&id).await.noted("oob_settings")
}

/// Saves the out-of-band client settings; the secret goes to the keyring.
#[tauri::command]
pub(crate) async fn oob_settings_set(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    settings: OobSettingsInput,
) -> Result<OobSettingsView, AegisError> {
    aegis
        .oob_settings_set(&id, settings)
        .await
        .noted("oob_settings_set")
}

/// A project's upstream proxies and rules (ADR-0044). No password is returned.
#[tauri::command]
pub(crate) async fn upstream_settings(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<UpstreamSettings, AegisError> {
    run(aegis, move |a| a.upstream_settings(&id)).await
}

/// Adds or changes an upstream proxy; a password goes to the keyring only.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn upstream_proxy_save(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    proxy_id: Option<i64>,
    proxy: UpstreamProxyInput,
    credentials: UpstreamCredentialChange,
) -> Result<UpstreamProxy, AegisError> {
    aegis
        .save_upstream_proxy(&id, proxy_id, proxy, credentials)
        .await
        .noted("upstream_proxy_save")
}

/// Deletes an upstream proxy and its keyring entry.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn upstream_proxy_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    proxy_id: i64,
) -> Result<(), AegisError> {
    aegis
        .delete_upstream_proxy(&id, proxy_id)
        .await
        .noted("upstream_proxy_delete")
}

/// Replaces a project's upstream rules, in the order they are tried.
#[tauri::command]
pub(crate) async fn upstream_rules_set(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    rules: Vec<UpstreamRuleInput>,
) -> Result<Vec<UpstreamRuleInput>, AegisError> {
    run(aegis, move |a| a.set_upstream_rules(&id, rules)).await
}

/// Hands out a new payload host.
#[tauri::command]
pub(crate) async fn oob_payload_new(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    note: Option<String>,
) -> Result<OobPayloadView, AegisError> {
    aegis
        .oob_payload_new(&id, note)
        .await
        .noted("oob_payload_new")
}

/// Pulls new callbacks from the callback server once.
#[tauri::command]
pub(crate) async fn oob_poll(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<OobPollReport, AegisError> {
    aegis.oob_poll(&id).await.noted("oob_poll")
}

/// Stored callbacks, newest first.
#[tauri::command]
pub(crate) async fn oob_interactions(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    before: Option<i64>,
    limit: u32,
) -> Result<Vec<OobInteractionView>, AegisError> {
    aegis
        .oob_interactions(&id, before, limit)
        .await
        .noted("oob_interactions")
}

/// Removes every callback the project keeps; returns how many there were.
#[tauri::command]
pub(crate) async fn oob_clear(aegis: State<'_, Aegis>, id: ProjectId) -> Result<u64, AegisError> {
    aegis.oob_clear(&id).await.noted("oob_clear")
}

/// Opens a WebSocket replay with a recorded exchange's handshake.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn ws_replay_open(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_id: i64,
) -> Result<WsReplayView, AegisError> {
    aegis
        .ws_replay_open(&id, exchange_id)
        .await
        .noted("ws_replay_open")
}

/// Sends one message on an open WebSocket replay.
#[tauri::command]
pub(crate) async fn ws_replay_send(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    replay: u64,
    message: WsReplayMessage,
) -> Result<WsReplayView, AegisError> {
    aegis
        .ws_replay_send(&id, replay, message)
        .await
        .noted("ws_replay_send")
}

/// Where an open WebSocket replay stands.
#[tauri::command]
pub(crate) async fn ws_replay_status(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    replay: u64,
) -> Result<WsReplayView, AegisError> {
    aegis
        .ws_replay_status(&id, replay)
        .noted("ws_replay_status")
}

/// Closes a WebSocket replay.
#[tauri::command]
pub(crate) async fn ws_replay_close(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    replay: u64,
) -> Result<WsReplayView, AegisError> {
    aegis
        .ws_replay_close(&id, replay)
        .await
        .noted("ws_replay_close")
}

/// Builds a scan report (the findings and a host summary) as HTML or XML text,
/// or the findings alone as Burp issues XML (`"burp-issues"`).
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_report(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    project: String,
    format: String,
    include_dismissed: Option<bool>,
) -> Result<String, AegisError> {
    aegis
        .scan_report(&id, project, format, include_dismissed.unwrap_or(false))
        .await
        .noted("scan_report")
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_cookies(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<SessionCookie>, AegisError> {
    run(aegis, move |a| a.session_cookies(&id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_cookie_save(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    cookie: SessionCookie,
) -> Result<Vec<SessionCookie>, AegisError> {
    run(aegis, move |a| a.session_cookie_save(&id, cookie)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_cookie_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    cookie_id: i64,
) -> Result<Vec<SessionCookie>, AegisError> {
    run(aegis, move |a| a.session_cookie_delete(&id, cookie_id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_cookies_clear(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.session_cookies_clear(&id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_macros(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<SessionMacro>, AegisError> {
    run(aegis, move |a| a.session_macros(&id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_macro_save(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    item: SessionMacro,
) -> Result<Vec<SessionMacro>, AegisError> {
    run(aegis, move |a| a.session_macro_save(&id, item)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_macro_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    macro_id: i64,
) -> Result<Vec<SessionMacro>, AegisError> {
    run(aegis, move |a| a.session_macro_delete(&id, macro_id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_macro_run(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    macro_id: i64,
) -> Result<MacroRunReport, AegisError> {
    aegis
        .session_macro_run(&id, macro_id)
        .await
        .noted("session_macro_run")
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_macro_cancel(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<(), AegisError> {
    aegis.session_macro_cancel(&id);
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_rules(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<SessionRule>, AegisError> {
    run(aegis, move |a| a.session_rules(&id)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_rule_save(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    rule: SessionRule,
) -> Result<Vec<SessionRule>, AegisError> {
    run(aegis, move |a| a.session_rule_save(&id, rule)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn session_rule_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    rule_id: i64,
) -> Result<Vec<SessionRule>, AegisError> {
    run(aegis, move |a| a.session_rule_delete(&id, rule_id)).await
}

// ---- Saving exports to a file the operator picks --------------------------

fn save_error(code: ErrorCode, message: impl Into<String>) -> AegisError {
    file_dialog::error(code, message)
}

async fn ask_save_path(
    app: &tauri::AppHandle,
    file_name: String,
    filter: file_dialog::Filter,
) -> Result<Option<std::path::PathBuf>, AegisError> {
    file_dialog::ask(
        app,
        file_dialog::Ask::Save {
            title: "Save export",
            file_name,
        },
        filter,
    )
    .await
}

/// Writes an export, readable by its owner only: exports hold captured
/// traffic, which can carry credentials.
async fn write_export(
    path: std::path::PathBuf,
    what: &'static str,
    text: String,
) -> Result<String, AegisError> {
    let bytes = text.len();
    tauri::async_runtime::spawn_blocking(move || {
        file_dialog::write_private(&path, text.as_bytes())?;
        tracing::info!(export = what, bytes, "export saved");
        Ok(path.display().to_string())
    })
    .await
    .map_err(|_| {
        save_error(
            ErrorCode::Internal,
            "Saving the export stopped unexpectedly. The log has the details.",
        )
    })?
}

fn file_slug(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if slug.is_empty() {
        "project".to_owned()
    } else {
        slug
    }
}

/// Builds a scan report and saves it where the operator chooses. Returns the
/// path written, or `None` when the operator cancelled.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_report_save(
    app: tauri::AppHandle,
    aegis: State<'_, Aegis>,
    id: ProjectId,
    project: String,
    format: String,
    include_dismissed: Option<bool>,
) -> Result<Option<String>, AegisError> {
    let slug = file_slug(&project);
    let (file_name, filter): (String, (&'static str, &'static [&'static str])) =
        match format.as_str() {
            "html" => (
                format!("aegis-report-{slug}.html"),
                ("HTML report", &["html"]),
            ),
            "xml" => (format!("aegis-report-{slug}.xml"), ("XML report", &["xml"])),
            "burp-issues" => (
                format!("aegis-burp-issues-{slug}.xml"),
                ("Burp issues XML", &["xml"]),
            ),
            other => {
                return Err(save_error(
                    ErrorCode::InvalidInput,
                    format!("unknown report format: {other}"),
                ));
            }
        };
    let Some(path) = ask_save_path(&app, file_name, filter).await? else {
        return Ok(None);
    };
    let text = aegis
        .scan_report(&id, project, format, include_dismissed.unwrap_or(false))
        .await
        .inspect_err(|e| {
            tracing::error!(code = e.code.as_str(), "scan report could not be built");
        })?;
    write_export(path, "scan report", text).await.map(Some)
}

/// Writes exchanges (or the whole history) as HAR or Burp XML to a file the
/// operator chooses. Returns the path written, or `None` when cancelled.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn history_export_save(
    app: tauri::AppHandle,
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_ids: Option<Vec<i64>>,
    format: String,
) -> Result<Option<String>, AegisError> {
    let count = exchange_ids.as_ref().map_or(0, Vec::len);
    let (file_name, filter): (String, (&'static str, &'static [&'static str])) =
        match format.as_str() {
            "har" => (
                format!("aegis-traffic-{count}.har"),
                ("HAR", &["har", "json"]),
            ),
            "burp-xml" => (format!("aegis-traffic-{count}.xml"), ("Burp XML", &["xml"])),
            other => {
                return Err(save_error(
                    ErrorCode::InvalidInput,
                    format!("unknown export format: {other}"),
                ));
            }
        };
    let Some(path) = ask_save_path(&app, file_name, filter).await? else {
        return Ok(None);
    };
    let text = aegis
        .history_export(&id, exchange_ids, format)
        .await
        .inspect_err(|e| {
            tracing::error!(code = e.code.as_str(), "traffic export could not be built")
        })?;
    write_export(path, "traffic", text).await.map(Some)
}

async fn ask_open_path(
    app: &tauri::AppHandle,
    title: &'static str,
    filter: file_dialog::Filter,
) -> Result<Option<std::path::PathBuf>, AegisError> {
    file_dialog::ask(app, file_dialog::Ask::Open { title }, filter).await
}

/// The largest traffic file read, the same as the engine's import limit.
const MAX_TRAFFIC_FILE: u64 = 256 * 1024 * 1024;

/// Asks for a HAR or Burp saved-items file, reads it and records it in
/// history as imported traffic. `None` when the operator cancelled. Nothing
/// is sent. The page never sees the path or the file's bytes.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn history_import_pick(
    app: tauri::AppHandle,
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Option<HistoryImportReport>, AegisError> {
    let Some(path) = ask_open_path(
        &app,
        "Import traffic",
        ("HAR or Burp XML", &["har", "json", "xml"]),
    )
    .await?
    else {
        return Ok(None);
    };
    let read_path = path.clone();
    let bytes = tauri::async_runtime::spawn_blocking(move || {
        file_dialog::read_limited(&read_path, MAX_TRAFFIC_FILE)
    })
    .await
    .map_err(|_| {
        save_error(
            ErrorCode::Internal,
            "Reading the file stopped unexpectedly.",
        )
    })??;
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let text = String::from_utf8(bytes).map_err(|_| {
        save_error(
            ErrorCode::InvalidInput,
            format!("{name} is not a text file. Choose a HAR (JSON) or Burp XML export."),
        )
    })?;
    let report = aegis
        .history_import(&id, None, text)
        .await
        .inspect_err(|e| {
            tracing::warn!(code = e.code.as_str(), "traffic import refused");
        })?;
    tracing::info!(
        format = %report.format,
        imported = report.imported,
        skipped = report.skipped,
        "traffic imported"
    );
    Ok(Some(report))
}

/// Seals the project into an encrypted archive (ADR-0041) at a place the
/// operator chooses. Returns the path written, or `None` when cancelled.
#[tauri::command]
pub(crate) async fn project_export_archive(
    app: tauri::AppHandle,
    aegis: State<'_, Aegis>,
    id: ProjectId,
    passphrase: String,
) -> Result<Option<String>, AegisError> {
    let passphrase = aegis_core::Zeroizing::new(passphrase);
    let name = aegis
        .project_detail(&id)
        .noted("project_export_archive")?
        .project
        .name;
    let file_name = format!("{}.{}", file_slug(&name), aegis_core::ARCHIVE_EXTENSION);
    let Some(path) = ask_save_path(
        &app,
        file_name,
        ("Aegis project archive", &[aegis_core::ARCHIVE_EXTENSION]),
    )
    .await?
    else {
        return Ok(None);
    };
    aegis
        .project_export(&id, path.clone(), passphrase)
        .await
        .noted("project_export_archive")?;
    Ok(Some(path.display().to_string()))
}

/// Adds the project in an encrypted archive the operator chooses as a new
/// project (ADR-0041), with what the archive brought for the operator to see
/// before it opens. Returns `None` when cancelled.
#[tauri::command]
pub(crate) async fn project_import_archive(
    app: tauri::AppHandle,
    aegis: State<'_, Aegis>,
    passphrase: String,
) -> Result<Option<aegis_model::ImportedProject>, AegisError> {
    let passphrase = aegis_core::Zeroizing::new(passphrase);
    let Some(path) = ask_open_path(
        &app,
        "Open project archive",
        ("Aegis project archive", &[aegis_core::ARCHIVE_EXTENSION]),
    )
    .await?
    else {
        return Ok(None);
    };
    aegis
        .project_import(path, passphrase)
        .await
        .noted("project_import_archive")
        .map(Some)
}

/// The project's summary (name, settings, scope and how many exchanges are
/// recorded), read without reopening it, so a running proxy keeps its handle.
#[tauri::command]
pub(crate) async fn project_summary(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ProjectDetail, AegisError> {
    run(aegis, move |a| a.project_detail(&id)).await
}

/// The colour the window paints behind the page, so a resize or a slow first
/// paint shows the app's own background and not a flash of another colour.
/// The page names a theme; it cannot pass a colour of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WindowTheme {
    Night,
    Day,
}

impl WindowTheme {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "night" => Some(Self::Night),
            "day" => Some(Self::Day),
            _ => None,
        }
    }

    /// `--bg-app` of each theme in `src/design/tokens.css`.
    pub(crate) const fn background(self) -> (u8, u8, u8) {
        match self {
            Self::Night => (0x0d, 0x0f, 0x11),
            Self::Day => (0xf2, 0xf3, 0xf4),
        }
    }
}

#[tauri::command]
pub(crate) fn window_theme(window: tauri::WebviewWindow, theme: String) -> Result<(), AegisError> {
    let theme = WindowTheme::parse(&theme).ok_or_else(|| AegisError {
        code: ErrorCode::InvalidInput,
        message: "the theme must be night or day".to_owned(),
    })?;
    let (r, g, b) = theme.background();
    let native = match theme {
        WindowTheme::Night => tauri::Theme::Dark,
        WindowTheme::Day => tauri::Theme::Light,
    };
    window
        .set_background_color(Some(tauri::window::Color(r, g, b, 255)))
        .and_then(|()| window.set_theme(Some(native)))
        .map_err(|_| AegisError {
            code: ErrorCode::Internal,
            message: "the window colour could not be changed".to_owned(),
        })
}

/// The text size the window offers, as a page zoom factor (Settings, Ctrl +).
pub(crate) const ZOOM_MIN: f64 = 0.9;
pub(crate) const ZOOM_MAX: f64 = 2.0;

/// The factor to apply, or None for a value that is not a finite number.
pub(crate) fn zoom_factor(factor: f64) -> Option<f64> {
    factor.is_finite().then(|| factor.clamp(ZOOM_MIN, ZOOM_MAX))
}

/// Sets the WebView's page zoom for the text size (WCAG 1.4.4). WebKit's page
/// zoom scales layout, media and container queries and viewport units
/// together, which CSS `zoom` on the page does not do consistently.
#[tauri::command]
pub(crate) fn window_zoom(window: tauri::WebviewWindow, factor: f64) -> Result<(), AegisError> {
    let factor = zoom_factor(factor).ok_or_else(|| AegisError {
        code: ErrorCode::InvalidInput,
        message: "the text size must be a number".to_owned(),
    })?;
    window.set_zoom(factor).map_err(|_| AegisError {
        code: ErrorCode::Internal,
        message: "the text size could not be changed".to_owned(),
    })
}

#[cfg(test)]
mod zoom_tests {
    use super::*;

    #[test]
    fn keeps_the_text_size_within_the_offered_range() {
        assert_eq!(zoom_factor(1.5), Some(1.5));
        assert_eq!(zoom_factor(9.0), Some(ZOOM_MAX));
        assert_eq!(zoom_factor(0.1), Some(ZOOM_MIN));
        assert_eq!(zoom_factor(f64::NAN), None);
        assert_eq!(zoom_factor(f64::INFINITY), None);
    }
}

#[cfg(test)]
mod window_tests {
    use super::WindowTheme;

    fn hex((r, g, b): (u8, u8, u8)) -> String {
        format!("#{r:02x}{g:02x}{b:02x}")
    }

    /// The first `--bg-app` after `marker` in tokens.css.
    fn token_after(tokens: &str, marker: &str) -> Option<String> {
        let rest = &tokens[tokens.find(marker)?..];
        let value = rest[rest.find("--bg-app:")? + "--bg-app:".len()..]
            .split(';')
            .next()?;
        Some(value.trim().to_ascii_lowercase())
    }

    #[test]
    fn window_colours_match_the_design_tokens_and_the_first_paint() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let tokens = std::fs::read_to_string(format!("{dir}/../src/design/tokens.css")).unwrap();
        assert_eq!(
            token_after(&tokens, "---------- Night").as_deref(),
            Some(hex(WindowTheme::Night.background()).as_str())
        );
        assert_eq!(
            token_after(&tokens, "---------- Day").as_deref(),
            Some(hex(WindowTheme::Day.background()).as_str())
        );
        let conf: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{dir}/tauri.conf.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            conf["app"]["windows"][0]["backgroundColor"].as_str(),
            Some(hex(WindowTheme::Night.background()).as_str()),
            "the window opens in the default (Night) colour"
        );
    }

    #[test]
    fn only_the_two_theme_names_are_accepted() {
        assert_eq!(WindowTheme::parse("day"), Some(WindowTheme::Day));
        assert_eq!(WindowTheme::parse("night"), Some(WindowTheme::Night));
        assert_eq!(WindowTheme::parse("#ff0000"), None);
        assert_eq!(WindowTheme::parse("Day"), None);
    }
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn a_failed_command_is_logged_by_name_and_kind_only() {
        #[derive(Clone, Default)]
        struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, part: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(part);
                Ok(part.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let to = lines.clone();
        let log = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || to.clone())
            .finish();
        let failed = |code| -> Result<(), AegisError> {
            Err(AegisError {
                code,
                message: "https://target.test/?token=t-77 answered 500".to_owned(),
            })
        };
        tracing::subscriber::with_default(log, || {
            let closure = |_: Aegis| Ok::<_, AegisError>(());
            assert_eq!(
                command_of(std::any::type_name_of_val(&closure)),
                "a_failed_command_is_logged_by_name_and_kind_only"
            );
            assert!(failed(ErrorCode::NotFound).noted("repeater_send").is_err());
            assert!(failed(ErrorCode::NotFound).noted("repeater_send").is_err());
            assert!(failed(ErrorCode::Internal).noted("repeater_send").is_err());
            assert!(Ok::<_, AegisError>(1).noted("project_list").is_ok());
            // What the page reports: one of Aegis's own names, or none.
            page_error("repeater_follow", "bad_arguments");
            page_error("repeater_follow", "bad_arguments");
            page_error("https://target.test/?token=t-77", "unknown_command");
            page_error("project_open", "https://target.test/?token=t-77");
            // Two that take turns are each written once, not every time.
            for _ in 0..50 {
                page_error("scan_progress", "bad_arguments");
                page_error("crawl_progress", "bad_arguments");
            }
        });
        assert!(declared().count() > 120);
        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.matches("command failed").count(), 2, "{text}");
        assert!(
            text.contains("command=\"repeater_send\" code=\"not_found\""),
            "{text}"
        );
        assert_eq!(text.matches("command not started").count(), 5, "{text}");
        assert!(
            text.contains("command=\"repeater_follow\" code=\"bad_arguments\""),
            "{text}"
        );
        assert!(
            text.contains("command=\"not a command\" code=\"unknown_command\""),
            "{text}"
        );
        assert!(
            text.contains("command=\"project_open\" code=\"other\""),
            "{text}"
        );
        assert!(
            !text.contains("target.test") && !text.contains("t-77"),
            "{text}"
        );
    }

    #[test]
    fn project_names_become_safe_file_names() {
        assert_eq!(file_slug("Acme Corp / Q4 test!"), "acme-corp-q4-test");
        assert_eq!(file_slug("../../etc"), "etc");
        assert_eq!(file_slug("   "), "project");
    }

    #[tokio::test]
    async fn exports_are_written_for_their_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.har");
        let written = write_export(path.clone(), "traffic", "{}".to_owned())
            .await
            .unwrap();
        assert_eq!(written, path.display().to_string());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
