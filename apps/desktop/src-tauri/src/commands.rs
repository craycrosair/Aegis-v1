// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Project, scope, CA, proxy, Intercept, history, Repeater, browser and
//! Kiro commands. Each is a thin call into `aegis-core`, run off
//! the UI thread because it touches disk.
//!
//! These exist only on the UI interface: the agent socket protocol has no
//! message for any of them.

use aegis_core::Aegis;
use aegis_model::{
    AccessReport, AccessRoleView, ActiveScanReport, AegisError, AiModelInput, AiSettings,
    BrowserKind, BrowserStatus, CaStatus, ChatContext, ChatView, CrawlReport, EnvironmentView,
    Environments, ErrorCode, ExchangeAnnotation, ExchangeView, HeldDecision, HeldDetail,
    HeldDirection, HeldItem, HistoryImportReport, HistoryPage, HistoryQuery, HistoryRow,
    ImportPreview, IntruderConfig, IntruderReport, MacroRunReport, MatchRule, MatchTestResult,
    OrganizerItem, OrganizerState, Project, ProjectDetail, ProjectId, ProjectSettings, ProxyStatus,
    RepeaterResult, RepeaterTabView, ScanIssue, ScopeRuleInput, ScopeVerdict, SequencerConfig,
    SequencerReport, SessionCookie, SessionMacro, SessionRule, SiteMap, TagCount,
};
use tauri::State;

async fn run<T: Send + 'static>(
    aegis: State<'_, Aegis>,
    work: impl FnOnce(Aegis) -> Result<T, AegisError> + Send + 'static,
) -> Result<T, AegisError> {
    let aegis = aegis.inner().clone();
    tauri::async_runtime::spawn_blocking(move || work(aegis))
        .await
        .unwrap_or_else(|_| {
            Err(AegisError {
                code: ErrorCode::Internal,
                message: "the operation failed unexpectedly".to_owned(),
            })
        })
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
    aegis.ca_create(passphrase).await
}

#[tauri::command]
pub(crate) async fn ca_unlock(
    aegis: State<'_, Aegis>,
    passphrase: Option<String>,
) -> Result<CaStatus, AegisError> {
    aegis.ca_unlock(passphrase).await
}

#[tauri::command]
pub(crate) async fn ca_lock(aegis: State<'_, Aegis>) -> Result<CaStatus, AegisError> {
    run(aegis, |a| a.ca_lock()).await
}

#[tauri::command]
pub(crate) async fn ca_delete(aegis: State<'_, Aegis>) -> Result<CaStatus, AegisError> {
    aegis.ca_delete().await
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
    aegis.proxy_start(&id, port).await
}

#[tauri::command]
pub(crate) async fn proxy_stop(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ProxyStatus, AegisError> {
    aegis.proxy_stop(&id).await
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
    decision: HeldDecision,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.intercept_decide(&id, held, decision)).await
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
    aegis.access_run(&id, &exchange_ids, &role_ids).await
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
    aegis.repeater_send(&id, tab).await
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
    aegis.browser_open(&id, kind, url).await
}

#[tauri::command]
pub(crate) async fn browser_remove_trust(
    aegis: State<'_, Aegis>,
) -> Result<Vec<BrowserStatus>, AegisError> {
    aegis.browser_remove_trust().await
}

// ---- Kiro ------------------------------------------------------------------

#[tauri::command]
pub(crate) async fn ai_settings_get(aegis: State<'_, Aegis>) -> Result<AiSettings, AegisError> {
    run(aegis, |a| a.ai_settings()).await
}

#[tauri::command]
pub(crate) async fn ai_model_save(
    aegis: State<'_, Aegis>,
    model: AiModelInput,
) -> Result<AiSettings, AegisError> {
    aegis.ai_model_save(model).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn ai_model_delete(
    aegis: State<'_, Aegis>,
    model_id: String,
) -> Result<AiSettings, AegisError> {
    aegis.ai_model_delete(&model_id).await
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
    aegis.ai_models_discover(model).await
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
    aegis.ai_chat_send(&id, text, context).await
}

#[tauri::command]
pub(crate) async fn ai_chat_clear(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ChatView, AegisError> {
    run(aegis, move |a| a.ai_chat_clear(&id)).await
}

/// The operator's decision on one of Kiro's action cards. Approval must name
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
    aegis.intruder_run(&id, cfg).await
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
    aegis.scan_passive(&id, exchange_ids).await
}

/// Every scan finding the project holds, worst first.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_findings(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<ScanIssue>, AegisError> {
    aegis.scan_findings(&id).await
}

/// Removes every scan finding.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_clear(aegis: State<'_, Aegis>, id: ProjectId) -> Result<(), AegisError> {
    aegis.scan_clear(&id).await
}

/// Probes the chosen recorded requests at their own method (or recent GET
/// history with no ids): sends crafted values through the scope gate as
/// Scanner, reads the answers, and records a finding when a probe lands.
/// Returns what was sent, what failed and why, and every finding.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_active(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    exchange_ids: Option<Vec<i64>>,
) -> Result<ActiveScanReport, AegisError> {
    aegis.scan_active(&id, exchange_ids).await
}

/// Cancels this project's running active scan. What was sent stays in history.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_cancel(aegis: State<'_, Aegis>, id: ProjectId) -> Result<(), AegisError> {
    aegis.scan_cancel(&id);
    Ok(())
}

/// Sends the request many times, takes a token from each response, and
/// measures how much the tokens vary.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn sequencer_run(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    config: SequencerConfig,
) -> Result<SequencerReport, AegisError> {
    aegis.sequencer_run(&id, config).await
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
    aegis.crawl_run(&id, seeds, max_pages, max_depth).await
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
    aegis.organizer_add(&id, exchange_id, title).await
}

/// Every Organizer item for the project, newest first.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn organizer_items(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<Vec<OrganizerItem>, AegisError> {
    aegis.organizer_items(&id).await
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
    aegis.organizer_edit(&id, item_id, title, note, state).await
}

/// Removes an item from the Organizer.
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn organizer_remove(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    item_id: i64,
) -> Result<(), AegisError> {
    aegis.organizer_remove(&id, item_id).await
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
    aegis.history_import(&id, format, text).await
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
    aegis.history_export(&id, exchange_ids, format).await
}

/// Builds a scan report (the findings and a host summary) as HTML or XML text,
/// or the findings alone as Burp issues XML (`"burp-issues"`).
#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scan_report(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    project: String,
    format: String,
) -> Result<String, AegisError> {
    aegis.scan_report(&id, project, format).await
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
    aegis.session_macro_run(&id, macro_id).await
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
