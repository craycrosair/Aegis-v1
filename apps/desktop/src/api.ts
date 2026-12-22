// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { invoke } from "./invoke";
import type { SandboxStep } from "./bindings/SandboxStep";
import type { AccessReport } from "./bindings/AccessReport";
import type { IntruderConfig } from "./bindings/IntruderConfig";
import type { IntruderReport } from "./bindings/IntruderReport";
import type { HistoryImportReport } from "./bindings/HistoryImportReport";
import type { WsMessagePage } from "./bindings/WsMessagePage";
import type { WsReplayMessage } from "./bindings/WsReplayMessage";
import type { WsReplayView } from "./bindings/WsReplayView";
import type { OobInteractionView } from "./bindings/OobInteractionView";
import type { OobPayloadView } from "./bindings/OobPayloadView";
import type { OobPollReport } from "./bindings/OobPollReport";
import type { OobSettingsInput } from "./bindings/OobSettingsInput";
import type { UpstreamCredentialChange } from "./bindings/UpstreamCredentialChange";
import type { UpstreamProxy } from "./bindings/UpstreamProxy";
import type { UpstreamProxyInput } from "./bindings/UpstreamProxyInput";
import type { UpstreamRuleInput } from "./bindings/UpstreamRuleInput";
import type { UpstreamSettings } from "./bindings/UpstreamSettings";
import type { OobSettingsView } from "./bindings/OobSettingsView";
import type { ScanInsertionPoints } from "./bindings/ScanInsertionPoints";
import type { ScanTier } from "./bindings/ScanTier";
import type { ActiveScanProgress } from "./bindings/ActiveScanProgress";
import type { ScanIssueType } from "./bindings/ScanIssueType";
import type { ScanOobState } from "./bindings/ScanOobState";
import type { ScanIssue } from "./bindings/ScanIssue";
import type { ScanOccurrence } from "./bindings/ScanOccurrence";
import type { ActiveScanReport } from "./bindings/ActiveScanReport";
import type { CrawlProgress } from "./bindings/CrawlProgress";
import type { CrawlReport } from "./bindings/CrawlReport";
import type { OrganizerItem } from "./bindings/OrganizerItem";
import type { OrganizerState } from "./bindings/OrganizerState";
import type { SequencerConfig } from "./bindings/SequencerConfig";
import type { SequencerReport } from "./bindings/SequencerReport";
import type { AccessRoleView } from "./bindings/AccessRoleView";
import type { AiModelInput } from "./bindings/AiModelInput";
import type { AiSettings } from "./bindings/AiSettings";
import type { AppInfo } from "./bindings/AppInfo";
import type { BrowserKind } from "./bindings/BrowserKind";
import type { BrowserStatus } from "./bindings/BrowserStatus";
import type { CaStatus } from "./bindings/CaStatus";
import type { ChatContext } from "./bindings/ChatContext";
import type { HeldDirection } from "./bindings/HeldDirection";
import type { MatchRule } from "./bindings/MatchRule";
import type { MatchTestResult } from "./bindings/MatchTestResult";
import type { ChatView } from "./bindings/ChatView";
import type { EnvironmentView } from "./bindings/EnvironmentView";
import type { Environments } from "./bindings/Environments";
import type { ExchangeAnnotation } from "./bindings/ExchangeAnnotation";
import type { ExchangeView } from "./bindings/ExchangeView";
import type { HeldDecision } from "./bindings/HeldDecision";
import type { HeldDetail } from "./bindings/HeldDetail";
import type { HeldItem } from "./bindings/HeldItem";
import type { HistoryPage } from "./bindings/HistoryPage";
import type { HistoryQuery } from "./bindings/HistoryQuery";
import type { HistoryRow } from "./bindings/HistoryRow";
import type { ImportPreview } from "./bindings/ImportPreview";
import type { ImportedProject } from "./bindings/ImportedProject";
import type { RepeaterFollowed } from "./bindings/RepeaterFollowed";
import type { RepeaterSettings } from "./bindings/RepeaterSettings";
import type { ProxyStatus } from "./bindings/ProxyStatus";
import type { RepeaterResult } from "./bindings/RepeaterResult";
import type { RepeaterTabView } from "./bindings/RepeaterTabView";
import type { AiFilledSecret } from "./bindings/AiFilledSecret";
import type { BridgeStatus } from "./bindings/BridgeStatus";
import type { Project } from "./bindings/Project";
import type { ProjectDetail } from "./bindings/ProjectDetail";
import type { ProjectId } from "./bindings/ProjectId";
import type { ProjectSettings } from "./bindings/ProjectSettings";
import type { ScopeRuleInput } from "./bindings/ScopeRuleInput";
import type { ScopeVerdict } from "./bindings/ScopeVerdict";
import type { SessionCookie } from "./bindings/SessionCookie";
import type { SessionMacro } from "./bindings/SessionMacro";
import type { SessionRule } from "./bindings/SessionRule";
import type { MacroRunReport } from "./bindings/MacroRunReport";
import type { SiteMap } from "./bindings/SiteMap";
import type { TagCount } from "./bindings/TagCount";

export function appInfo(): Promise<AppInfo> {
  return invoke<AppInfo>("app_info");
}

export function agentBridgeStatus(): Promise<BridgeStatus> {
  return invoke<BridgeStatus>("agent_bridge_status");
}

export function projectList(): Promise<Project[]> {
  return invoke<Project[]>("project_list");
}

export function projectLastOpened(): Promise<ProjectId | null> {
  return invoke<ProjectId | null>("project_last_opened");
}


/**
 * Seals a project into an encrypted archive (ADR-0041) at a place chosen in
 * the save dialog. Resolves to the path written, or null when cancelled.
 */
export function projectExportArchive(id: ProjectId, passphrase: string): Promise<string | null> {
  return invoke<string | null>("project_export_archive", { id, passphrase });
}

/**
 * Adds the project in an encrypted archive chosen in the open dialog as a
 * new project. Resolves to it, with what the archive brought, or null when
 * cancelled.
 */
export function projectImportArchive(passphrase: string): Promise<ImportedProject | null> {
  return invoke<ImportedProject | null>("project_import_archive", { passphrase });
}
export function projectCreate(name: string): Promise<Project> {
  return invoke<Project>("project_create", { name });
}

export function projectOpen(id: ProjectId): Promise<ProjectDetail> {
  return invoke<ProjectDetail>("project_open", { id });
}

export function projectRename(id: ProjectId, name: string): Promise<void> {
  return invoke<void>("project_rename", { id, name });
}

export function projectSetArchived(id: ProjectId, archived: boolean): Promise<void> {
  return invoke<void>("project_set_archived", { id, archived });
}

/** Refused unless the project is archived and `confirmName` is its exact name. */
export function projectDelete(id: ProjectId, confirmName: string): Promise<void> {
  return invoke<void>("project_delete", { id, confirm_name: confirmName });
}

export function projectSetSettings(id: ProjectId, settings: ProjectSettings): Promise<void> {
  return invoke<void>("project_set_settings", { id, settings });
}

export function scopeAddRule(id: ProjectId, rule: ScopeRuleInput): Promise<ProjectDetail> {
  return invoke<ProjectDetail>("scope_add_rule", { id, rule });
}

export function scopeRemoveRule(id: ProjectId, ruleId: number): Promise<ProjectDetail> {
  return invoke<ProjectDetail>("scope_remove_rule", { id, rule_id: ruleId });
}

/** Reads the whole project database looking for damage. */
export function projectVerify(id: ProjectId): Promise<void> {
  return invoke<void>("project_verify", { id });
}

/** A pure check: no name is resolved and nothing is sent. */
export function scopeCheck(id: ProjectId, url: string): Promise<ScopeVerdict> {
  return invoke<ScopeVerdict>("scope_check", { id, url });
}

// Interception CA. One per installation; it never leaves the machine.

export function caStatus(): Promise<CaStatus> {
  return invoke<CaStatus>("ca_status");
}

/** `passphrase` null keeps the key in the desktop keyring (Secret Service). */
export function caCreate(passphrase: string | null): Promise<CaStatus> {
  return invoke<CaStatus>("ca_create", { passphrase });
}

export function caUnlock(passphrase: string | null): Promise<CaStatus> {
  return invoke<CaStatus>("ca_unlock", { passphrase });
}

export function caLock(): Promise<CaStatus> {
  return invoke<CaStatus>("ca_lock");
}

/** Removes the CA, its key and its trust in the Aegis browser profiles. */
export function caDelete(): Promise<CaStatus> {
  return invoke<CaStatus>("ca_delete");
}

// Proxy and Intercept. One project's proxy runs at a time.

export function proxyStatus(id: ProjectId): Promise<ProxyStatus> {
  return invoke<ProxyStatus>("proxy_status", { id });
}

export function proxyStart(id: ProjectId, port: number): Promise<ProxyStatus> {
  return invoke<ProxyStatus>("proxy_start", { id, port });
}

export function proxyStop(id: ProjectId): Promise<ProxyStatus> {
  return invoke<ProxyStatus>("proxy_stop", { id });
}

export function interceptSet(
  id: ProjectId,
  requests: boolean,
  responses: boolean,
): Promise<ProxyStatus> {
  return invoke<ProxyStatus>("intercept_set", { id, requests, responses });
}

/** Holds WebSocket messages, both directions, or stops. */
export function interceptSetWebsockets(id: ProjectId, on: boolean): Promise<ProxyStatus> {
  return invoke<ProxyStatus>("intercept_set_websockets", { id, on });
}

export function interceptList(id: ProjectId): Promise<HeldItem[]> {
  return invoke<HeldItem[]>("intercept_list", { id });
}

export function interceptGet(id: ProjectId, held: number): Promise<HeldDetail> {
  return invoke<HeldDetail>("intercept_get", { id, held });
}

/**
 * Forwards, edits or drops the message held as `held` since `heldAt`. The
 * numbers start again with the proxy, so the engine refuses, as no longer
 * held, a decision made on another message with the same number.
 */
export function interceptDecide(
  id: ProjectId,
  held: number,
  heldAt: number,
  decision: HeldDecision,
): Promise<void> {
  return invoke<void>("intercept_decide", { id, held, heldAt, decision });
}

// History

export function historyQuery(
  id: ProjectId,
  query: HistoryQuery,
  cursor: string | null,
  limit: number,
): Promise<HistoryPage> {
  return invoke<HistoryPage>("history_query", { id, query, cursor, limit });
}

export function historyExchange(id: ProjectId, exchangeId: number): Promise<ExchangeView> {
  return invoke<ExchangeView>("history_exchange", { id, exchange_id: exchangeId });
}

/** Replaces the operator's comment, highlight and tags on one exchange. */
export function historyAnnotate(
  id: ProjectId,
  exchangeId: number,
  annotation: ExchangeAnnotation,
): Promise<HistoryRow> {
  return invoke<HistoryRow>("history_annotate", { id, exchange_id: exchangeId, annotation });
}

/** Every tag in the project, with how many exchanges carry it. */
export function historyTags(id: ProjectId): Promise<TagCount[]> {
  return invoke<TagCount[]>("history_tags", { id });
}

/** Every endpoint in history, grouped by origin, method and path. */
export function siteMap(id: ProjectId): Promise<SiteMap> {
  return invoke<SiteMap>("site_map", { id });
}

// Match and replace: rules the proxy applies to messages as they pass.

export function matchRules(id: ProjectId): Promise<MatchRule[]> {
  return invoke<MatchRule[]>("match_rules", { id });
}

export function matchRulesSet(id: ProjectId, rules: MatchRule[]): Promise<MatchRule[]> {
  return invoke<MatchRule[]>("match_rules_set", { id, rules });
}

export function matchRulesTest(
  rules: MatchRule[],
  direction: HeldDirection,
  sample: string,
): Promise<MatchTestResult> {
  return invoke<MatchTestResult>("match_rules_test", { rules, direction, sample });
}

// Environments: variables Repeater writes into a request where it says {{name}}.

export function envList(id: ProjectId): Promise<Environments> {
  return invoke<Environments>("env_list", { id });
}

export function envSave(id: ProjectId, environment: EnvironmentView): Promise<Environments> {
  return invoke<Environments>("env_save", { id, environment });
}

export function envDelete(id: ProjectId, environmentId: number): Promise<Environments> {
  return invoke<Environments>("env_delete", { id, environment_id: environmentId });
}

export function envSetActive(id: ProjectId, environmentId: number | null): Promise<Environments> {
  return invoke<Environments>("env_set_active", { id, environment_id: environmentId });
}

// API import: reads an OpenAPI 3, Swagger 2 or Postman 2 description (JSON).
// Nothing is sent or saved; the operator opens what they pick in Repeater.
export function importParse(id: ProjectId, text: string, baseUrl: string | null): Promise<ImportPreview> {
  return invoke<ImportPreview>("import_parse", { id, text, base_url: baseUrl });
}

// Access testing: roles are the headers that make a request another user's.
export function accessRoles(id: ProjectId): Promise<AccessRoleView[]> {
  return invoke<AccessRoleView[]>("access_roles", { id });
}

export function accessRoleSave(id: ProjectId, role: AccessRoleView): Promise<AccessRoleView[]> {
  return invoke<AccessRoleView[]>("access_role_save", { id, role });
}

export function accessRoleDelete(id: ProjectId, roleId: number): Promise<AccessRoleView[]> {
  return invoke<AccessRoleView[]>("access_role_delete", { id, role_id: roleId });
}

/** Replays history requests as each role. Every send passes the scope gate. */
export function accessRun(id: ProjectId, exchangeIds: number[], roleIds: number[]): Promise<AccessReport> {
  return invoke<AccessReport>("access_run", { id, exchange_ids: exchangeIds, role_ids: roleIds });
}

// Intruder: a request template with payload positions, fired through the scope gate.

/** Counts an attack's requests and checks its grep. Sends nothing. */
export function intruderPreview(cfg: IntruderConfig): Promise<IntruderReport> {
  return invoke<IntruderReport>("intruder_preview", { cfg });
}

/** Runs the attack. Every request passes the scope gate and is recorded as Intruder. */
export function intruderRun(id: ProjectId, cfg: IntruderConfig): Promise<IntruderReport> {
  return invoke<IntruderReport>("intruder_run", { id, cfg });
}

/** Cancels this project's running attack. What was already sent stays in history. */
export function intruderCancel(id: ProjectId): Promise<void> {
  return invoke<void>("intruder_cancel", { id });
}

// Scanner: passive checks over recorded exchanges; findings saved per project.

/** Scans history (or the given exchanges) and records what it finds. Sends nothing. */
export function scanPassive(id: ProjectId, exchangeIds?: number[]): Promise<ScanIssue[]> {
  return invoke<ScanIssue[]>("scan_passive", { id, exchange_ids: exchangeIds ?? null });
}

/** Every scan finding the project holds, worst first. */
export function scanFindings(id: ProjectId): Promise<ScanIssue[]> {
  return invoke<ScanIssue[]>("scan_findings", { id });
}

/**
 * Every kept sighting of one scan issue, strongest first: the exchange, the
 * request target with its query string, and that response's evidence.
 */
export function scanOccurrences(id: ProjectId, issueId: number): Promise<ScanOccurrence[]> {
  return invoke<ScanOccurrence[]>("scan_occurrences", { id, issue_id: issueId });
}

/** Removes every scan finding. */
export function scanClear(id: ProjectId): Promise<void> {
  return invoke<void>("scan_clear", { id });
}

/**
 * Actively probes the given exchanges at their own method (or recent GET history
 * when none is given) through the scope gate, placing payloads where `points`
 * says (parameters and JSON values when absent). Reports what was sent,
 * refused and failed, with every finding.
 */
export function scanActive(
  id: ProjectId,
  exchangeIds?: number[],
  points?: ScanInsertionPoints,
  tier?: ScanTier,
): Promise<ActiveScanReport> {
  return invoke<ActiveScanReport>("scan_active", {
    id,
    exchange_ids: exchangeIds ?? null,
    points: points ?? null,
    tier: tier ?? null,
  });
}

/**
 * Pauses (true) or resumes (false) this project's running active scan: a
 * paused scan sends nothing more until it is resumed or stopped. Resolves to
 * whether a scan was running.
 */
export function scanPause(id: ProjectId, paused: boolean): Promise<boolean> {
  return invoke<boolean>("scan_pause", { id, paused });
}

/** What each kind of scanner finding is: background, usual fix and CWE. */
export function scanIssueTypes(): Promise<ScanIssueType[]> {
  return invoke<ScanIssueType[]>("scan_issue_types");
}

/** Whether an active scan started now would place Collaborator payloads, and why not. */
export function scanOobState(id: ProjectId): Promise<ScanOobState> {
  return invoke<ScanOobState>("scan_oob_state", { id });
}

/**
 * How far this project's running active scan has got, counted by the engine,
 * or null when none is running.
 */
export function scanProgress(id: ProjectId): Promise<ActiveScanProgress | null> {
  return invoke<ActiveScanProgress | null>("scan_progress", { id });
}

/**
 * Dismisses an issue (dismissed true) or reopens it; reopening also clears
 * "not found in last scan". The issue and its occurrences stay either way.
 */
export function scanIssueDismiss(id: ProjectId, issueId: number, dismissed: boolean): Promise<void> {
  return invoke<void>("scan_issue_dismiss", { id, issue_id: issueId, dismissed });
}

/**
 * Marks an issue as fixed, on the tester's word. A later scan that finds it
 * again opens it. `scanIssueDismiss` with dismissed false takes it back.
 */
export function scanIssueMarkFixed(id: ProjectId, issueId: number): Promise<void> {
  return invoke<void>("scan_issue_mark_fixed", { id, issue_id: issueId });
}

/** Cancels this project's running active scan. */
export function scanCancel(id: ProjectId): Promise<void> {
  return invoke<void>("scan_cancel", { id });
}

/**
 * Asks where to save a scan report with the native save dialog, then writes
 * it there. Resolves to the path written, or null when the operator cancelled.
 */
export function scanReportSave(
  id: ProjectId,
  project: string,
  format: "html" | "xml" | "burp-issues",
  includeDismissed = false,
): Promise<string | null> {
  return invoke<string | null>("scan_report_save", {
    id,
    project,
    format,
    include_dismissed: includeDismissed,
  });
}

/**
 * The project's summary (settings, scope, recorded exchange count), read
 * without reopening the project, so it can be refreshed while the proxy runs.
 */
export function projectSummary(id: ProjectId): Promise<ProjectDetail> {
  return invoke<ProjectDetail>("project_summary", { id });
}

/** Sets the window's page zoom for the text size (a factor, 0.9 to 2). */
export function windowZoom(factor: number): Promise<void> {
  return invoke<void>("window_zoom", { factor });
}

/** Paints the native window behind the page in the theme's background. */
export function windowTheme(theme: "night" | "day"): Promise<void> {
  return invoke<void>("window_theme", { theme });
}

/** The port the proxy starts on unless the operator chose another. */
export const DEFAULT_PROXY_PORT = 8080;

/**
 * The WebSocket messages recorded on the connection an exchange upgraded to,
 * oldest first, after the message id `after`.
 */
export function wsMessages(
  id: ProjectId,
  exchangeId: number,
  after: number | null,
  limit: number,
): Promise<WsMessagePage> {
  return invoke<WsMessagePage>("ws_messages", { id, exchange_id: exchangeId, after, limit });
}

/** The project's out-of-band (Collaborator) client settings. */
export function oobSettings(id: ProjectId): Promise<OobSettingsView> {
  return invoke<OobSettingsView>("oob_settings", { id });
}

/** Saves the out-of-band client settings; a secret goes to the OS keyring. */
export function oobSettingsSet(id: ProjectId, settings: OobSettingsInput): Promise<OobSettingsView> {
  return invoke<OobSettingsView>("oob_settings_set", { id, settings });
}

/** A project's upstream proxies and rules (ADR-0044). No password is returned. */
export function upstreamSettings(id: ProjectId): Promise<UpstreamSettings> {
  return invoke<UpstreamSettings>("upstream_settings", { id });
}

/** Adds (`proxyId` null) or changes an upstream proxy; a password goes to the OS keyring only. */
export function upstreamProxySave(
  id: ProjectId,
  proxyId: number | null,
  proxy: UpstreamProxyInput,
  credentials: UpstreamCredentialChange,
): Promise<UpstreamProxy> {
  return invoke<UpstreamProxy>("upstream_proxy_save", {
    id,
    proxy_id: proxyId,
    proxy,
    credentials,
  });
}

/** Deletes an upstream proxy and its keyring entry; refused while a rule uses it. */
export function upstreamProxyDelete(id: ProjectId, proxyId: number): Promise<void> {
  return invoke<void>("upstream_proxy_delete", { id, proxy_id: proxyId });
}

/** Replaces the upstream rules, in the order they are tried. */
export function upstreamRulesSet(id: ProjectId, rules: UpstreamRuleInput[]): Promise<UpstreamRuleInput[]> {
  return invoke<UpstreamRuleInput[]>("upstream_rules_set", { id, rules });
}

/** Hands out a new payload host. */
export function oobPayloadNew(id: ProjectId, note: string | null): Promise<OobPayloadView> {
  return invoke<OobPayloadView>("oob_payload_new", { id, note });
}

/** Pulls new callbacks from the callback server once. */
export function oobPoll(id: ProjectId): Promise<OobPollReport> {
  return invoke<OobPollReport>("oob_poll", { id });
}

/** Stored callbacks, newest first. */
export function oobInteractions(
  id: ProjectId,
  before: number | null,
  limit: number,
): Promise<OobInteractionView[]> {
  return invoke<OobInteractionView[]>("oob_interactions", { id, before, limit });
}

/** Removes every callback the project keeps; resolves to how many there were. */
export function oobClear(id: ProjectId): Promise<number> {
  return invoke<number>("oob_clear", { id });
}

/** Opens a WebSocket replay with a recorded exchange's handshake. */
export function wsReplayOpen(id: ProjectId, exchangeId: number): Promise<WsReplayView> {
  return invoke<WsReplayView>("ws_replay_open", { id, exchange_id: exchangeId });
}

/** Sends one message on an open WebSocket replay. */
export function wsReplaySend(
  id: ProjectId,
  replay: number,
  message: WsReplayMessage,
): Promise<WsReplayView> {
  return invoke<WsReplayView>("ws_replay_send", { id, replay, message });
}

/** Where an open WebSocket replay stands. */
export function wsReplayStatus(id: ProjectId, replay: number): Promise<WsReplayView> {
  return invoke<WsReplayView>("ws_replay_status", { id, replay });
}

/** Closes a WebSocket replay. */
export function wsReplayClose(id: ProjectId, replay: number): Promise<WsReplayView> {
  return invoke<WsReplayView>("ws_replay_close", { id, replay });
}

/** Traffic formats history reads and writes. */
export type TrafficFormat = "har" | "burp-xml";

/**
 * Records a HAR or Burp saved-items file in history as imported traffic, each
 * exchange marked in or out of scope by today's rules. Nothing is sent.
 */
export function historyImport(
  id: ProjectId,
  text: string,
  format?: TrafficFormat,
): Promise<HistoryImportReport> {
  return invoke<HistoryImportReport>("history_import", { id, format: format ?? null, text });
}

/**
 * Asks for a HAR or Burp saved-items file with the native open dialog, reads
 * it in the engine and records it in history. Resolves to null when the
 * operator cancelled. The page never sees the file's path or bytes.
 */
export function historyImportPick(id: ProjectId): Promise<HistoryImportReport | null> {
  return invoke<HistoryImportReport | null>("history_import_pick", { id });
}

/** Quits Aegis after an orderly shutdown (Ctrl+Q). */
export function appQuit(): Promise<void> {
  return invoke<void>("app_quit");
}

/**
 * Asks where to save exchanges (or the whole history) as HAR or Burp XML with
 * the native save dialog, then writes them there. Resolves to the path
 * written, or null when the operator cancelled.
 */
export function historyExportSave(
  id: ProjectId,
  format: TrafficFormat,
  exchangeIds?: number[],
): Promise<string | null> {
  return invoke<string | null>("history_export_save", { id, format, exchange_ids: exchangeIds ?? null });
}

/** Writes the given exchanges, or the whole history, as HAR or Burp XML text. */
export function historyExport(
  id: ProjectId,
  format: TrafficFormat,
  exchangeIds?: number[],
): Promise<string> {
  return invoke<string>("history_export", { id, format, exchange_ids: exchangeIds ?? null });
}

/**
 * Builds a scan report (findings + host summary) as HTML or XML text, or the
 * findings alone as Burp issues XML for defect trackers.
 */
export function scanReport(
  id: ProjectId,
  project: string,
  format: "html" | "xml" | "burp-issues",
  includeDismissed = false,
): Promise<string> {
  return invoke<string>("scan_report", { id, project, format, include_dismissed: includeDismissed });
}

/** Sends the request many times and measures how much the extracted tokens vary. */
export function sequencerRun(id: ProjectId, config: SequencerConfig): Promise<SequencerReport> {
  return invoke<SequencerReport>("sequencer_run", { id, config });
}

/** Cancels this project's running Sequencer collection. */
export function sequencerCancel(id: ProjectId): Promise<void> {
  return invoke<void>("sequencer_cancel", { id });
}

/** Crawls from the given seeds (or the in-scope site map when empty), following same-origin links. */
export function crawlRun(
  id: ProjectId,
  seeds: string[],
  maxPages: number,
  maxDepth: number,
): Promise<CrawlReport> {
  return invoke<CrawlReport>("crawl_run", {
    id,
    seeds,
    max_pages: maxPages,
    max_depth: maxDepth,
  });
}

/** Cancels this project's running crawl. */
export function crawlCancel(id: ProjectId): Promise<void> {
  return invoke<void>("crawl_cancel", { id });
}

/** How far this project's running crawl has got, or null when none is running. */
export function crawlProgress(id: ProjectId): Promise<CrawlProgress | null> {
  return invoke<CrawlProgress | null>("crawl_progress", { id });
}

/** Saves an exchange to the Organizer worklist. */
export function organizerAdd(
  id: ProjectId,
  exchangeId: number,
  title?: string,
): Promise<OrganizerItem> {
  return invoke<OrganizerItem>("organizer_add", {
    id,
    exchange_id: exchangeId,
    title: title ?? null,
  });
}

/** Every Organizer item for the project, newest first. */
export function organizerItems(id: ProjectId): Promise<OrganizerItem[]> {
  return invoke<OrganizerItem[]>("organizer_items", { id });
}

/** Changes an Organizer item's title, note or state. */
export function organizerEdit(
  id: ProjectId,
  itemId: number,
  change: { title?: string; note?: string; state?: OrganizerState },
): Promise<OrganizerItem> {
  return invoke<OrganizerItem>("organizer_edit", {
    id,
    item_id: itemId,
    title: change.title ?? null,
    note: change.note ?? null,
    state: change.state ?? null,
  });
}

/** Removes an item from the Organizer. */
export function organizerRemove(id: ProjectId, itemId: number): Promise<void> {
  return invoke<void>("organizer_remove", { id, item_id: itemId });
}

// Repeater: tabs are saved with the project.

export function repeaterTabs(id: ProjectId): Promise<RepeaterTabView[]> {
  return invoke<RepeaterTabView[]>("repeater_tabs", { id });
}

export function repeaterSave(id: ProjectId, tab: RepeaterTabView): Promise<RepeaterTabView> {
  return invoke<RepeaterTabView>("repeater_save", { id, tab });
}

export function repeaterDelete(id: ProjectId, tabId: number): Promise<void> {
  return invoke<void>("repeater_delete", { id, tab_id: tabId });
}

export function repeaterFromExchange(id: ProjectId, exchangeId: number): Promise<RepeaterTabView> {
  return invoke<RepeaterTabView>("repeater_from_exchange", { id, exchange_id: exchangeId });
}

/** Refused before anything is sent when the target is out of scope. */
export function repeaterSend(id: ProjectId, tab: RepeaterTabView): Promise<RepeaterResult> {
  return invoke<RepeaterResult>("repeater_send", { id, tab });
}
/** Follows the redirect a Repeater response asks for: one hop, scope-checked and paced. */
export function repeaterFollow(id: ProjectId, exchangeId: number): Promise<RepeaterFollowed> {
  return invoke<RepeaterFollowed>("repeater_follow", { id, exchange_id: exchangeId });
}
export function repeaterSettings(id: ProjectId): Promise<RepeaterSettings> {
  return invoke<RepeaterSettings>("repeater_settings", { id });
}
export function repeaterSettingsSet(id: ProjectId, settings: RepeaterSettings): Promise<RepeaterSettings> {
  return invoke<RepeaterSettings>("repeater_settings_set", { id, settings });
}

// Browsers with Aegis's own profiles.

export function browserStatus(): Promise<BrowserStatus[]> {
  return invoke<BrowserStatus[]>("browser_status");
}

export function browserOpen(
  id: ProjectId,
  kind: BrowserKind,
  url: string | null,
): Promise<BrowserStatus[]> {
  return invoke<BrowserStatus[]>("browser_open", { id, kind, url });
}

export function browserRemoveTrust(): Promise<BrowserStatus[]> {
  return invoke<BrowserStatus[]>("browser_remove_trust");
}

// Aelo: models, keys (kept in the desktop keyring) and the per-project chat.

export function aiSettingsGet(): Promise<AiSettings> {
  return invoke<AiSettings>("ai_settings_get");
}

/** The key, when given, goes to the desktop keyring and never to a file. */
export function aiModelSave(model: AiModelInput): Promise<AiSettings> {
  return invoke<AiSettings>("ai_model_save", { model });
}

export function aiModelDelete(modelId: string): Promise<AiSettings> {
  return invoke<AiSettings>("ai_model_delete", { model_id: modelId });
}

export function aiSetActive(modelId: string): Promise<AiSettings> {
  return invoke<AiSettings>("ai_set_active", { model_id: modelId });
}

/** Asks the model server which models it offers. */
export function aiModelsDiscover(model: AiModelInput): Promise<string[]> {
  return invoke<string[]>("ai_models_discover", { model });
}

export function aiSetCloudAllowed(id: ProjectId, allowed: boolean): Promise<ChatView> {
  return invoke<ChatView>("ai_set_cloud_allowed", { id, allowed });
}

export function aiChatGet(id: ProjectId): Promise<ChatView> {
  return invoke<ChatView>("ai_chat_get", { id });
}

/** Resolves when Aelo has answered. */
export function aiChatSend(id: ProjectId, text: string, context: ChatContext | null): Promise<ChatView> {
  return invoke<ChatView>("ai_chat_send", { id, text, context });
}

export function aiChatClear(id: ProjectId): Promise<ChatView> {
  return invoke<ChatView>("ai_chat_clear", { id });
}

/** The hidden values a Repeater send of `tab` would fill in, never the values. */
export function aiReferencesDescribe(id: ProjectId, tab: RepeaterTabView): Promise<AiFilledSecret[]> {
  return invoke<AiFilledSecret[]>("ai_references_describe", { id, tab });
}

/** Asks the project's hosted agent to stop its current turn. */
export function aiChatCancel(id: ProjectId): Promise<ChatView> {
  return invoke<ChatView>("ai_chat_cancel", { id });
}

/** Checks that the sandbox for the operator's own agents works here; each step really runs. */
export function aiAgentSandboxCheck(): Promise<SandboxStep[]> {
  return invoke<SandboxStep[]>("ai_agent_sandbox_check");
}

/** Ends the project's hosted agent and its sandbox. */
export function aiAgentStop(id: ProjectId): Promise<ChatView> {
  return invoke<ChatView>("ai_agent_stop", { id });
}

/** Resolves when the chat changes after `revision`, or after about 25 seconds. */
export function aiChatWatch(id: ProjectId, revision: number): Promise<ChatView> {
  return invoke<ChatView>("ai_chat_watch", { id, revision });
}

/** One exchange exactly as Aelo and outside agents are shown it. */
export function aiPreviewExchange(id: ProjectId, exchangeId: number): Promise<string> {
  return invoke<string>("ai_preview_exchange", { id, exchange_id: exchangeId });
}

/** Approval names the digest of what the card showed; a changed action is refused. */
export function aiActionDecide(
  id: ProjectId,
  actionId: number,
  digest: string,
  approve: boolean,
): Promise<ChatView> {
  return invoke<ChatView>("ai_action_decide", { id, action_id: actionId, digest, approve });
}

// Outside agents (MCP) see one shared project, chosen here.

export function agentShare(id: ProjectId | null): Promise<ProjectId | null> {
  return invoke<ProjectId | null>("agent_share", { id });
}

export function agentShared(): Promise<ProjectId | null> {
  return invoke<ProjectId | null>("agent_shared");
}

// Session handling (cookie jar, login macros, session rules).

export function sessionCookies(id: ProjectId): Promise<SessionCookie[]> {
  return invoke<SessionCookie[]>("session_cookies", { id });
}

export function sessionCookieSave(id: ProjectId, cookie: SessionCookie): Promise<SessionCookie[]> {
  return invoke<SessionCookie[]>("session_cookie_save", { id, cookie });
}

export function sessionCookieDelete(id: ProjectId, cookieId: number): Promise<SessionCookie[]> {
  return invoke<SessionCookie[]>("session_cookie_delete", { id, cookie_id: cookieId });
}

export function sessionCookiesClear(id: ProjectId): Promise<void> {
  return invoke<void>("session_cookies_clear", { id });
}

export function sessionMacros(id: ProjectId): Promise<SessionMacro[]> {
  return invoke<SessionMacro[]>("session_macros", { id });
}

export function sessionMacroSave(id: ProjectId, item: SessionMacro): Promise<SessionMacro[]> {
  return invoke<SessionMacro[]>("session_macro_save", { id, item });
}

export function sessionMacroDelete(id: ProjectId, macroId: number): Promise<SessionMacro[]> {
  return invoke<SessionMacro[]>("session_macro_delete", { id, macro_id: macroId });
}

export function sessionMacroRun(id: ProjectId, macroId: number): Promise<MacroRunReport> {
  return invoke<MacroRunReport>("session_macro_run", { id, macro_id: macroId });
}

export function sessionMacroCancel(id: ProjectId): Promise<void> {
  return invoke<void>("session_macro_cancel", { id });
}

export function sessionRules(id: ProjectId): Promise<SessionRule[]> {
  return invoke<SessionRule[]>("session_rules", { id });
}

export function sessionRuleSave(id: ProjectId, rule: SessionRule): Promise<SessionRule[]> {
  return invoke<SessionRule[]>("session_rule_save", { id, rule });
}

export function sessionRuleDelete(id: ProjectId, ruleId: number): Promise<SessionRule[]> {
  return invoke<SessionRule[]>("session_rule_delete", { id, rule_id: ruleId });
}
