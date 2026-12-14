// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { invoke } from "@tauri-apps/api/core";
import type { AppInfo } from "./bindings/AppInfo";
import type { BrowserKind } from "./bindings/BrowserKind";
import type { BrowserStatus } from "./bindings/BrowserStatus";
import type { CaStatus } from "./bindings/CaStatus";
import type { ExchangeView } from "./bindings/ExchangeView";
import type { HeldDecision } from "./bindings/HeldDecision";
import type { HeldDetail } from "./bindings/HeldDetail";
import type { HeldItem } from "./bindings/HeldItem";
import type { HistoryPage } from "./bindings/HistoryPage";
import type { HistoryQuery } from "./bindings/HistoryQuery";
import type { ProxyStatus } from "./bindings/ProxyStatus";
import type { RepeaterResult } from "./bindings/RepeaterResult";
import type { RepeaterTabView } from "./bindings/RepeaterTabView";
import type { BridgeStatus } from "./bindings/BridgeStatus";
import type { Project } from "./bindings/Project";
import type { ProjectDetail } from "./bindings/ProjectDetail";
import type { ProjectId } from "./bindings/ProjectId";
import type { ProjectSettings } from "./bindings/ProjectSettings";
import type { ScopeRuleInput } from "./bindings/ScopeRuleInput";
import type { ScopeVerdict } from "./bindings/ScopeVerdict";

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

export function interceptList(id: ProjectId): Promise<HeldItem[]> {
  return invoke<HeldItem[]>("intercept_list", { id });
}

export function interceptGet(id: ProjectId, held: number): Promise<HeldDetail> {
  return invoke<HeldDetail>("intercept_get", { id, held });
}

export function interceptDecide(
  id: ProjectId,
  held: number,
  decision: HeldDecision,
): Promise<void> {
  return invoke<void>("intercept_decide", { id, held, decision });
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
