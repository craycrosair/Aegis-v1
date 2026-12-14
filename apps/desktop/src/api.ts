import { invoke } from "@tauri-apps/api/core";
import type { AppInfo } from "./bindings/AppInfo";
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
