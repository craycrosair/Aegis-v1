// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The tool bar: every tool is a top-level tab (D19), grouped by the stage of
// an engagement (docs/design/AEGIS_INFORMATION_ARCHITECTURE.md). The operator
// may reorder tools within their group and hide the ones they do not use
// (E4). A hidden tool stays one Ctrl+K search away; nothing is removed.
import type { IconName } from "./ui/Icon";

export type ToolView =
  | "dashboard"
  | "target"
  | "proxy"
  | "repeater"
  | "access"
  | "session"
  | "intruder"
  | "scanner"
  | "crawl"
  | "sequencer"
  | "collaborator"
  | "decoder"
  | "comparer"
  | "logger"
  | "organizer"
  | "projects"
  | "agents"
  | "settings";

export interface ToolTab {
  view: ToolView;
  label: string;
  icon: IconName;
  needsProject?: boolean;
  /** Starts a new group in the tab bar. */
  group?: boolean;
}

/**
 * The default order: overview, discover, test, analyse, utilities,
 * workspace. Ctrl+1 to Ctrl+9 reach the first nine shown.
 */
export const TOOL_TABS: readonly ToolTab[] = [
  { view: "dashboard", label: "Dashboard", icon: "dashboard" },
  { view: "target", label: "Target", icon: "target", needsProject: true, group: true },
  { view: "proxy", label: "Proxy", icon: "proxy", needsProject: true },
  { view: "crawl", label: "Crawl", icon: "globe", needsProject: true },
  { view: "repeater", label: "Repeater", icon: "repeater", needsProject: true, group: true },
  { view: "intruder", label: "Intruder", icon: "intruder", needsProject: true },
  { view: "access", label: "Access", icon: "lock", needsProject: true },
  { view: "session", label: "Session", icon: "session", needsProject: true },
  { view: "sequencer", label: "Sequencer", icon: "sequencer", needsProject: true },
  { view: "scanner", label: "Scanner", icon: "scanner", needsProject: true, group: true },
  { view: "collaborator", label: "Collaborator", icon: "callback", needsProject: true },
  { view: "logger", label: "Logger", icon: "history", needsProject: true },
  { view: "organizer", label: "Organizer", icon: "organizer", needsProject: true },
  { view: "decoder", label: "Decoder", icon: "decoder", group: true },
  { view: "comparer", label: "Comparer", icon: "comparer" },
  { view: "projects", label: "Projects", icon: "projects", group: true },
  { view: "agents", label: "Agents", icon: "agent" },
  { view: "settings", label: "Settings", icon: "settings" },
];

/** The stage each group stands for, in order. */
export const TOOL_GROUP_TITLES = ["Overview", "Discover", "Test", "Analyse", "Utilities", "Workspace"] as const;

/**
 * Tools that cannot be hidden: the way back to the overview, to projects and
 * to the place where tools are shown again.
 */
export const PINNED_TOOLS: ReadonlySet<ToolView> = new Set<ToolView>(["dashboard", "projects", "settings"]);

/** The default tools split into their groups. */
export function toolGroups<T extends { group?: boolean }>(tabs: readonly T[]): T[][] {
  const groups: T[][] = [];
  for (const tab of tabs) {
    const last = groups[groups.length - 1];
    if (last === undefined || tab.group === true) groups.push([tab]);
    else last.push(tab);
  }
  return groups;
}

/**
 * The groups in the operator's order. Within each group, tools named in
 * `order` come first in that order; any tool it does not name (one added in
 * a later version) keeps its default place after them. A tool can never
 * leave its group.
 */
export function orderedGroups<T extends { view: string; group?: boolean }>(
  tabs: readonly T[],
  order: readonly string[],
): T[][] {
  const rank = new Map(order.map((v, i) => [v, i]));
  return toolGroups(tabs).map((group) => {
    const named = group.filter((t) => rank.has(t.view)).sort((a, b) => (rank.get(a.view) ?? 0) - (rank.get(b.view) ?? 0));
    const rest = group.filter((t) => !rank.has(t.view));
    return [...named, ...rest];
  });
}

/**
 * The tool bar as shown: the operator's order, without hidden tools (pinned
 * ones always stay), with the group mark on the first tool shown in each
 * group after the first.
 */
export function arrangeTools<T extends { view: string; group?: boolean }>(
  tabs: readonly T[],
  order: readonly string[],
  hidden: readonly string[],
  pinned: ReadonlySet<string> = PINNED_TOOLS,
): T[] {
  const gone = new Set(hidden.filter((v) => !pinned.has(v)));
  const out: T[] = [];
  for (const group of orderedGroups(tabs, order)) {
    const shown = group.filter((t) => !gone.has(t.view));
    shown.forEach((t, i) => out.push({ ...t, group: out.length > 0 && i === 0 }));
  }
  return out;
}

/**
 * Moves one tool up (-1) or down (+1) within its group, and returns the full
 * order to keep. At the edge of its group the order is unchanged.
 */
export function moveTool<T extends { view: string; group?: boolean }>(
  tabs: readonly T[],
  order: readonly string[],
  view: string,
  by: -1 | 1,
): string[] {
  const groups = orderedGroups(tabs, order).map((g) => g.map((t) => t.view));
  for (const group of groups) {
    const at = group.indexOf(view);
    if (at === -1) continue;
    const to = at + by;
    if (to < 0 || to >= group.length) break;
    const moved = group[to];
    if (moved === undefined) break;
    group[to] = view;
    group[at] = moved;
    break;
  }
  return groups.flat();
}
