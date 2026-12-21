// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import type { IconName } from "../../ui/Icon";

export type SettingsSectionId =
  | "general"
  | "toolbar"
  | "aelo"
  | "project"
  | "limits"
  | "upstream"
  | "scope"
  | "security"
  | "integrations"
  | "data"
  | "advanced"
  | "about";

export interface SettingsSectionDef {
  id: SettingsSectionId;
  title: string;
  icon: IconName;
  keywords: string;
}

export const SETTINGS_SECTIONS: readonly SettingsSectionDef[] = [
  {
    id: "general",
    title: "General",
    icon: "settings",
    keywords: "appearance dark light day night theme density compact comfortable guidance hints aelo startup shortcuts panel width",
  },
  {
    id: "toolbar",
    title: "Tool bar",
    icon: "sidebar",
    keywords: "tools tool bar toolbar tabs order reorder move hide show customise customize",
  },
  {
    id: "aelo",
    title: "Aelo models",
    icon: "agent",
    keywords: "ai aelo chat model models ollama openai anthropic api key keyring local cloud assistant",
  },
  {
    id: "project",
    title: "Project",
    icon: "projects",
    keywords: "rename name created id identifier metadata",
  },
  {
    id: "limits",
    title: "Request limits",
    icon: "history",
    keywords: "rate per second host redirects timeout network limits",
  },
  {
    id: "upstream",
    title: "Upstream proxies",
    icon: "globe",
    keywords: "upstream proxy proxies socks socks5 http https chain jump host corporate network route rules password",
  },
  {
    id: "scope",
    title: "Scope",
    icon: "scope",
    keywords: "rules include exclude target revision",
  },
  {
    id: "security",
    title: "Security and privacy",
    icon: "lock",
    keywords: "safety mcp sandbox agent access privileges",
  },
  {
    id: "integrations",
    title: "Integrations",
    icon: "agent",
    keywords: "claude code antigravity agy mcp agent agents channel bridge listening disabled share",
  },
  {
    id: "data",
    title: "Data and storage",
    icon: "folder",
    keywords: "verify database integrity history count archive project location path export backup",
  },
  {
    id: "advanced",
    title: "Advanced",
    icon: "command",
    keywords: "diagnostics version scope revision agent channel detail",
  },
  {
    id: "about",
    title: "About",
    icon: "info",
    keywords: "aegis version authorised authorization build hash update",
  },
];

export function filterSettingsSections(query: string): readonly SettingsSectionDef[] {
  const normalized = query.trim().toLowerCase();
  if (normalized === "") {
    return SETTINGS_SECTIONS;
  }
  return SETTINGS_SECTIONS.filter((section) =>
    `${section.title} ${section.keywords}`.toLowerCase().includes(normalized),
  );
}
