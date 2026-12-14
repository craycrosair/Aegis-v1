// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import type { IconName } from "../../ui/Icon";

export type SettingsSectionId =
  | "general"
  | "project"
  | "limits"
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
    keywords: "interface level guided expert hints appearance dark theme density startup",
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
    keywords: "claude code mcp agent channel bridge listening disabled",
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
