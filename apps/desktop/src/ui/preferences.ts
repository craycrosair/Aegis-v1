// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// How the operator likes the window: theme, density, guidance, the Kiro panel's
// width and, per project, which tool and sub-tab were open. UI state only. It
// lives in this machine's web storage under one key and never holds project
// data, scope, findings or secrets, so nothing here reaches the engine.
import { useSyncExternalStore } from "react";

export type ThemePreference = "night" | "day" | "system";
export type ResolvedTheme = "night" | "day";
export type Density = "compact" | "comfortable";

/** Where the operator was in one project, restored when it opens again. */
export interface ProjectNav {
  view?: string;
  proxyTab?: string;
  targetTab?: string;
}

export interface Preferences {
  theme: ThemePreference;
  density: Density;
  /** The Guidance layer: hints and concept notes beside the tools. */
  guidance: boolean;
  kiroWidth: number;
  /** The tool bar's order, as tool ids; tools it does not name keep their default place. */
  toolOrder: string[];
  /** Tools left off the tool bar; still reachable from Ctrl+K. */
  hiddenTools: string[];
  projects: Record<string, ProjectNav>;
}

export const STORAGE_KEY = "aegis.ui.v1";
export const KIRO_WIDTH_MIN = 320;
export const KIRO_WIDTH_MAX = 720;
/** How many projects keep their remembered place. The oldest is dropped first. */
const MAX_PROJECTS = 50;

export const DEFAULT_PREFERENCES: Preferences = {
  theme: "night",
  density: "compact",
  guidance: true,
  kiroWidth: 400,
  toolOrder: [],
  hiddenTools: [],
  projects: {},
};

/** At most this many tool ids are kept in either list. */
const MAX_TOOL_IDS = 64;

/** A list of distinct short strings, or an empty list. */
function idList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value.slice(0, MAX_TOOL_IDS)) {
    const id = shortString(item);
    if (id !== undefined && !out.includes(id)) out.push(id);
  }
  return out;
}

/** Row height in pixels for each density. Must match --row-height in tokens.css. */
export function rowHeightFor(density: Density): number {
  return density === "comfortable" ? 30 : 26;
}

function clampWidth(value: number): number {
  return Math.round(Math.min(KIRO_WIDTH_MAX, Math.max(KIRO_WIDTH_MIN, value)));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function shortString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 && value.length <= 64 ? value : undefined;
}

/** Reads stored preferences, keeping each valid field and dropping the rest. */
export function parsePreferences(raw: string | null): Preferences {
  const fresh = (): Preferences => ({ ...DEFAULT_PREFERENCES, toolOrder: [], hiddenTools: [], projects: {} });
  if (raw === null) return fresh();
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return fresh();
  }
  if (!isRecord(data)) return fresh();
  const projects: Record<string, ProjectNav> = {};
  if (isRecord(data.projects)) {
    for (const [id, nav] of Object.entries(data.projects).slice(-MAX_PROJECTS)) {
      if (!isRecord(nav) || id.length > 128) continue;
      const entry: ProjectNav = {};
      const view = shortString(nav.view);
      const proxyTab = shortString(nav.proxyTab);
      const targetTab = shortString(nav.targetTab);
      if (view) entry.view = view;
      if (proxyTab) entry.proxyTab = proxyTab;
      if (targetTab) entry.targetTab = targetTab;
      projects[id] = entry;
    }
  }
  return {
    theme: data.theme === "day" || data.theme === "system" ? data.theme : "night",
    density: data.density === "comfortable" ? "comfortable" : "compact",
    guidance: typeof data.guidance === "boolean" ? data.guidance : DEFAULT_PREFERENCES.guidance,
    kiroWidth:
      typeof data.kiroWidth === "number" && Number.isFinite(data.kiroWidth)
        ? clampWidth(data.kiroWidth)
        : DEFAULT_PREFERENCES.kiroWidth,
    toolOrder: idList(data.toolOrder),
    hiddenTools: idList(data.hiddenTools),
    projects,
  };
}

function storage(): Storage | null {
  try {
    return typeof window !== "undefined" ? window.localStorage : null;
  } catch {
    return null;
  }
}

function readRaw(): string | null {
  try {
    return storage()?.getItem(STORAGE_KEY) ?? null;
  } catch {
    return null;
  }
}

let lastRaw: string | null = readRaw();
let current: Preferences = parsePreferences(lastRaw);

/**
 * Picks up a change made outside this module (another window, or storage
 * cleared). Cheap: one string compare when nothing changed.
 */
function sync(): void {
  const raw = readRaw();
  if (raw === lastRaw) return;
  lastRaw = raw;
  current = parsePreferences(raw);
}
const listeners = new Set<() => void>();

function systemPrefersDay(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: light)").matches
  );
}

export function resolveTheme(theme: ThemePreference): ResolvedTheme {
  if (theme === "system") return systemPrefersDay() ? "day" : "night";
  return theme;
}

/** Puts the theme and density on the root element, where tokens.css reads them. */
export function applyPreferences(prefs: Preferences = current): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.dataset.theme = resolveTheme(prefs.theme);
  root.dataset.density = prefs.density;
  root.style.setProperty("--kiro-panel-width", `${prefs.kiroWidth}px`);
}

function emit(): void {
  applyPreferences(current);
  for (const listener of listeners) listener();
}

function save(next: Preferences): void {
  current = next;
  try {
    const raw = JSON.stringify(next);
    storage()?.setItem(STORAGE_KEY, raw);
    lastRaw = raw;
  } catch {
    // A full or blocked store keeps the change for this session only.
  }
  emit();
}

export function getPreferences(): Preferences {
  sync();
  return current;
}

export function setPreference<K extends Exclude<keyof Preferences, "projects">>(
  key: K,
  value: Preferences[K],
): void {
  sync();
  const next = { ...current, [key]: key === "kiroWidth" ? clampWidth(value as number) : value };
  save(next);
}

export function rememberProjectNav(projectId: string, nav: ProjectNav): void {
  sync();
  const before = current.projects[projectId] ?? {};
  const merged = { ...before, ...nav };
  if (
    merged.view === before.view &&
    merged.proxyTab === before.proxyTab &&
    merged.targetTab === before.targetTab
  ) {
    return;
  }
  const projects = { ...current.projects };
  delete projects[projectId];
  projects[projectId] = merged;
  const ids = Object.keys(projects);
  for (const id of ids.slice(0, Math.max(0, ids.length - MAX_PROJECTS))) delete projects[id];
  save({ ...current, projects });
}

export function projectNav(projectId: string): ProjectNav {
  sync();
  return current.projects[projectId] ?? {};
}

/** Back to defaults. Remembered places in projects and the tool bar are kept. */
export function resetPreferences(): void {
  sync();
  save({
    ...DEFAULT_PREFERENCES,
    toolOrder: current.toolOrder,
    hiddenTools: current.hiddenTools,
    projects: current.projects,
  });
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function usePreferences(): Preferences {
  return useSyncExternalStore(subscribe, getPreferences, getPreferences);
}

let watching = false;

/** Applies stored preferences and follows the system theme and other windows. */
export function startPreferences(): void {
  applyPreferences(current);
  if (watching || typeof window === "undefined") return;
  watching = true;
  if (typeof window.matchMedia === "function") {
    const query = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => {
      if (current.theme === "system") emit();
    };
    if (typeof query.addEventListener === "function") query.addEventListener("change", onChange);
  }
  window.addEventListener("storage", (event) => {
    if (event.key !== STORAGE_KEY) return;
    lastRaw = event.newValue;
    current = parsePreferences(event.newValue);
    emit();
  });
}

/** Re-reads storage and re-applies; for tests that change storage directly. */
export function reloadPreferences(): void {
  lastRaw = readRaw();
  current = parsePreferences(lastRaw);
  emit();
}
