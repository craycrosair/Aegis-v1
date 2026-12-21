// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// How the operator likes the window: theme, density, guidance, the Aelo panel's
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

/** How one table's columns are arranged: order, hidden ones and widths in pixels. */
export interface ColumnPrefs {
  order: string[];
  hidden: string[];
  widths: Record<string, number>;
}

export interface Preferences {
  theme: ThemePreference;
  density: Density;
  /** The Guidance layer: hints and concept notes beside the tools. */
  guidance: boolean;
  /** Text and controls scaled to this percentage (WCAG 1.4.4), one of TEXT_SIZES. */
  textSize: number;
  aeloWidth: number;
  /** The tool bar's order, as tool ids; tools it does not name keep their default place. */
  toolOrder: string[];
  /** Tools left off the tool bar; still reachable from Ctrl+K. */
  hiddenTools: string[];
  /** The tool rail shows icons only. Narrow windows show icons only either way. */
  railCollapsed: boolean;
  /** Splitter positions, in percent, by the splitter's id (for example "history.detail"). */
  splits: Record<string, number>;
  /** Table columns the operator arranged, by table id. */
  columns: Record<string, ColumnPrefs>;
  projects: Record<string, ProjectNav>;
}

export const STORAGE_KEY = "aegis.ui.v1";
/** The text sizes offered, in percent. 200 is the WCAG 1.4.4 bar. */
export const TEXT_SIZES = [90, 100, 110, 125, 150, 175, 200] as const;

/** The next size up (step 1) or down (step -1), staying within TEXT_SIZES. */
export function stepTextSize(size: number, step: 1 | -1): number {
  const i = TEXT_SIZES.indexOf(size as (typeof TEXT_SIZES)[number]);
  const from = i < 0 ? TEXT_SIZES.indexOf(100) : i;
  return TEXT_SIZES[Math.min(TEXT_SIZES.length - 1, Math.max(0, from + step))] ?? 100;
}
export const AELO_WIDTH_MIN = 320;
export const AELO_WIDTH_MAX = 720;
/** How many projects keep their remembered place. The oldest is dropped first. */
const MAX_PROJECTS = 50;

export const DEFAULT_PREFERENCES: Preferences = {
  theme: "night",
  density: "compact",
  guidance: true,
  textSize: 100,
  aeloWidth: 400,
  toolOrder: [],
  hiddenTools: [],
  railCollapsed: false,
  splits: {},
  columns: {},
  projects: {},
};

/** The narrowest and widest a splitter may sit, in percent of its pane. */
export const SPLIT_MIN = 10;
export const SPLIT_MAX = 90;
/** The narrowest and widest a column may be, in pixels. */
export const COLUMN_WIDTH_MIN = 40;
export const COLUMN_WIDTH_MAX = 1200;
/** At most this many splitters and tables keep their layout. */
const MAX_LAYOUT_KEYS = 64;

/** At most this many tool ids are kept in either list. */
const MAX_TOOL_IDS = 64;

/** Splitter positions kept only when they are numbers within the bounds. */
function splitMap(value: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  if (!isRecord(value)) return out;
  for (const [key, pct] of Object.entries(value).slice(0, MAX_LAYOUT_KEYS)) {
    if (shortString(key) === undefined || typeof pct !== "number" || !Number.isFinite(pct)) continue;
    out[key] = Math.min(SPLIT_MAX, Math.max(SPLIT_MIN, pct));
  }
  return out;
}

/** Column layouts, each field checked on its own; a bad width is dropped, not clamped to a guess. */
function columnMap(value: unknown): Record<string, ColumnPrefs> {
  const out: Record<string, ColumnPrefs> = {};
  if (!isRecord(value)) return out;
  for (const [table, raw] of Object.entries(value).slice(0, MAX_LAYOUT_KEYS)) {
    if (shortString(table) === undefined || !isRecord(raw)) continue;
    const widths: Record<string, number> = {};
    if (isRecord(raw.widths)) {
      for (const [col, w] of Object.entries(raw.widths).slice(0, MAX_TOOL_IDS)) {
        if (shortString(col) === undefined || typeof w !== "number" || !Number.isFinite(w)) continue;
        widths[col] = Math.round(Math.min(COLUMN_WIDTH_MAX, Math.max(COLUMN_WIDTH_MIN, w)));
      }
    }
    out[table] = { order: idList(raw.order), hidden: idList(raw.hidden), widths };
  }
  return out;
}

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
  return Math.round(Math.min(AELO_WIDTH_MAX, Math.max(AELO_WIDTH_MIN, value)));
}

function savedWidth(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value)
    ? clampWidth(value)
    : DEFAULT_PREFERENCES.aeloWidth;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function shortString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 && value.length <= 64 ? value : undefined;
}

/** Reads stored preferences, keeping each valid field and dropping the rest. */
export function parsePreferences(raw: string | null): Preferences {
  const fresh = (): Preferences => ({
    ...DEFAULT_PREFERENCES,
    toolOrder: [],
    hiddenTools: [],
    splits: {},
    columns: {},
    projects: {},
  });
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
    textSize: TEXT_SIZES.includes(data.textSize as never) ? (data.textSize as number) : DEFAULT_PREFERENCES.textSize,
    // Saved as kiroWidth before the assistant was renamed Aelo (0.12.0).
    aeloWidth: savedWidth(data.aeloWidth ?? data.kiroWidth),
    toolOrder: idList(data.toolOrder),
    hiddenTools: idList(data.hiddenTools),
    railCollapsed: data.railCollapsed === true,
    splits: splitMap(data.splits),
    columns: columnMap(data.columns),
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

/**
 * Puts the theme, density and text size on the root element. tokens.css reads
 * the first two; windowTheme.ts follows the text size into the window's page
 * zoom (CSS zoom on the page leaves container queries and viewport units
 * unscaled on WebKitGTK).
 */
export function applyPreferences(prefs: Preferences = current): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.dataset.theme = resolveTheme(prefs.theme);
  root.dataset.density = prefs.density;
  root.dataset.textSize = String(prefs.textSize);
  root.style.setProperty("--aelo-panel-width", `${prefs.aeloWidth}px`);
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

export function setPreference<K extends Exclude<keyof Preferences, "projects" | "splits" | "columns">>(
  key: K,
  value: Preferences[K],
): void {
  sync();
  const next = { ...current, [key]: key === "aeloWidth" ? clampWidth(value as number) : value };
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
    railCollapsed: current.railCollapsed,
    splits: current.splits,
    columns: current.columns,
    projects: current.projects,
  });
}

/** Keeps one splitter's position. */
export function rememberSplit(id: string, pct: number): void {
  sync();
  const value = Math.min(SPLIT_MAX, Math.max(SPLIT_MIN, pct));
  if (current.splits[id] === value) return;
  save({ ...current, splits: { ...current.splits, [id]: value } });
}

/** Keeps one table's column layout. */
export function rememberColumns(table: string, layout: ColumnPrefs): void {
  sync();
  save({ ...current, columns: { ...current.columns, [table]: layout } });
}

/** Panel sizes and column layouts back to their defaults; nothing else changes. */
export function resetLayout(): void {
  sync();
  save({ ...current, splits: {}, columns: {} });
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
