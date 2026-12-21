// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The workbench's responsive grammar, in one place. Every width decision in
// the shell and the tools reads these names; styles.css repeats the same
// numbers in its @media and @container rules (marked "layout.ts") because CSS
// cannot import them. design/layout.test.ts checks that the two agree.
import { useEffect, useRef, useState, type RefObject } from "react";

/**
 * Where the layout changes, in CSS pixels. @media rules read them as window
 * widths (the shell: rail and top bar); @container rules read the same
 * numbers as widths of the content area, so a tool reflows when Kiro's panel
 * opens beside it:
 * - below `compact`: one column, every split stacked;
 * - from `compact`: the rail shows icons only and splits may stand side by side;
 * - from `standard`: the rail shows labels;
 * - from `wide`: master and detail stand side by side;
 * - from `xl`: three panes where a tool has a third.
 */
export const BREAKPOINTS = {
  compact: 960,
  standard: 1280,
  wide: 1600,
  xl: 1920,
} as const;

export type Breakpoint = keyof typeof BREAKPOINTS;

/**
 * How wide a split must itself be before its panes stand side by side:
 * a list beside its detail, and two editors beside each other.
 */
export const SIDE_BY_SIDE = {
  masterDetail: 1300,
  editorPair: 900,
} as const;

/** The largest breakpoint a width has reached, or null below `compact`. */
export function breakpointFor(width: number): Breakpoint | null {
  if (width >= BREAKPOINTS.xl) return "xl";
  if (width >= BREAKPOINTS.wide) return "wide";
  if (width >= BREAKPOINTS.standard) return "standard";
  if (width >= BREAKPOINTS.compact) return "compact";
  return null;
}

/**
 * Page mode keeps prose at a readable measure; workspace mode gives a tool
 * the whole content area. Tools are workspaces; reading and settings screens
 * are pages.
 */
export type LayoutMode = "page" | "workspace";

const PAGE_VIEWS: ReadonlySet<string> = new Set(["dashboard", "projects", "agents", "settings", "setup"]);

export function layoutFor(view: string, subTab?: string): LayoutMode {
  if (PAGE_VIEWS.has(view)) return "page";
  // Scope is a form with prose; the site map beside it is a workspace.
  if (view === "target" && subTab === "scope") return "page";
  return "workspace";
}

/**
 * The width of an element, kept up to date as it resizes. Null until it is
 * measured, and always null where ResizeObserver does not exist (the unit
 * tests), so callers fall back to their default arrangement.
 */
export function useElementWidth<T extends HTMLElement>(): [RefObject<T | null>, number | null] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState<number | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (el === null || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect.width;
      if (w !== undefined) setWidth(Math.round(w));
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}
