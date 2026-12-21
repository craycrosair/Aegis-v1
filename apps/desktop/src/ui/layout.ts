// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The workbench's responsive grammar, in one place. Every width decision in
// the shell and the tools reads these names. The shell's own rules (rail and
// top bar) read the window class that useViewport() writes on the shell as
// data-viewport and data-short; the tools' rules read the content area's
// class, data-work on the main pane (useWorkWidth). design/layout.test.ts
// checks that no stylesheet measures widths itself.
//
// Why not @media for the shell: on WebKitGTK (seen on 2.52 with software
// rendering under Xvfb) a window resize can leave viewport media queries
// evaluated for the old width until something else on the page changes,
// so the rail stayed icons-only in a 1600 px window. At a text size above 100%
// (a page zoom), container queries and viewport units also kept counting
// device pixels. An attribute written from the measured width has neither
// problem.
import { useEffect, useRef, useState, type RefObject } from "react";

/**
 * Where the layout changes, in CSS pixels. @media rules read them as window
 * widths (the shell: rail and top bar); @container rules read the same
 * numbers as widths of the content area, so a tool reflows when Aelo's panel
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

/** The window class the shell's rules read: a breakpoint, or narrow below `compact`. */
export type ViewportClass = Breakpoint | "narrow";

/** Windows shorter than this get the tighter rail (a 1024x600 laptop). */
export const SHORT_HEIGHT = 720;

/**
 * The window's size in CSS pixels. JavaScript sees the text size (page zoom)
 * divided out; WebKitGTK's viewport units and container queries do not, so
 * this also writes --vh and --vw for the stylesheets to use instead.
 */
function measureViewport(): { width: ViewportClass; short: boolean } {
  const el = document.documentElement;
  const w = el.clientWidth || window.innerWidth;
  const h = el.clientHeight || window.innerHeight;
  if (w > 0 && h > 0) {
    el.style.setProperty("--vw", `${w / 100}px`);
    el.style.setProperty("--vh", `${h / 100}px`);
  }
  return { width: breakpointFor(w) ?? "narrow", short: h < SHORT_HEIGHT };
}

/**
 * Keeps --vh and --vw current from the first paint, before any view mounts
 * (the start screen uses them too). Returns a function that stops.
 */
export function followViewportUnits(): () => void {
  const update = () => void measureViewport();
  update();
  window.addEventListener("resize", update);
  return () => window.removeEventListener("resize", update);
}

/**
 * The window's class, kept current on resize. Read from the laid-out root
 * element (and on the window's resize event), not from media queries. The
 * text size is a page zoom, so at 200% a 1920 px window measures 960 here.
 */
export function useViewport(): { width: ViewportClass; short: boolean } {
  const [state, setState] = useState(measureViewport);
  useEffect(() => {
    const update = () =>
      setState((prev) => {
        const next = measureViewport();
        return prev.width === next.width && prev.short === next.short ? prev : next;
      });
    window.addEventListener("resize", update);
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(update);
    observer?.observe(document.documentElement);
    update();
    return () => {
      window.removeEventListener("resize", update);
      observer?.disconnect();
    };
  }, []);
  return state;
}

/**
 * The class of an element's width (the content area), kept current as it
 * resizes, for the tools' rules that read `data-work`. Null until measured,
 * and where ResizeObserver does not exist (the unit tests). Takes the element
 * itself, not a ref, so it starts measuring when the element mounts (the main
 * pane appears only after the start screen).
 */
export function useWorkWidth(el: HTMLElement | null): ViewportClass | null {
  const [cls, setCls] = useState<ViewportClass | null>(null);
  useEffect(() => {
    if (el === null || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect.width;
      if (w !== undefined) setCls(breakpointFor(w) ?? "narrow");
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [el]);
  return cls;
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
