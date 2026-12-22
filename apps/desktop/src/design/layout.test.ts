// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The responsive grammar lives in ui/layout.ts; CSS cannot import it, so every
// width in an @media or @container rule must be one of its breakpoints (as a
// min-width) or one pixel below it (as a max-width).
import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BREAKPOINTS, breakpointFor, layoutFor, useViewport, useWorkWidth } from "../ui/layout";

const sheets = import.meta.glob(["../**/*.css"], { query: "?raw", import: "default", eager: true }) as Record<
  string,
  string
>;

/** The declarations of the first rule whose selector is exactly `selector`. */
function rule(selector: string): string {
  const css = Object.values(sheets).join("\n").replace(/\/\*[\s\S]*?\*\//g, "");
  const found = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].find((m) => m[1]?.trim() === selector);
  if (found === undefined) throw new Error(`no rule for ${selector}`);
  return found[2] ?? "";
}

describe("scrolling stays inside", () => {
  // Text for screen readers is positioned absolutely. In a list that is not
  // itself a positioned box it is measured from the window, so a long chat
  // made the whole window scroll and left it blank (owner test, 0.12.0).
  it("clips the shell, so neither the wheel, focus nor script can move it", () => {
    expect(rule(".app-shell")).toMatch(/overflow: clip/);
    expect(rule(".app-shell")).toMatch(/position: relative/);
    expect(rule('.main-pane[data-ws="true"]')).toMatch(/overflow: clip/);
  });

  it("measures hidden labels from the box that scrolls them", () => {
    for (const scroller of [".main-pane", ".aelo-log", ".aelo-options", ".aelo-waiting-list"]) {
      expect(rule(scroller), scroller).toMatch(/overflow(-y)?: auto/);
      expect(rule(scroller), scroller).toMatch(/position: relative/);
    }
    for (const chat of [".aelo-log", ".aelo-waiting-list"]) expect(rule(chat)).toMatch(/overscroll-behavior: contain/);
  });
});

describe("large text and small windows", () => {
  // Owner's screen at 200% text: a 1100x720 window measures 550x360 here.
  it("keeps the panes at a height that can be read and lets the tool scroll", () => {
    expect(rule(".ws")).toMatch(/overflow-y: auto/);
    expect(rule(".ws")).toMatch(/position: relative/);
    expect(rule(".ws > .ws-body")).toMatch(/flex: 1 0 \d{3}px/);
    expect(rule('.ws > .ws-body > .split[data-dir="column"]:not(.split-single)')).toMatch(/flex-basis: 3\d\dpx/);
  });

  it("stacks what would be a sliver, and wraps the status bar", () => {
    expect(rule('.main-pane[data-work="narrow"] :is(.sequencer-grid, .crawl-grid)')).toMatch(/grid-template-columns: minmax\(0, 1fr\)/);
    expect(rule(".status-bar-group")).toMatch(/flex-wrap: wrap/);
    expect(rule(".app-shell")).toMatch(/minmax\(var\(--statusbar-height\), auto\)/);
  });

  it("never squeezes the preview of what Aelo sees", () => {
    expect(rule(".aelo-preview")).toMatch(/flex-shrink: 0/);
  });
});

describe("responsive grammar", () => {
  it("uses only the breakpoints in layout.ts", () => {
    const allowed = new Set<number>();
    for (const w of Object.values(BREAKPOINTS)) {
      allowed.add(w);
      allowed.add(w - 1);
    }
    const stray: string[] = [];
    for (const [file, css] of Object.entries(sheets)) {
      for (const m of css.matchAll(/@(?:media|container)[^{]*?\((min|max)-width:\s*(\d+)px\)/g)) {
        const [, kind, n] = m;
        const w = Number(n);
        const ok = kind === "min" ? Object.values(BREAKPOINTS).includes(w as never) : allowed.has(w) && !Object.values(BREAKPOINTS).includes(w as never);
        if (!ok) stray.push(`${file}: ${kind}-width ${w}px`);
      }
    }
    expect(stray).toEqual([]);
    expect(Object.keys(sheets).length).toBeGreaterThan(3);
  });

  it("names the breakpoint a width has reached", () => {
    expect(breakpointFor(1024)).toBe("compact");
    expect(breakpointFor(1366)).toBe("standard");
    expect(breakpointFor(1600)).toBe("wide");
    expect(breakpointFor(1920)).toBe("xl");
    expect(breakpointFor(800)).toBeNull();
  });

  it("gives tools the whole area and keeps reading screens at a measure", () => {
    for (const tool of ["proxy", "repeater", "intruder", "scanner", "comparer", "decoder", "logger", "organizer"]) {
      expect(layoutFor(tool)).toBe("workspace");
    }
    expect(layoutFor("target", "sitemap")).toBe("workspace");
    expect(layoutFor("target", "scope")).toBe("page");
    for (const page of ["dashboard", "projects", "agents", "settings", "setup"]) expect(layoutFor(page)).toBe("page");
  });

  it("measures sizes in script, not in @media or @container rules or viewport units", () => {
    // WebKitGTK can leave @media stale after a resize, and at a text size above
    // 100% counts device pixels in @container queries and vh/vw (layout.ts).
    const found: string[] = [];
    for (const [file, css] of Object.entries(sheets)) {
      for (const m of css.matchAll(/@media[^{]*\((?:min|max)-(?:width|height):[^)]*\)/g)) found.push(`${file}: ${m[0]}`);
      for (const m of css.matchAll(/@container[^{]*/g)) found.push(`${file}: ${m[0]}`);
      for (const m of css.matchAll(/(?<![\w-])\d+(?:\.\d+)?v[hw]\b/g)) {
        if (!file.endsWith("tokens.css")) found.push(`${file}: ${m[0]}`);
      }
    }
    expect(found).toEqual([]);
  });
});

describe("window class", () => {
  afterEach(() => vi.restoreAllMocks());

  function size(width: number, height: number) {
    vi.spyOn(document.documentElement, "clientWidth", "get").mockReturnValue(width);
    vi.spyOn(document.documentElement, "clientHeight", "get").mockReturnValue(height);
  }

  it("follows the window as it is resized", () => {
    size(1024, 600);
    const { result } = renderHook(() => useViewport());
    expect(result.current).toEqual({ width: "compact", short: true });
    size(1600, 900);
    act(() => {
      window.dispatchEvent(new Event("resize"));
    });
    expect(result.current).toEqual({ width: "wide", short: false });
    size(900, 720);
    act(() => {
      window.dispatchEvent(new Event("resize"));
    });
    expect(result.current).toEqual({ width: "narrow", short: false });
  });
});

describe("work area class", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("starts measuring when the element mounts, not only on first render", () => {
    let report: ((entries: Array<{ contentRect: { width: number } }>) => void) | null = null;
    vi.stubGlobal(
      "ResizeObserver",
      class {
        constructor(cb: typeof report) {
          report = cb;
        }
        observe() {}
        disconnect() {}
      },
    );
    const { result, rerender } = renderHook(({ el }) => useWorkWidth(el), {
      initialProps: { el: null as HTMLElement | null },
    });
    expect(result.current).toBeNull();
    expect(report).toBeNull();
    rerender({ el: document.createElement("main") });
    act(() => report?.([{ contentRect: { width: 1700 } }]));
    expect(result.current).toBe("wide");
    act(() => report?.([{ contentRect: { width: 900 } }]));
    expect(result.current).toBe("narrow");
  });
});
