// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Holds both themes to WCAG 2.1 AA by reading the real token file: 4.5:1 for
// text, 3:1 for marks and control outlines (1.4.3 and 1.4.11). A token change
// that drops a pair below its bar fails here, not on someone's screen.
import { describe, expect, it } from "vitest";
import tokensCss from "./tokens.css?raw";

type Theme = Record<string, string>;

function block(selector: string): string {
  const start = tokensCss.indexOf(selector);
  if (start < 0) throw new Error(`no block ${selector}`);
  const open = tokensCss.indexOf("{", start);
  const close = tokensCss.indexOf("}", open);
  return tokensCss.slice(open + 1, close);
}

function declarations(body: string): Theme {
  const out: Theme = {};
  for (const m of body.matchAll(/(--[a-z0-9-]+):\s*([^;]+);/g)) {
    const [, name, value] = m;
    if (name && value) out[name] = value.trim();
  }
  return out;
}

function resolve(theme: Theme, name: string): string {
  let value = theme[name];
  for (let i = 0; value && i < 4; i += 1) {
    const ref = /^var\((--[a-z0-9-]+)\)$/.exec(value);
    if (!ref?.[1]) break;
    value = theme[ref[1]];
  }
  if (!value || !/^#[0-9a-f]{6}$/i.test(value)) {
    throw new Error(`${name} is not a plain hex colour: ${String(value)}`);
  }
  return value;
}

function luminance(hex: string): number {
  const channel = (i: number) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const night = declarations(block(':root,\n:root[data-theme="night"]'));
const day = declarations(block(':root[data-theme="day"]'));

const SURFACES = [
  "--bg-app",
  "--bg-sidebar",
  "--bg-topbar",
  "--bg-surface",
  "--bg-raised",
  "--bg-code",
  "--bg-hover",
  "--bg-active",
  "--bg-selected",
];
const SEVERITIES = ["high", "medium", "low", "info"];
const HIGHLIGHTS = ["red", "orange", "yellow", "green", "cyan", "blue", "pink", "gray"];

// [foreground, background, minimum ratio]
function pairs(): Array<[string, string, number]> {
  const list: Array<[string, string, number]> = [];
  for (const bg of SURFACES) {
    for (const fg of ["--text-primary", "--text-secondary", "--text-tertiary", "--status-muted"]) {
      list.push([fg, bg, 4.5]);
    }
  }
  for (const bg of ["--bg-app", "--bg-sidebar", "--bg-surface", "--bg-raised", "--bg-code"]) {
    list.push(["--accent-text", bg, 4.5]);
    list.push(["--status-ok", bg, 4.5]);
    list.push(["--status-error", bg, 4.5]);
    list.push(["--text-error", bg, 4.5]);
    list.push(["--border-control", bg, 3]);
  }
  list.push(["--text-on-accent", "--accent", 4.5]);
  list.push(["--text-on-accent", "--accent-hover", 4.5]);
  list.push(["--caution-text", "--caution-bg", 4.5]);
  list.push(["--text-on-caution", "--caution", 4.5]);
  list.push(["--text-error", "--bg-error", 4.5]);
  for (const sev of SEVERITIES) {
    for (const bg of ["--bg-surface", "--bg-raised", "--bg-selected", "--bg-hover", `--sev-${sev}-bg`]) {
      list.push([`--sev-${sev}`, bg, 4.5]);
    }
  }
  for (const hl of HIGHLIGHTS) {
    for (const bg of ["--bg-surface", "--bg-raised", "--bg-selected"]) {
      list.push([`--hl-${hl}`, bg, 3]);
    }
  }
  for (const syn of ["--syn-method", "--syn-header-name", "--syn-header-value", "--syn-status-ok", "--syn-status-redirect", "--syn-status-error"]) {
    list.push([syn, "--bg-code", 4.5]);
    list.push([syn, "--bg-surface", 4.5]);
  }
  for (const bg of ["--diff-add-bg", "--diff-add-strong-bg"]) {
    list.push(["--status-ok", bg, 4.5]);
    list.push(["--text-primary", bg, 4.5]);
  }
  for (const bg of ["--diff-del-bg", "--diff-del-strong-bg"]) {
    list.push(["--text-error", bg, 4.5]);
    list.push(["--text-primary", bg, 4.5]);
  }
  return list;
}

describe.each([
  ["Night", night],
  ["Day", day],
])("%s theme contrast", (_name, theme) => {
  it.each(pairs())("%s on %s is at least %s:1", (fg, bg, min) => {
    const ratio = contrast(resolve(theme, fg), resolve(theme, bg));
    expect(ratio).toBeGreaterThanOrEqual(min);
  });
});

describe("theme coverage", () => {
  it("defines every colour token in both themes", () => {
    const nightColours = Object.keys(night).sort();
    const dayColours = Object.keys(day).sort();
    expect(dayColours).toEqual(nightColours);
  });

  it("knows the contrast of black on white", () => {
    expect(contrast("#000000", "#ffffff")).toBeCloseTo(21, 5);
  });
});
