// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Colours live in design/tokens.css only, so both themes and forced colours stay
// in step. Any hex or rgb() colour in another stylesheet, or a read of a custom
// property that nothing defines, fails here.
import { describe, expect, it } from "vitest";

// Every first-party stylesheet and source file, as text, keyed by its path
// relative to this folder ("../ui/Menu.tsx"). Generated bindings are left out.
const sources = import.meta.glob<string>(["../**/*.{css,ts,tsx}", "!../bindings/**", "!../**/*.test.{ts,tsx}"], {
  query: "?raw",
  import: "default",
  eager: true,
});

const css = Object.entries(sources).filter(([path]) => path.endsWith(".css"));
const code = Object.entries(sources);

describe("tokens only", () => {
  it("keeps every colour value in tokens.css", () => {
    expect(css.length).toBeGreaterThan(5);
    const offenders: string[] = [];
    for (const [file, raw] of css) {
      if (file === "./tokens.css" || file.endsWith("/design/tokens.css")) continue;
      const text = raw.replace(/\/\*[\s\S]*?\*\//g, "");
      for (const m of text.matchAll(/#[0-9a-f]{3,8}\b|rgba?\(/gi)) {
        offenders.push(`${file}: ${m[0]}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("spaces with the 4px scale, leaving only small optical nudges as raw pixels", () => {
    // Padding, margin and gap use --space-*; raw values are allowed only below
    // one step of the scale (1, 2, 3 and 6 px) for chips, badges and hairlines.
    const allowed = /^(0|auto|inherit|-?[1236]px|var\(--space-[0-9]+\)|calc\(.*\)|[0-9.]+(%|vh|vw))$/;
    const offenders: string[] = [];
    for (const [file, raw] of css) {
      if (file === "./tokens.css" || file.endsWith("/design/tokens.css")) continue;
      const text = raw.replace(/\/\*[\s\S]*?\*\//g, "");
      for (const m of text.matchAll(/^\s*((?:padding|margin|gap|row-gap|column-gap)[a-z-]*)\s*:\s*([^;]+);/gm)) {
        const value = (m[2] ?? "").replace(/\s*!important$/, "");
        for (const part of value.split(/\s+(?![^(]*\))/)) {
          if (!allowed.test(part)) offenders.push(`${file}: ${m[1] ?? ""}: ${value}`);
        }
      }
    }
    expect([...new Set(offenders)]).toEqual([]);
  });

  it("reads only custom properties that something defines", () => {
    const defined = new Set<string>();
    const read = new Map<string, string>();
    for (const [file, text] of code) {
      for (const m of text.matchAll(/(--[a-z0-9-]+)\s*:/g)) if (m[1]) defined.add(m[1]);
      // Set at run time through style.setProperty("--name", ...).
      for (const m of text.matchAll(/setProperty\(\s*"(--[a-z0-9-]+)"/g)) if (m[1]) defined.add(m[1]);
      for (const m of text.matchAll(/var\((--[a-z0-9-]+)/g)) {
        if (m[1] && !read.has(m[1])) read.set(m[1], file);
      }
    }
    expect(read.size).toBeGreaterThan(50);
    const missing = [...read].filter(([name]) => !defined.has(name)).map(([n, f]) => `${f}: ${n}`);
    expect(missing).toEqual([]);
  });
});
