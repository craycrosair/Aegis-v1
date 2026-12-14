// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { describe, expect, it } from "vitest";
import type { IntruderConfig } from "./bindings/IntruderConfig";
import { configProblem, countPositions, MARKER, setsNeeded } from "./tools/IntruderView";

function config(over: Partial<IntruderConfig>): IntruderConfig {
  return {
    scheme: "https",
    host: "example.com",
    port: 443,
    http2: false,
    template: `GET /?q=${MARKER}x${MARKER} HTTP/1.1\r\nHost: example.com\r\n\r\n`,
    attack: "sniper",
    sets: [{ source: { kind: "list", items: ["a"] }, rules: [], url_encode: false }],
    grep: { matches: [], match_case: false, extracts: [], reflected: false },
    update_length: true,
    ...over,
  };
}

describe("Intruder helpers", () => {
  it("counts a position per pair of markers", () => {
    expect(countPositions("none here")).toBe(0);
    expect(countPositions(`a=${MARKER}1${MARKER}`)).toBe(1);
    expect(countPositions(`a=${MARKER}1${MARKER}&b=${MARKER}2${MARKER}`)).toBe(2);
    // An odd marker does not open a position.
    expect(countPositions(`a=${MARKER}1${MARKER}&b=${MARKER}`)).toBe(1);
  });

  it("uses one set for sniper and battering ram, one per position otherwise", () => {
    expect(setsNeeded("sniper", 3)).toBe(1);
    expect(setsNeeded("battering_ram", 3)).toBe(1);
    expect(setsNeeded("pitchfork", 3)).toBe(3);
    expect(setsNeeded("cluster_bomb", 2)).toBe(2);
    expect(setsNeeded("pitchfork", 0)).toBe(0);
  });

  it("accepts a well-formed attack", () => {
    expect(configProblem(config({}))).toBeNull();
  });

  it("asks for a host, a position and a non-empty set", () => {
    expect(configProblem(config({ host: "  " }))).toMatch(/host/i);
    expect(configProblem(config({ template: "GET / HTTP/1.1" }))).toMatch(/position/i);
    expect(
      configProblem(config({ sets: [{ source: { kind: "list", items: [] }, rules: [], url_encode: false }] })),
    ).toMatch(/no items/i);
  });

  it("rejects an out-of-range port and a zero step", () => {
    expect(configProblem(config({ port: 0 }))).toMatch(/port/i);
    expect(
      configProblem(
        config({
          sets: [{ source: { kind: "numbers", from: 1, to: 9, step: 0, hex: false, min_digits: 0 }, rules: [], url_encode: false }],
        }),
      ),
    ).toMatch(/step/i);
  });
});
