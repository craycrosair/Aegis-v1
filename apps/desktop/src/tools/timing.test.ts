// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { exchangeCount } from "./HistoryView";
import { formatHold, holdFlag, serverMs, upstreamFlag } from "./timing";

describe("hold time (F-09)", () => {
  it("takes the operator's wait out of the server's time", () => {
    // The owner's case: held about 2.5 minutes, 162 s in total.
    expect(serverMs({ duration_ms: 162_000, hold_ms: 160_500 })).toBe(1_500);
    expect(serverMs({ duration_ms: 42, hold_ms: null })).toBe(42);
    expect(serverMs({ duration_ms: null, hold_ms: null })).toBeNull();
  });
  it("names a hold in words people read", () => {
    expect(formatHold(850)).toBe("850 ms");
    expect(formatHold(12_400)).toBe("12 s");
    expect(formatHold(160_500)).toBe("2 min 41 s");
    expect(formatHold(120_000)).toBe("2 min");
    expect(holdFlag({ hold_ms: null })).toBe("");
    expect(holdFlag({ hold_ms: 3_000 })).toBe("held 3 s");
  });
});

describe("History count (F-15)", () => {
  it("shows the query's total when the engine gave one", () => {
    expect(exchangeCount(119, 100, true)).toBe("119 exchanges");
    expect(exchangeCount(1, 1, false)).toBe("1 exchange");
    expect(exchangeCount(null, 100, true)).toBe("100+ exchanges");
    expect(exchangeCount(null, 7, false)).toBe("7 exchanges");
  });
});

describe("upstream proxy flag (ADR-0044)", () => {
  it("names the upstream that carried an exchange and nothing for a direct one", () => {
    expect(upstreamFlag({ upstream: "jump host" })).toBe("via jump host");
    expect(upstreamFlag({ upstream: null })).toBe("");
  });
});
