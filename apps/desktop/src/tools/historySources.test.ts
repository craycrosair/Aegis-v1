// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { HISTORY_SOURCES, importedFlag } from "./historySources";

describe("what HTTP history lists", () => {
  it("takes proxied and imported traffic, and flags the imported", () => {
    expect(HISTORY_SOURCES).toEqual(["proxy", "import"]);
    expect(importedFlag({ source: "import" })).toBe("imported");
    expect(importedFlag({ source: "proxy" })).toBe("");
    expect(importedFlag({ source: "repeater" })).toBe("");
  });
});
