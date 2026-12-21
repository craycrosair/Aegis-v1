// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// design/tokens.json is made from tokens.css. When tokens.css changes, this
// fails until the file is written again with `npx vitest run src/design -u`.
import { describe, expect, it } from "vitest";
import { designTokens, type DesignToken, type TokenGroup } from "./designTokens";
import tokensCss from "./tokens.css?raw";

function at(doc: TokenGroup, path: string): DesignToken {
  let node: unknown = doc;
  for (const key of path.split(".")) node = (node as TokenGroup)[key];
  return node as DesignToken;
}

describe("design tokens file", () => {
  const doc = designTokens(tokensCss);

  it("types each value and keeps both themes", () => {
    expect(at(doc, "base.space-2")).toEqual({ $type: "dimension", $value: "8px" });
    expect(at(doc, "base.motion-enter")).toEqual({ $type: "duration", $value: "160ms" });
    expect(at(doc, "base.ease").$type).toBe("cubicBezier");
    expect(at(doc, "base.font-mono").$type).toBe("fontFamily");
    expect(at(doc, "theme.night.bg-app").$type).toBe("color");
    expect(at(doc, "theme.day.bg-app").$type).toBe("color");
    expect(at(doc, "reducedMotion.motion-enter").$value).toBe("0ms");
    expect(at(doc, "density.comfortable.row-height").$value).toBe("30px");
  });

  it("matches tokens.css", async () => {
    await expect(`${JSON.stringify(doc, null, 2)}\n`).toMatchFileSnapshot("./tokens.json");
  });
});
