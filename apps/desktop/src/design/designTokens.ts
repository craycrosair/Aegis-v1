// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// tokens.css as a design-tokens file in the W3C Design Tokens Community Group
// format (WP-4.1), so design tools and other renderers can read the same
// values. tokens.css stays the single source: design/tokens.json is made from
// it and design/designTokens.test.ts fails when the two drift apart (run
// `npx vitest run src/design -u` to write it again after changing tokens.css).

export interface DesignToken {
  $value: string | string[] | number[];
  $type?: "color" | "dimension" | "duration" | "fontFamily" | "cubicBezier";
  $description?: string;
}

export type TokenGroup = { [name: string]: DesignToken | TokenGroup | string };

/** The body of the first rule whose selector starts at `selector`. */
function block(css: string, selector: string, from = 0): string {
  const start = css.indexOf(selector, from);
  if (start < 0) throw new Error(`tokens.css has no ${selector} block`);
  const open = css.indexOf("{", start);
  const close = css.indexOf("}", open);
  return css.slice(open + 1, close);
}

function declarations(body: string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  const clean = body.replace(/\/\*[\s\S]*?\*\//g, "");
  for (const m of clean.matchAll(/--([a-z0-9-]+):\s*([^;]+);/g)) {
    const [, name, value] = m;
    if (name !== undefined && value !== undefined) out.push([name, value.replace(/\s+/g, " ").trim()]);
  }
  return out;
}

/**
 * One CSS value as a token. A value that only names another custom property
 * becomes an alias to it in
 * `aliasGroup`; anything the format has no type for (shadows, translucent
 * fills that mix in another token) stays a plain CSS string.
 */
function token(value: string, aliasGroup: string): DesignToken {
  const alias = /^var\(--([a-z0-9-]+)\)$/.exec(value);
  if (alias?.[1] !== undefined) return { $value: `{${aliasGroup}.${alias[1]}}` };
  if (/^#[0-9a-f]{3,8}$/i.test(value) || /^rgba?\([^()]*\)$/i.test(value)) return { $type: "color", $value: value };
  if (/^-?\d+(\.\d+)?px$/.test(value)) return { $type: "dimension", $value: value };
  if (/^\d+(\.\d+)?ms$/.test(value)) return { $type: "duration", $value: value };
  const bezier = /^cubic-bezier\(([^)]*)\)$/.exec(value);
  if (bezier?.[1] !== undefined) return { $type: "cubicBezier", $value: bezier[1].split(",").map((n) => Number(n.trim())) };
  if (value.includes(",") && !value.includes("(")) {
    return { $type: "fontFamily", $value: value.split(",").map((f) => f.trim().replace(/^"|"$/g, "")) };
  }
  return { $value: value, $description: "A CSS value with no design-token type." };
}

function group(pairs: Array<[string, string]>, aliasGroup: string): TokenGroup {
  const out: TokenGroup = {};
  for (const [name, value] of pairs) out[name] = token(value, aliasGroup);
  return out;
}

/** The design-tokens document for the given tokens.css text. */
export function designTokens(css: string): TokenGroup {
  const reduced = css.slice(css.indexOf("@media (prefers-reduced-motion: reduce)"));
  return {
    $description:
      "Aegis design tokens, made from apps/desktop/src/design/tokens.css. Base holds type, space, size, radius and motion; each theme holds its colours; density and reduced motion hold what they change.",
    base: group(declarations(block(css, ":root {")), "base"),
    density: {
      comfortable: group(declarations(block(css, ':root[data-density="comfortable"]')), "base"),
    },
    theme: {
      night: group(declarations(block(css, ':root[data-theme="night"]')), "theme.night"),
      day: group(declarations(block(css, ':root[data-theme="day"]')), "theme.day"),
    },
    reducedMotion: group(declarations(block(reduced, ":root {")), "base"),
  };
}
