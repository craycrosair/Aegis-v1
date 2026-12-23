// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { visibleName, visibleText } from "./text";

const ZWNJ = "\u200c";
const ZWJ = "\u200d";
const VS16 = "\ufe0f";
const tags = (s: string) => [...s].map((c) => String.fromCodePoint(0xe0000 + (c.codePointAt(0) ?? 0))).join("");
const FLAG = "\u{1f3f4}";
const END = "\u{e007f}";

describe("visibleName", () => {
  it("leaves names as they are written in every script and with emoji", () => {
    const names = [
      `می${ZWNJ}خواهم`, // Persian
      `آزمایش${ZWNJ}ها`, // Persian
      `क्${ZWJ}ष`, // Hindi, a half form
      `अवन${ZWNJ}ति`, // Hindi
      `അവന്${ZWJ}`, // Malayalam, an older chillu
      `ক্${ZWNJ}ষ`, // Bengali
      `ක්${ZWJ}ෂ`, // Sinhala
      `র${ZWJ}্যাব`, // Bengali, a joiner before the virama
      `അവന്${ZWJ} ലാബ്`, // Malayalam, at the end of a word but not of the name
      "\u1820\u180b\u1828\u180e\u1820", // Mongolian, a variation and a vowel separator
      `❤${VS16}`,
      `❤${VS16}${ZWJ}🔥`,
      `1${VS16}\u20e3 #${VS16}\u20e3`,
      `👨${ZWJ}👩${ZWJ}👧`,
      `👩🏽${ZWJ}💻`,
      `🏴${ZWJ}☠${VS16}`,
      `❤${ZWJ}🔥`, // written without the selector
      `🧑🏽${ZWJ}❤${VS16}${ZWJ}💋${ZWJ}🧑🏻`,
      `🏳${VS16}${ZWJ}🌈👍`,
      `🕵🏽${ZWJ}♀${VS16}`,
      `${FLAG}${tags("gbeng")}${END}`,
      `${FLAG}${tags("gbsct")}${END}${FLAG}${tags("gbwls")}${END}`,
      "shop.example, Zürich 日本 עברית",
    ];
    for (const name of names) expect(visibleName(name)).toBe(name);
    // The strict one still shows what they hold.
    for (const name of names.slice(0, -1)) expect(visibleText(name)).not.toBe(name);
  });

  it("shows every character that hides or turns text, in any script", () => {
    const cases: Array<[string, string]> = [
      ["corp\u202eevil", "corp\\u{202E}evil"],
      ["a\u2066b\u2069c", "a\\u{2066}b\\u{2069}c"],
      ["a\u200eb\u200fc\u061cd", "a\\u{200E}b\\u{200F}c\\u{061C}d"],
      ["a\u200bb\u2060c\ufeffd", "a\\u{200B}b\\u{2060}c\\u{FEFF}d"],
      ["a\u00adb\u3164c\u0007", "a\\u{00AD}b\\u{3164}c\\u{0007}"],
      [`می\u202e${ZWNJ}`, "می\\u{202E}\\u{200C}"],
      [`❤${VS16}\u202elab`, `❤${VS16}\\u{202E}lab`],
      // A joiner where it changes nothing that is seen.
      [`co${ZWJ}rp`, "co\\u{200D}rp"],
      [`co${ZWNJ}rp`, "co\\u{200C}rp"],
      [`می${ZWNJ}${ZWNJ}خ`, "می\\u{200C}\\u{200C}خ"],
      [`سلام${ZWNJ}`, "سلام\\u{200C}"],
      [`سلام${ZWNJ} دنیا`, "سلام\\u{200C} دنیا"],
      [`سلام${ZWJ}`, "سلام\\u{200D}"],
      [`ب${ZWJ}x`, "ب\\u{200D}x"],
      [`x${ZWNJ}ب`, "x\\u{200C}ب"],
      [`क${ZWNJ}x`, "क\\u{200C}x"],
      [`क्${ZWJ}x`, "क्\\u{200D}x"],
      [`क${ZWJ}ب`, "क\\u{200D}ب"],
      [`क${ZWJ}`, "क\\u{200D}"],
      [`அ்${ZWJ}`, "அ்\\u{200D}"],
      // Two emoji that no joiner makes one.
      [`👍${ZWJ}👍`, "👍\\u{200D}👍"],
      [`👨${ZWJ}👩${ZWJ}👧${ZWJ}🔥`, "👨\\u{200D}👩\\u{200D}👧\\u{200D}🔥"],
      [`👍${ZWJ}`, "👍\\u{200D}"],
      [`👨${ZWJ}a`, "👨\\u{200D}a"],
      [`👨${ZWNJ}👩`, "👨\\u{200C}👩"],
      [ZWJ, "\\u{200D}"],
      // A variation selector on a letter, a bare digit or another selector.
      [`a${VS16}`, "a\\u{FE0F}"],
      [`1${VS16}`, "1\\u{FE0F}"],
      [`❤${VS16}${VS16}`, `❤${VS16}\\u{FE0F}`],
      ["a\u180b", "a\\u{180B}"],
      // Tags outside a flag, after it, unfinished, or spelling something else.
      [`shop${tags("hi")}`, "shop\\u{E0068}\\u{E0069}"],
      [`${FLAG}${tags("gb")}`, `${FLAG}\\u{E0067}\\u{E0062}`],
      [`${FLAG}${tags("hello")}${END}`, `${FLAG}\\u{E0068}\\u{E0065}\\u{E006C}\\u{E006C}\\u{E006F}\\u{E007F}`],
      [`${FLAG}${tags("ab cd")}${END}`, `${FLAG}\\u{E0061}\\u{E0062}\\u{E0020}\\u{E0063}\\u{E0064}\\u{E007F}`],
      [`${FLAG}${tags("gbeng")}${END}${tags("x")}`, `${FLAG}${tags("gbeng")}${END}\\u{E0078}`],
    ];
    for (const [name, shown] of cases) expect(visibleName(name)).toBe(shown);
  });
});
