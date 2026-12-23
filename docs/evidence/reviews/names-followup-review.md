# Review of `5f494be`: visibleName, and the places `fcda69c` missed

Independent review, 23 December 2026, of `5f494be` and the merge before it (`a4e72ee`, which
brings `765j5h` at `8ae5e5d` into `claude/project-thread-pvahr9`). It is for the release after
0.12.1 and follows up N-1 and N-2 of `names-and-whatsnew-review.md`.

**Verdict: pass, with one Low finding.** `tsc` is clean and vitest passes 733.

## visibleName

`visibleName` was run in vitest on the names of the earlier record and on hostile mixes.

**Real spelling is kept:**

- Persian `می‌خواهم`, Hindi `क्‍ष`, Malayalam `അവന്‍`;
- the family emoji, `❤️`, `1️⃣`, `👍🏽` and the England flag.

**Still shown as codes:**

- a right-to-left override, LRM, a zero-width space and an isolate pair;
- a joiner between Latin letters, and a joiner at the start;
- the second and later joiners of a run;
- a selector after a bare digit;
- tags without a flag, and a flag with no end tag;
- a CGJ before a joiner.

The author's stricter rules hold: tags count only inside a whole flag, and a selector after a
digit only in a keycap.

**L-1, Low: some joiners and tags still make look-alike names.** They are kept although nothing
of them shows:

- A ZWNJ at the end of an Arabic-script word: `سلام` + ZWNJ reads as `سلام`.
- A joiner between a letter of a joining script and a Latin letter: `ب` + ZWJ + `x`, `क` + ZWNJ +
  `x`.
- A ZWJ between two emoji that do not form one: 👍 + ZWJ + 👍 reads as `👍👍`.
- Tags inside a flag that spell any short word: U+1F3F4 + tags "hello" + the end tag passes
  `FLAG_PART` and shows as a plain black flag.

These matter only in lists: the approval card, Repeater, hosts and paths stay strict. The fixes:

- keep a joiner only when a letter or mark of a joining script stands on **both** sides, except a
  ZWJ after a virama at the end of a word, which Malayalam's older chillu needs;
- allow only the three subdivision flags that exist (`gbeng`, `gbsct`, `gbwls`).

## visibleText stays where it must

The approval card keeps `visibleText` for its title, request text, filled secrets, outcome,
author line and route (name and address). Repeater, raw messages, hosts and paths keep it too.
`visibleName` is used for names in lists, notices and the command palette.

**Info.** The toast uses `visibleName`, so a notice that quotes a host or path gets the softer
rule. Direction controls are still shown as codes there.

## The four places, Comparer, and deleting

- **History's Headers table** shows header names and values through `visibleText`.
- **Comparer** compares the real text and shows each part through `visibleText`.
- **Import's placeholder** "Read from *file name*" escapes the file name.
- **The refused variable name** in Environments' error escapes the name.
- **Deleting a project** sends what was typed. Only a typing equal to the shown name stands for
  the real name (`typedName`), so the engine's own check is of the typing again.

## names.test.ts

On the nine patterns from the first review, the test now catches:

- destructuring;
- a local variable;
- a prop to the window's own component;
- `String()` and `join()`;
- a placeholder;
- `document.title`;
- a `.map`.

It does not catch a field of a type outside `bindings/`, which its own text says it cannot see.

## The merge `a4e72ee`

Its only hand change is the `UpstreamSection.tsx` conflict. It keeps both imports and drops
`KIND_LABELS`, as recommended in the first review. Every other file merged by itself.

## Delta: `5d467b5` (the fix for L-1)

**Pass.** `tsc` is clean and vitest passes 734.

I ran the same 36 names through `visibleName` twice, with the same result each time:

- in vitest (Node 22);
- inside the installed Aegis window's own web view (WebKitGTK 2.52.6 on Ubuntu 24.04). For this,
  `text.ts` was bundled with esbuild and run through WebDriver.

**Ordinary spelling is kept**, next to digits and punctuation too:

| Script | Names |
|---|---|
| Persian | `می‌خواهم`, `کتاب‌ها`, `(کتاب‌ها)2` |
| Urdu | `اہل‌کار` |
| Hindi | a half form with ZWJ, ZWNJ against a conjunct, and a ZWJ after a virama at a word's end before a full stop |
| Marathi | eyelash ra `र्‍य` |
| Bengali | ya-phala `র‍্যাব`, and khanda ta at a word's end before a comma |
| Tamil | `க்‌ஷ` |
| Malayalam | `അവന്‍`, `അവന്‍1`, `എന്‍റെ` |
| Sinhala | `ශ්‍රී`, `ක්‍ය-2` |

**Emoji are kept:** family of four, heart on fire with and without VS16, rainbow flag, a woman
technologist with a skin tone, a kiss with two skin tones, a man running, red hair, and the
England flag.

**L-1's look-alikes now show as codes:**

- a ZWNJ at the end of an Arabic-script word;
- a joiner between an Arabic and a Latin letter;
- a joiner between a Devanagari and a Latin letter;
- a ZWJ after a Hindi virama followed by a Latin letter;
- a ZWNJ between Arabic and Devanagari letters;
- a ZWJ between two emoji that form no sequence;
- tags spelling "hello", and the tags of `usca`, which is not one of the three flags;
- a run of two ZWNJ: both show.

A right-to-left override still shows.

**The web view cannot throw on start.** The only new pattern that an engine may not know is
`\p{RGI_Emoji_ZWJ_Sequence}` with the `v` flag. It is built with `new RegExp` inside a
`try`/`catch`, so an engine that lacks either gets `null`, and the module still loads. WebKitGTK
2.52.6 knows both: the pattern matched the family emoji there. The other patterns are `/u`
literals with long-standing properties:

- `\p{L}`, `\p{M}`, `\p{Extended_Pictographic}`, `\p{Emoji_Modifier}`, `\p{Emoji_Presentation}`
  and `\p{Script=Mongolian}`;
- the eighteen `\p{Script=…}` patterns, made with `new RegExp` once, by valid script names.

WebKitGTK understood all of these before Debian 12. I could not run an older WebKitGTK here.

**Info.** In a web view without the `v` flag, any two emoji may be joined, so `👍` + ZWJ + `👍`
passes there as the commit says. Direction controls are not affected.

**Flags and the copied host.** Tags are kept only for `gbeng`, `gbsct` and `gbwls`. The notice
after copying text, which may be a host, uses `visibleText`.
