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
