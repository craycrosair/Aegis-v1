# Review of `fcda69c`: What's new opens at its start, and names show hidden characters

Independent review, 23 December 2026, of `fcda69c` on `claude/project-thread-pvahr9`, built
on `970f815`. It is for the release after 0.12.1.

**Verdict: the What's new part passes. The names part needs N-1 fixed before a release.** The
escaping shows ordinary Persian, Urdu, Indic, Mongolian and emoji names as codes. N-2 and the
Info notes can follow.

Checked with:

- vitest: 726 passed;
- `tsc --noEmit`: clean;
- the desktop app built from `fcda69c` (`tauri build --no-bundle`), driven under Xvfb.

## 1. What's new

| Window | Opens at | Keyboard |
|---|---|---|
| 1100 x 720 | Its top: heading and first item in view (scrollTop 0 of 747, 603 visible) | Focus on the dialog. Down arrow scrolls 71 px, Page Down to the end; Tab goes to Got it, Shift+Tab back to the notes, Tab again to Got it; Enter on Got it closes and stores `0.12.1` |
| 1100 x 480 | Its top (397 visible) | as above |
| 760 x 480 | Its top | as above |

- **Screen readers.** The focused element is the dialog itself, named by its heading
  (`aria-labelledby`). The reading order is heading, items, "Also fixed", then Got it.
- **Visible focus (Info).** The dialog has no outline when focused. That is usual for a dialog
  container. I could not judge Got it's ring, because WebDriver keys may not count as keyboard
  use for `:focus-visible`.

## 2. The escaping is display only

Every new `visibleText` call is in text, a title, an `aria-label` or a placeholder. Two helpers
return escaped strings, `callbackSummary` and `scopeLine`, and both are used only as table cells
and lines. Nothing escaped reaches:

- a value, a key or a filter;
- the clipboard: Collaborator copies the raw `p.host`;
- an API call, an export or a search.

**Edit fields.** Settings > Project shows the name field holding the real name, with U+200C and
U+202E as characters, while the top bar shows codes.

**Deleting a project.** A name may now be typed as shown, and the window then sends the real name
(`typedNameMatches`). **Info:** the engine's own typed-name check now gets the window's copy, so it
no longer checks what the operator typed. The window still compares first, so a stray click
deletes nothing.

## 3. Places that were missed, and the test

The test reads the window's source with its types. It flags a property access to a field named
in `FIELDS`, declared in `bindings/`, that reaches JSX, a shown attribute or a table cell. I added
a probe file of nine patterns showing `Project.name`. The test found only one, the `.map` case.
It missed:

- destructuring (`const { name } = p`);
- a local variable (`const n = p.name`);
- a prop to one of the window's own components (`<Row text={p.name}>`);
- `String(p.name)`;
- `[p.name].join()`;
- `placeholder={p.name}`;
- `document.title`.

The toast case is covered differently: `toast.tsx`, `Menu.tsx` and `CommandPalette.tsx` escape
when they render.

**N-2, Low: real places it misses.** Text from outside Aegis is shown raw at:

- `HistoryView.tsx:564-565`: the Headers table, whose header names and values come from targets
  (a local type, so not seen);
- `ComparerView.tsx:242`: the compared text, where a hidden difference matters most;
- `ImportPanel.tsx:186`: the placeholder "Read from *file name*";
- `EnvironmentsPanel.tsx:23-29`: the error that quotes a refused variable name, shown when the
  name holds exactly such a character.

The commit's "found 109" stands, but a test "meant to find any missed one" does not. Either name
its limits (property access of binding fields only) or widen it, at least to identifiers
initialised from such a field and to the window's own text props.

## 4. Which characters, and joiners

`visibleText` is unchanged from `970f815`, so names now get exactly the set that Repeater and
the approval card already use. It covers:

- C0 and C1 controls;
- U+00AD, U+034F, U+061C, U+115F, U+1160, U+17B4, U+17B5, U+3164, U+FFA0;
- U+180B–180F (Mongolian variation selectors);
- U+200B–200F: zero-width space, **ZWNJ, ZWJ**, LRM and RLM;
- U+2028–202E: line and paragraph separators and the embeddings and overrides;
- U+2060–206F: word joiner, invisible operators and the isolates;
- U+FE00–FE0F (variation selectors), U+FEFF, U+FFF0–FFFB;
- U+1BCA0–1BCA3 and U+1D173–1D17A;
- **U+E0000–E0FFF (tags)**.

**N-1, Medium: ordinary names look broken.** Several of these are normal spelling:

| Name | Shown now |
|---|---|
| Persian `می‌خواهم` (ZWNJ, everyday Persian and Urdu) | `می\u{200C}خواهم` |
| Hindi `क्‍ष` (ZWJ for a half form) | `क्\u{200D}ष` |
| Malayalam `അവന്‍` (ZWJ for an older chillu) | `അവന്\u{200D}` |
| `❤️` (VS16) | `❤\u{FE0F}` |
| `1️⃣` (keycap) | `1\u{FE0F}⃣` |
| `👨‍👩‍👧` (ZWJ family) | `👨\u{200D}👩\u{200D}👧` |
| `🏴󠁧󠁢󠁥󠁮󠁧󠁿` (subdivision flag, tags) | `🏴\u{E0067}\u{E0062}…\u{E007F}` |

In the app I named a project `می‌خواهم ❤️` plus an RLO. The start screen, the project menu and
the status bar all showed `می\u{200C}خواهم ❤\u{FE0F} \u{202E}lab`. Codes inside right-to-left
text also read poorly.

**Recommendation.** Keep `visibleText` strict for the approval card, Repeater, raw messages, hosts,
addresses and paths. For plain name lists (projects, models, agents, environments, roles, macros,
proxies, tags, notes), use a `visibleName` that escapes the same set, with these exceptions:

- **ZWNJ and ZWJ** stay when the character before them (or before its mark, such as a virama) is a
  letter of a script that joins or forms conjuncts: Arabic, Syriac, Thaana, NKo, Mongolian, the
  Indic scripts, Sinhala, Khmer, Myanmar, Tibetan.
- **ZWJ** also stays between two `Extended_Pictographic` characters, allowing a VS16 or a skin
  modifier after the first.
- **VS15 and VS16** stay after an `Extended_Pictographic` character or a keycap base (`0-9 # *`).
- **Tags U+E0020–E007F** stay inside a sequence that starts with U+1F3F4.
- **U+180B–180F** stay after a Mongolian letter.

Everything else is still escaped:

- every direction control: U+061C, LRM and RLM, U+202A–202E, U+2066–2069;
- controls, separators, the zero-width space, the word joiner and invisible operators;
- the BOM, fillers, and a joiner between Latin letters, where it changes nothing seen and only
  makes look-alike names.

A prototype of this rule left all seven names above as written. It still escaped `corp` + U+202E + `evil`,
`co` + ZWJ + `rp` (ZWJ between Latin letters), a zero-width space, LRM and an isolate pair. Some fonts may
show a ZWNJ between two consonants with no visible effect, so two such names could look alike.
That is acceptable in a list, because the card and Repeater stay strict.

## 5. The conflict with `765j5h` (`8ae5e5d`)

The resolution the author describes is right:

- keep `import { visibleText } from "../../tools/text"` and
  `import { UPSTREAM_KIND_LABELS, upstreamAddress } from "../../upstreams"`;
- drop `KIND_LABELS`, which `07790ee` replaced with `UPSTREAM_KIND_LABELS` and `upstreamAddress`.

`describeProxy` then reads `visibleText(parts.join("; "))` with the new helpers. Every other hunk
merges by itself, `AeloPanel.tsx` and `UpstreamSection.test.tsx` included. The card's route line
from `07790ee` already escapes the name and address.

On the merged tree, `tsc` is clean and vitest passes 727 of 727. In one first full run,
`Projects.test.tsx` (keyboard reach) and `ProjectArchive.test.tsx` failed while a release build
used the CPU. Both passed alone and in a second full run. **Info:** they are timing-sensitive under
load.
