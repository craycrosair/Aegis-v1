# Aegis 0.12.0: UI and UX review

Written by the design agent on 21 December 2026 for the work branch
`claude/project-thread-rweytu`. It covers the workbench layout, the responsive grammar, History's
columns, the shared editor, the resize fault, the visual audit and accessibility. It says what
was checked, how, and what is still open. It does not stand in for the owner's Kali test.

## How it was checked

- **Unit tests** (vitest, jsdom): every claim below that has a test names it. The whole UI suite
  passes on the pushed head.
- **A real Aegis window.** The desktop app was built from the branch (`cargo build -p
  aegis-desktop`) and run against the Vite dev server under Xvfb with xfwm4 compositing, on
  WebKitGTK 2.52.6 with software rendering (no GPU), Ubuntu 24.04. The window was resized with
  `xdotool` and captured with ImageMagick. This is close to the owner's machine (software
  rendering, X11, XFCE's window manager) but it is not that machine: it is not VMware, not Kali,
  and not WebKitGTK as Kali ships it.
- **Traffic in the screenshots** is from a throwaway `python3 -m http.server` on 127.0.0.1:8000,
  driven by `curl` through the proxy, in a project made for the review. None of it ships.
- The screenshots are in [`ui-review/night/`](ui-review/night/) and
  [`ui-review/day/`](ui-review/day/), with the same names in both themes. All show the
  assistant as Aelo except `night/stale-media-before-fix-1600x900.png`, which records the fault
  before its fix and still shows the old name, Kiro.

## Responsive checks

The six sizes from the owner's brief, in a real window. "Rows" counts the History rows fully
visible with the certificate notice open (no certificate made yet), counted on the screenshots.

Screenshot names are under `ui-review/night/` and `ui-review/day/`.

| Size | Rail | History | Path visible | Rows | Screenshot |
|---|---|---|---|---|---|
| 1024x600 | Icons; every tool fits without scrolling | Table; detail below when a row is chosen | Yes | 11 | `history-1024x600.png`, `intruder-1024x600.png` |
| 1100x720 | Icons | Table; detail below | Yes | 16 | `history-1100x720.png` |
| 1280x720 | Labels; every tool fits | Table; detail below | Yes | 16 | `history-1280x720.png`, `repeater-1280x720.png` |
| 1366x768 | Labels | Table, detail below | Yes | 18 | `history-1366x768.png`, `history-detail-1366x768.png`, `dashboard-1366x768.png` |
| 1600x900 | Labels | Table; with a row chosen, table and detail side by side (split width 1416 px) | Yes | 24 | `history-1600x900.png`, `scanner-1600x900.png` |
| 1920x1080 | Labels | Side by side; Flags, Tags and Comment shown | Yes | 30 (the window's bottom edge falls off the 1080 px virtual screen) | `history-1920x1080.png`, `history-detail-1920x1080.png`, `intruder-1920x1080.png` |

The brief asks for at least 14 History rows at 1280x720: there are 16 with the notice open. At
1024x600 there are 11; the notice wraps to two lines there and takes about 100 px, and it goes
away once a certificate is made. Side by side at 1600x900 was not captured with a row chosen;
it was at 1920x1080 and stacked at 1366x768.

At 200% text size a 1600x900 window lays out as 800x450: the narrow layout with the short rail
(`night/text-200-1600x900.png`). There History keeps #, Time, Method, Host, Path and Status; a
header that does not fit ends in an ellipsis instead of running under the column chooser.

## Findings from the owner's 0.11.0 test

| Finding | Before (0.11.0, owner's words shortened) | After | Test |
|---|---|---|---|
| F-04 resize | Narrowing to about 1024x600 and widening left the WebView at the smaller size with a dead, transparent region (VMware, software rendering) | Not reproduced here. A related WebKitGTK fault was: after a resize, `@media` rules sometimes stayed evaluated for the old width (`stale-media-before-fix-1600x900.png`: icon rail and collapsed chips in a 1600 px window). The shell no longer uses `@media` (see below). On VMware and VirtualBox displays Aegis now starts WebKitGTK with its DMA-BUF renderer off, the workaround Tauri's Linux guide gives for broken WebViews on such drivers; an operator's own setting wins | `renderer.rs` tests; `design/layout.test.ts` |
| F-07 History path | Path hidden at about 1100x720 while Mark, Tags, Comment and Flags stayed | Columns drop by priority, Path never; a column chooser shows, hides, orders and sizes columns and keeps them | `columnLayout.test.tsx` |
| F-08 editors | Intruder Positions and Sequencer Base request clipped at about 2 lines; the payload list did not take Enter | One message editor, at least 10 lines; the payload list keeps a trailing empty line, so Enter works | `MessageEditor.test.tsx`, `primaryAction.test.tsx` |

F-04 stays open until the owner repeats the resize on their VMware machine.

## Screen by screen

What changed in this round, by screen. "Seen" means checked in the real window.

| Screen | Before | After | Seen |
|---|---|---|---|
| Shell | Horizontal tool bar; tools capped to a page width | Compact top bar, a collapsible rail, the content area, a quiet status bar. Tools take the whole area; reading screens keep `--page-width` | Yes |
| History and Logger | Detail always took half the height, even with nothing chosen (the table showed half its rows) | With no row chosen the table takes the whole height; side by side from 1300 px of width | Yes |
| Repeater | Editors fixed in height | Shared editor, request and response side by side from 900 px | Yes |
| Intercept | Short text area | Shared editor filling its pane, Edited mark, Ctrl+Enter forwards | No (needs held traffic) |
| Intruder | Sections touching (Positions right under the target fields); selects as wide as the window and with no arrow | Space between sections; selects sized to their words with an arrow; from 1600 px of work area the request sits beside the payload sets and grep | Yes |
| Sequencer | Port alone on a row, base request clipped | Target fields on one row, number fields short; shared editor | Yes |
| Scanner | Padded twice; description pushed to the far edge. The new insertion-point choices (C2) sat in an unstyled box with a bright default border, each label running into the next checkbox; the new Active scan depth select had a label unlike the rest | Same padding as other tools; description under the title; insertion points as a labelled row with even spacing, and the depth select labelled the same way | Yes |
| Repeater toolbar | With no tabs, New tab floated in the middle of the toolbar | New tab follows the last tab | Yes |
| Every tool header | Long descriptions right-aligned beside the title | Under the title, left-aligned, at most 90 characters wide | Yes |
| Dashboard | Certificate notice wider than the page below it | Notice lines up with the page | Yes |
| Start screen | Radial gradient and glow; shield icon for scope | Flat graphite; a framed check for scope | Yes |
| Aelo panel | Electric blue glow on the button, input and model rows; halo on the mascot | No glows. Pending approval cards and the count on the Aelo button are amber; expired cards step back in grey; card headings are labels, not cyan | Panel yes; cards no (needs a model) |
| Settings | No text size | Text size, 90 to 200 percent | Yes |
| Content area measure | | Found in this run and fixed: the main pane's width class was never measured when a project was opened from the start screen, so tools kept their narrow arrangement at every width (`design/layout.test.ts` now covers an element that mounts later) | Yes |

## Brand

- Graphite surfaces in both themes; cyan for interaction and focus; amber for caution and for
  anything waiting on approval; green and red only for meaning.
- Removed: the mascot's glow, sheen, edge and halo tokens and every drop shadow and gradient they drew,
  and the endless pulse of the live dot.
- Contrast: every text pair at least 4.5:1 and every mark and outline at least 3:1 in both
  themes (`design/contrast.test.ts`; summary in `docs/design/AEGIS_DESIGN_SYSTEM.md`).
- Left as drawn: the mascot's own blue collar and rim, which are brand artwork.

## Accessibility

| Check | How | Result |
|---|---|---|
| Contrast, WCAG 1.4.3 and 1.4.11 | `contrast.test.ts`, both themes | Pass |
| Keyboard, every screen | `test/keyboardAudit.ts` via `Projects.test.tsx` on every tool and sub-tab; splitters, column chooser and editor have their own keyboard tests; a keyboard-only pass in the window (below) | Pass, after the fixes below |
| Text resize to 200%, WCAG 1.4.4 | Text size setting and Ctrl +, Ctrl -, Ctrl 0, as the WebView's page zoom (`window_zoom`); real window at 200% | **Did not pass in 0.12.0.** Only History at 1600x900 was looked at. At 200% in the default 1100x720 window Repeater's request and response were below the edge in panes that do not scroll, the status bar's text was cut, the scope button covered the project selector, and Crawl's and Sequencer's right-hand panels were a sliver (bug hunt of 22 December, U-17). Fixed for 0.12.1 and checked in a real window: Repeater, Logger, Sequencer and Crawl at 200% in 1100x720 and at 150% in 1024x600 |
| Reduced motion | Entrances are off under `prefers-reduced-motion`; nothing loops any more | Pass (by rule; not seen with the setting on) |
| Forced colours | Rules in `styles.css` and `ui/components.css` for selected and current states. Tried under Xvfb with `GTK_THEME=HighContrast`: WebKitGTK did not enter forced-colours mode (the current tool kept the theme's colours, not the system Highlight) | Not verified: needs a desktop where WebKitGTK reports `forced-colors: active` |
| Day theme | `contrast.test.ts`; every screenshot retaken in Day (`ui-review/day/`) | Pass; same layout as Night |
| Screen reader | | Not verified: an Orca pass is an owner-machine item |

## Keyboard-only pass

Done in the real window (1280x720, Night, the "UI review" project with 240 exchanges), with
the keyboard only: Tab and Shift+Tab through the start screen, the shell (top bar, rail,
status bar) and every top-level tab, plus the four Proxy sub-tabs, all eleven Settings
sections, the Aelo panel, the command palette, the History row menu (Shift+F10) and the
History filters. A temporary probe (not committed) printed the focused element at each step,
so order and reachability were read rather than guessed; the screenshots showed the ring.

What holds:

- **Order:** top bar, then the rail, then the work area, in reading order on every tab; toolbars
  read left to right and Shift+Tab walks them back.
- **Groups move by arrow keys with one tab stop:** the rail, every tab strip, the Settings
  sections, the request and response tabs, menus, and every table built on `DataTable` or
  `VirtualTable`. The rail and the Settings sections move focus with the arrows and open with
  Enter.
- **No traps:** every editor and text area lets Tab out (Intruder, Sequencer, Comparer, Decoder,
  Match and replace, Aelo). The only "extra" stop is WebKitGTK's own: after the last control,
  Tab leaves the web view once before coming back to the top bar.
- **Return of focus:** Escape on the command palette and on the row menu puts focus back where it
  was; leaving the archive import puts it back on Import archive.
- **Every action reachable:** each control a screen shows was reached by Tab or by the arrows in
  its group. The file pickers of Import traffic and Import archive are the desktop's own.

Fixed in this pass:

| Screen | What the keyboard met | Fix |
|---|---|---|
| Every filled primary button | The focus ring is the accent colour and sat inside the button, so on the accent fill it could not be seen (start screen Continue, Create certificate, Scan history) | The ring on a primary button is drawn in the button's own text colour, set 4 px in so a band of fill frames it (`styles.css`) |
| Every ticked checkbox and radio | Same cause: an accent ring inside an accent box | The ring is drawn 2 px outside small native controls |
| Menus | A focused menu item was only a faint fill on a raised surface | A 2 px accent edge on the focused item (`ui/components.css`) |
| Aelo panel edge | The width handle's focus fill was the faint accent | It takes the focus colour |
| Target, site map tree | Every node was two tab stops (its arrow and its name); with the tree open that is hundreds of stops | An ARIA tree with one tab stop: Up and Down move, Right opens a branch or goes into it, Left closes it or goes to its parent, Enter selects; the ring sits on the row |
| Target, endpoint list | Every row was its own button: up to 500 tab stops before the detail | The list is a `DataTable`: one stop, the arrows move the selection and show that endpoint's latest exchange, as in HTTP history. The URL column now takes the width the others leave |
| Aelo, Ctrl+L from inside | Closing the panel from its own text box left focus on nothing | Focus goes to the work area, as the panel's close button already did |

Tests: `tools.test.tsx` ("walks the tree and the endpoints with one tab stop each", which also
runs the keyboard audit) and `App.test.tsx` (Aelo closed from inside).

Seen and left as they are:

- The Settings tool bar list is three stops a tool (show, up, down): 54 for 18 tools. It is a
  short, finite editor, and each button names its tool.
- Opening History's filters keeps focus on Filters; the fields follow the rest of the tool bar,
  which is also where they sit on screen.

## Empty, loading and error states

Every top-level tab was opened in a new project with nothing in scope, no traffic and the proxy
off (1280x720, Night), and the loading and error texts were read in the code. Each empty screen
says what is missing, why, and the next step, and none shows an example value: the few
placeholders are formats ("404 or 4xx", "https://") or say what a blank field does.

Fixed:

| Screen | What it said | Now |
|---|---|---|
| HTTP history, empty | "Exchanges appear here as the proxy and Repeater send them", though History lists the proxy's traffic only | "In-scope traffic appears here as it passes through the proxy." |
| Logger, empty | The same line, though Logger lists every tool | Names every source Logger lists, each with the tool that made it |
| Scope, empty | The heading "Nothing is in scope" repeated as the first sentence | The text says what follows from it and where to add a rule |
| Dashboard | Said "nothing in scope" twice, in the Scope card and under Current project | Once, in the Scope card |
| Agents | Long tool names (`aegis_search_history`) ran into their descriptions | Every label list sizes its label column to its longest label (140 px to 40%) |
| Site map, empty | The Refresh button sat inside the sentence | It is the empty state's action |
| Crawl, Sequencer, Intruder | Empty-state headings ended in a full stop | No full stop, like the others |
| Intruder payload rules | The rule fields were named only by their placeholder | Each has a label ("Rule 1 match") |
| Projects | Every other project's Open was a filled button, competing with Create | A plain button on each row |

Loading and error states were read in the code rather than forced in the window: each loading
text says what it is reading ("Loading the site map…"), and failures show the engine's own message
(`formatError`) in a notice or a toast; the few that swallow an error say why in a comment (a
project switch whose failure shows in the opened tool, window colour and zoom calls). The
Collaborator panel's keyring error seen in this workspace is true here: no Secret Service runs
under Xvfb.

Found and passed to the Proxy owner: History lists the proxy's traffic only, so a file brought in
with History's own Import traffic does not show in History afterwards; it shows in Logger.

## Scanner: live progress and what became of an issue

Seen in the window on 48re2n 7baf58b (live progress e2b8c78, review fixes S-1 to S-4), with an
active scan of the "UI review" project's 240 recorded GET requests against the local lab server.
Screenshots: `ui-review/night/scanner-progress-1280x720.png` and
`ui-review/night/scanner-states-1280x720.png`.

- **Running scan:** one card under the actions, in place of two lines of text. It says the state
  (running, paused or stopping, with a green or amber mark), where the scan is in its list
  ("Request 34 of 240"), a bar of the requests finished, the counts as the engine reports them
  (probes sent, answered, refused by scope, failed, findings so far; refused and failed turn amber
  when not zero) and the request being probed, as text with hidden characters escaped. Nothing
  estimates time. The counts change twice a second, so only the state sentence is a live region;
  the bar's text carries the whole line of counts for a screen reader that asks.
- **Finished scan:** the summary takes the same card, marked Finished or Stopped, and counts
  probes, not requests: "Active scan of 240 requests: 520 probes answered." It used to say
  "520 answered", which read as more answers than requests.
- **While it runs**, the empty list no longer repeats what the card says.
- **What became of an issue:** a quiet tag beside the title in the list ("Dismissed", "Not found in
  last scan"), never a severity colour, and a dismissed row is one step dimmer. In the finding,
  the state is a framed line with its tag, date, what it means and Dismiss or Reopen on the right;
  an open issue carries an Open tag and "Found and not set aside." "Not found in last scan" still says that it
  is that scan's view only.
- **List beside a finding:** at 1280 px the list squeezed six columns into 700 px and the issue
  names were cut to a word. With a finding open the list keeps Severity, Issue and Where; origin,
  sightings and confidence are in the finding.
- Empty-state headings lose their full stops, as elsewhere.

## Non-printing characters in the message editor (review A-3)

The shared message editor (Repeater, Intercept, Intruder positions, Sequencer) and the read-only
message view (History, Logger, Site map, Scanner evidence and the other `HttpView` panes) drew
bidirectional overrides and zero-width characters as the browser renders them, so
`GET /file`, U+202E, `gpj.exe` could read as a path ending in `exe.jpg`.

- The editor's bar has a "¶" toggle, on by default. While the text is not being edited, each
  hidden character shows as its `\u{…}` code (the escape Aelo's cards use), on an amber ground.
  Focusing the text opens it for editing as it is; leaving it shows the codes again. When the text
  holds any, the toggle reads "¶ 2 non-printing" in amber in every mode, so they are never
  hidden without notice. Pretty view follows the toggle; Hex already shows bytes.
- The read-only view always shows the codes.
- Display only: the text area keeps the exact text, and what is sent, saved or copied from the
  data is unchanged (tested: the value and `onChange` carry the original characters).
- Screen readers: the coded view is named "…, non-printing characters shown as codes"; the toggle
  names the count.
- Screenshots: `ui-review/night/editor-nonprinting-1280x720.png` (codes) and
  `editor-nonprinting-editing-1280x720.png` (editing, the override reorders the line; the count
  stays on the toggle).

## Aelo: your agents, the picker, Cancel and Stop

Restyled on Trust's agent hosting after its fixes (kacl8s 4143db5, passed review). Screenshot:
`ui-review/night/aelo-agents-1280x720.png` (no agent installed in this workspace).

- **Your agents** (Aelo's options): one framed row per agent with its state on a tag in words:
  "Not installed" (grey, with the setup steps under it), "Not yet verified with Aegis" (amber,
  with a line saying what that means: Aegis has no recorded session with the agent in its tests,
  so it may not start or answer as expected, and the sandbox and approvals apply all the same) or
  "Found" (green). The sandbox explanation above the list is body size, not the small print it was.
- **Picker:** the warnings no longer squeeze the select. "Not yet verified with Aegis" and
  "Cloud models are off for this project" each take their own amber line under it, with what to
  do for the second.
- **Running agent:** a line of its own, "Antigravity is running in its sandbox", with a red Stop
  button; its tooltip says that Stop ends the agent and its sandbox and puts sharing back, and that
  the next message starts it again.
- **Cancel** in the "working…" line is a visible button, "Cancel this turn"; its tooltip says that
  the agent's waiting permission requests end and the agent stays running.
- **Aegis's own notices** in the conversation, such as "… has no modes Aegis can set, so it decides
  for itself when to ask …", are framed with an info mark and in body colour, so they read as
  Aegis speaking and are not lost as grey small print.
- Tested: the state tags in order, the setup and unverified notes, the warning under the picker,
  the framed notice, the running line and Stop, and the keyboard audit.

## Release-readiness pass

All 22 views (every tool, Target's and Proxy's sub-tabs, Projects, Agents and Settings) in the
"UI review" project at 1280x720 and 1920x1080, Night and Day, 88 screens.

- **"Kiro":** none left in the app. The name remains only where it is history: the Debian
  changelog of earlier releases, BRAND.md's note on the rename, and the settings migration that
  reads a width saved under the old name.
- **Fixed:**
  - Match and replace had a small section label where every other tab has a page title; it now
    has the same title and description as the other tools, with "Try the rules" as a section.
  - Intercept said "Nothing is held" twice, in the list and in the message pane; the list now says
    "Held messages are listed here."
  - Comparer showed an empty area under the two items; it now says the differences appear there as
    soon as either item has text.
- **Checked and left:** alignment, spacing and wording read consistently across both themes and
  sizes; no text is cut where it matters (long URLs and paths end in an ellipsis with the whole
  value in the row's detail). Scope and Settings put the project name in the title ("Scope — UI
  review"); the other tools do not name the project, which the top bar always shows. The
  Collaborator keyring error and the Agents channel's "XDG_RUNTIME_DIR is not set" are true in this
  workspace (no Secret Service, no runtime directory under Xvfb).

## WebKitGTK behaviour found

Both seen on WebKitGTK 2.52.6 with software rendering under Xvfb:

1. After some window resizes, viewport `@media` rules stayed evaluated for the old width until
   something else on the page changed; layout and container queries had followed the window.
2. With the page zoomed (text size above 100%), `@container` rules and `vh`/`vw` still counted
   device pixels, so a 960 px work area took the 1600 px layout and full-height panes grew past
   the window.

So the shell's window class (`data-viewport`, `data-short`), the content area's class
(`data-work`) and the `--vh` and `--vw` units are measured in script (`ui/layout.ts`), and
`design/layout.test.ts` fails if a stylesheet measures sizes itself.

## Not yet verified

These need the owner's machine or a desktop this workspace cannot provide:

- F-04 on the owner's VMware machine: narrow to about 1024x600 and widen again.
- An Orca pass.
- A forced-colours session (WebKitGTK under Xvfb does not enter forced-colours mode).

## Still open

- Intercept with held traffic and Aelo's approval cards with a model, seen in the window.
- Three panes at 1920 px and up: History shows table and detail; showing request and response
  side by side inside the detail is not done.
