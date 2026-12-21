# Aegis design system

Status: written by Claude on 15 December 2026 for the work branch; brand, layout and
accessibility sections updated for 0.12.0 on 21 December 2026. It extends
[`docs/ui/DESIGN_SYSTEM.md`](../ui/DESIGN_SYSTEM.md) and replaces nothing in it. The Kiro
identity, the app icon, the component list there, the interaction contracts and the
accessibility contracts (WP-UI-7) all still hold. This document adds the second theme,
density, the new tokens and the shared components built for the shell.

Everything here is in the code and covered by unit tests. Each section names its source file.
In 0.12.0 the workbench was also run in a real Aegis window (WebKitGTK 2.52.6, software
rendering, Xvfb with xfwm4) at the six review sizes; see
[`docs/releases/0.12.0/UI_UX_REVIEW.md`](../releases/0.12.0/UI_UX_REVIEW.md). The user has deferred
Kali runs until the app is useful to pentesters, so those checks stay open (see
[`QUALITY_GATE.md`](QUALITY_GATE.md)).

## Principles kept from the existing system

- Graphite surfaces (0.12.0). One interaction colour, cyan, for actions, selection, links and
  focus. Cyan fills carry dark text in Night and white text in Day.
- Amber means caution: restricted or risky settings, and anything waiting for the operator's
  approval (Kiro's pending cards and the count on the Kiro button).
- Green and red carry meaning only (success, failure, severity), never decoration.
- No gradients on content, no glass, no glows, no decorative shadows, no shields. Motion only
  explains a change of state; nothing pulses or loops.
- The desktop's own fonts. No web font is bundled (D15, CSP `font-src 'self'`).
- State is carried by an attribute and a shape or fill, never by colour alone.
- No inline `style` attribute in markup (CSP `style-src 'self'`). Sizes that change at run
  time are custom properties set through `style.setProperty`.

## Themes

Two themes, chosen by `data-theme` on `<html>`, set by `ui/preferences.ts`:

| Theme | Selector | `color-scheme` | Use |
|---|---|---|---|
| Night (default) | `:root`, `:root[data-theme="night"]` | dark | Long sessions, dim rooms; the 0.10.0 look, unchanged |
| Day | `:root[data-theme="day"]` | light | Bright rooms, screenshots for reports, projectors |

"Match the system" follows `prefers-color-scheme` and updates while the app is open.

Both theme blocks define the same set of custom properties. `design/contrast.test.ts` fails
if one has a key the other lacks.

## Density

`data-density` on `<html>`:

| Token | Compact (default) | Comfortable |
|---|---|---|
| `--control-height` | 28px | 32px |
| `--row-height` | 26px | 30px |
| `--tabbar-height` | 38px | 42px |

Type sizes do not change with density. `rowHeightFor()` in `ui/preferences.ts` gives the
virtualised tables the same row height as the CSS.

## Tokens added in this round

The groups in `docs/ui/DESIGN_SYSTEM.md` stay as they are. These were added to both themes:

| Group | Tokens | Replaces |
|---|---|---|
| Severity | `--sev-high`, `--sev-medium`, `--sev-low`, `--sev-info`, each with `-bg` | Hard-coded hex in the Scanner styles. There is no "critical": the engine has four levels. |
| Diff | `--diff-add-bg`, `--diff-del-bg`, `--diff-add-strong-bg`, `--diff-del-strong-bg` | `rgba()` in Comparer |
| Highlight | `--hl-red`, `--hl-orange`, `--hl-yellow`, `--hl-green`, `--hl-cyan`, `--hl-blue`, `--hl-pink`, `--hl-gray` | Hex in the History highlights |
| Caution fill text | `--text-on-caution` (0.12.0) | White text on amber, which failed AA in Night |
| Page width | `--page-width` (0.12.0) | The 1000 px reading width written twice in `styles.css` |
| Window units | `--vh`, `--vw` (0.12.0) | `vh` and `vw` in stylesheets; written from the measured window (see Layout grammar) |

0.12.0 removed `--kiro-glow`, `--kiro-sheen`, `--kiro-edge`, `--kiro-halo-sm` and
`--kiro-halo-lg` with the glows they drew.

The 17 reads of undefined `--ws-*` properties and one of `--text-muted` were mapped to
existing tokens (`--border-strong`, `--bg-selected`, `--text-tertiary`).

Two tests in the unit suite keep this true:

- `design/tokens-only.test.ts` fails on any hex or `rgb()`/`rgba()` colour in a stylesheet
  other than `design/tokens.css`. It also fails on any `var(--x)` read of a property that
  nothing defines.
- `design/contrast.test.ts` computes every listed pair from `tokens.css` itself.

## Tokens file for other tools

`apps/desktop/src/design/tokens.json` holds every token in the W3C Design Tokens Community
Group format: base, density, both themes and reduced motion, with references kept as aliases.
It is made from `tokens.css`, which stays the only source; `design/designTokens.test.ts` fails
when the two differ (`npx vitest run src/design -u` writes it again).

## Contrast

Computed from `design/tokens.css` with WCAG 2.x relative luminance. Each row is the lowest
ratio of that kind across the surfaces listed in `contrast.test.ts`. Text must reach 4.5:1
and marks or control outlines 3:1 (WCAG 1.4.3 and 1.4.11).

| Pair | Night | Day |
|---|---|---|
| primary text, lowest surface | 12.0 | 14.4 |
| secondary text, lowest surface | 7.2 | 8.2 |
| tertiary text, lowest surface | 5.5 | 5.4 |
| muted status, lowest surface | 4.8 | 4.9 |
| accent text on surface | 9.4 | 6.0 |
| on-accent text on accent | 8.6 | 5.8 |
| on-caution text on caution | 9.3 | 5.8 |
| caution text on caution fill | 8.8 | 7.5 |
| error text on error fill | 8.4 | 7.1 |
| error text on surface | 8.0 | 6.8 |
| success on surface | 10.3 | 5.9 |
| severity text, lowest of four, on surface | 7.7 | 6.4 |
| severity text on its own chip fill, lowest | 6.1 | 5.5 |
| HTTP syntax on code, lowest | 7.6 | 6.5 |
| control outline against surface (non-text) | 3.5 | 4.2 |
| focus ring against app (non-text) | 11.1 | 6.4 |
| highlight marks against surface (non-text), lowest | 4.8 | 3.5 |

Recomputed from the 0.12.0 tokens with the same formula as the test.
The test checks about 130 pairs per theme. This table is a summary of them.

## Shared components added

| Component | File | Contract |
|---|---|---|
| Preferences store | `ui/preferences.ts` | One versioned key (`aegis.ui.v1`) in local storage holding theme, density, guidance, Kiro width and per-project navigation. Every field is validated on load. Storage that is corrupt, from another version or cleared falls back to defaults and never throws. No captured data is stored there. |
| Toasts | `ui/toast.tsx` | `notify(tone, message)`. Errors go to an `aria-live="assertive"` region and stay until dismissed. Other tones go to a polite region and leave after 5 s. At most four are shown. Each has a dismiss button. |
| Context menu | `ui/Menu.tsx` | The same menu list opened at a point. Tables that pass `rowMenu` (HTTP history and Logger today) open it with Shift+F10, the Menu key or a right-click. Keys used by the menu stay in it, and closing it returns focus to the table. |
| Menu button | `ui/Menu.tsx` | WAI-ARIA menu button. Enter, Space or Down open it on the first item, and Up opens it on the last. Arrows, Home, End and type-ahead move between items, skipping disabled ones. Esc closes it and returns focus. A disabled item says why in `aria-description`. |
| Shortcut registry and sheet | `ui/shortcuts.tsx` | Every global shortcut is defined once. The tooltips, the palette hints and the sheet (Ctrl+/ or F1) all read it. While typing in a field, only Ctrl+K, Ctrl+L, Ctrl+/ and F1 act. |
| Command palette | `ui/CommandPalette.tsx` | Results are grouped by section (Tools, Actions, Projects, and a search of history). Every word typed must match, and label prefixes rank first. Unavailable entries show their reason and cannot be chosen. |
| Severity chip | `ui/SeverityChip.tsx` | A dot plus the word (High, Medium, Low, Information), so colour is never the only signal. |
| Target field | `ui/target.ts` | Reads a host, address or URL (and `*.` for subdomains) into one include rule. Private and loopback addresses are marked as allowed, because the operator typed them. The engine validates the rule again. |
| Certificate notice | `ui/CertificateNotice.tsx` | Shown while the proxy runs without a usable certificate: Create certificate (keyring), Unlock, or the passphrase route in Proxy settings. |
| Import project archive | `views/StartView.tsx` | On the start screen beside New project, and under the first-engagement form. One passphrase field (empty, focused), then the system file dialog. A closed dialog says nothing; a refusal reads "Nothing was imported:" with the engine's sentence (wrong passphrase, damaged or modified file, newer Aegis) and puts focus back on the passphrase. On success the project opens on its traffic and a toast says that keyring secrets are not in archives. |
| Set up | `views/SetupView.tsx` | The optional setup: five steps (scope, proxy listener, certificate, browser, project options) in a side list that goes in any order. Each step is marked done from engine state, with Next, Skip the rest and Close setup. |
| Browser launcher | `ui/BrowserLauncher.tsx` | Opens an installed Chromium or Firefox ESR through the proxy on the first target, from empty history. |
| Focus after a swap | `ui/useFocusNext.ts` | When a keyboard action replaces the control that had focus, the screen names the control that takes it after the next render: Start proxy and Stop proxy, Lock and Unlock, the certificate delete confirmation (Esc backs out to its button), Collaborator's Clear callbacks confirmation, and moved, added or removed match and replace rules. |
| Tool bar order | `toolbar.ts`, `views/settings/ToolbarSection.tsx` | Settings, Tool bar: each tool has Show and Up and Down. Tools move only within their stage, so the bar still reads from discovery to reporting. Dashboard, Projects and Settings cannot be hidden. A hidden tool stays in Ctrl+K; Ctrl+1 to Ctrl+9 follow the tools shown. A tool added in a later version keeps its default place in a saved order. Stored as `toolOrder` and `hiddenTools` in the preferences key. |
| Clipboard | `ui/clipboard.ts` | `copyToClipboard(text, label?)` says in a toast whether the copy worked; a label names long text instead of repeating it. Used by Collaborator payloads and the Agents snippets. |
| Workbench shell | `App.tsx`, `styles.css` | Compact top bar, a collapsible tool rail (labels, or icons only by choice and always below 1280 px), the content area and the status bar. The rail fits every tool without scrolling at 1280x720 and 1024x600. |
| Split pane | `ui/primitives.tsx` (`SplitPane`) | `role="separator"` with a 10 to 90 percent range. Arrows move 2, Shift+arrows 10, Home and End go to the limits, Enter or a double-click restores the default. Each split is kept per tool and direction in `splits`; a detail pane with nothing selected collapses and its list takes the whole height. Settings, Reset layout clears them. |
| Table columns | `tools/columnLayout.ts`, `tools/ColumnChooser.tsx`, `tools/VirtualTable.tsx` | Columns carry a priority; when room runs out the least important go first and Path never does. The column chooser (keyboard and mouse) shows, hides, orders and sizes them; header edges drag. Kept per table in `columns`. Rows are virtualised (fewer than 150 mounted at 100,000 rows). |
| Message editor | `ui/MessageEditor.tsx` | One editor for requests and responses: Raw, Pretty (JSON bodies) and Hex views, Find (Ctrl+F, Enter and Shift+Enter), Wrap, an Edited mark, at least 10 lines (8 when it fills a pane), Ctrl+Enter runs the tool. Pretty and Hex are bounded (256 KB and 64 KB). Used by Repeater, Intercept, Intruder and Sequencer. |
| Text size | `ui/preferences.ts`, `windowTheme.ts`, `window_zoom` | 90 to 200 percent in Settings, General, and Ctrl +, Ctrl -, Ctrl 0 anywhere. It is the WebView's page zoom, so everything scales together. |
| Kiro panel edge | `ui/KiroResize.tsx` | `role="separator"`. Drag it, or use the arrow keys, Home and End. The width is kept between 320 and 720 px and remembered. |

| Scope gate notice | `ui/ScopeGateNotice.tsx` | Above the nine tools that send or record traffic, while the scope has no include rule. It says what that means for the tool (refused, or passed through unrecorded) and offers Add targets. |
| Engagement chips | `App.tsx`, `ui/components.css` | In the top bar while a project is open: the scope (number of include rules, or "no targets yet" in the caution colours) and the proxy (off, or on with its address and a still green dot; it no longer pulses). Each opens the screen that changes it. |
| Empty state with Kiro | `ui/primitives.tsx` (`EmptyState` `kiro` prop) | Kiro replaces the icon only where the screen waits on the world rather than on a form: no traffic (Dashboard, History), nothing seen (site map), no findings (Scanner), no callbacks while the Collaborator client is on. |
| Segmented toggles | `styles.css` (`.segmented`) | A labelled `role="group"` of `aria-pressed` buttons for on and off choices that belong together: Intercept's Hold (Requests, Responses, WebSocket) and an Organizer entry's state. The label says what the group does, so each button is one word. |

All of them have forced-colours rules in `ui/components.css`.

`test/keyboardAudit.ts` checks a rendered screen: every control named, every enabled control
reachable by Tab or by its group's arrow keys, no positive tabindex, and nothing that reacts
only to a mouse click. `Projects.test.tsx` runs it on the start screen, every tool, every
sub-tab and the open Kiro panel.

## Shell rules

- **Tool bar order by stage** (D19 kept: each tool is still its own top-level tab):
  Dashboard | Target, Proxy, Crawl | Repeater, Intruder, Access, Session, Sequencer | Scanner,
  Collaborator, Logger, Organizer | Decoder, Comparer | Projects, Agents, Settings. Dividers
  mark the stages. Collaborator has its own callback icon. The operator may reorder tools within
  a stage and hide tools (Settings, Tool bar).
- The tool bar is one tab stop. The arrow keys, Home and End move along it, skipping
  disabled tools.
- Ctrl+Enter runs the open tool's main action from the field being edited: Send in Repeater,
  Forward in Intercept, Start attack, Start crawl and Start collection (`ui/primaryAction.ts`),
  Send in a WebSocket replay, Save rules or Try rules in Match and replace (by the section the
  focus is in), Save note in Organizer, Apply in Decoder, Run access test in Access, and Save in
  Session's rule, macro and cookie editors.
- N and P (or J and K) step through the changes in Comparer while the differences have focus.
  It does nothing while that action is already running or the form is incomplete.
- Ctrl+1 to Ctrl+9 open the first nine tools. Ctrl+, opens Settings. Alt+Left returns to the
  previous tool.
- Every tool view has exactly one `h1`. The Target site map has a visually hidden one. A unit
  test walks every tool to check this.
- Settings opens without a project and shows only the app-wide sections. The project
  sections appear once a project is open.
- The status bar names the scope (counts of include and exclude rules, or "no targets yet")
  and how many Kiro actions wait for approval.

## Layout grammar

`ui/layout.ts` holds the breakpoints: compact 960, standard 1280, wide 1600, xl 1920. Splits
put their panes side by side from 1300 px of their own width (list and detail) or 900 px (two
editors).

- **Page and workspace.** Dashboard, Projects, Agents, Settings, Setup and the Scope form are
  pages, kept to `--page-width`. Every tool is a workspace and takes the whole content area.
- **The window class** (`useViewport`) is written on the shell as `data-viewport` (narrow,
  compact, standard, wide, xl) and `data-short` (under 720 px tall). The rail and top bar read
  it.
- **The work class** (`useWorkWidth`) is written on the main pane as `data-work`, from its own
  width, so a tool reflows when Kiro's panel opens. The tools read it.
- **No size rules in CSS.** On WebKitGTK 2.52 a window resize could leave `@media` rules
  evaluated for the old width, and at a text size above 100% `@container` rules and `vh`/`vw`
  counted device pixels. So sizes are measured in script, and `design/layout.test.ts` fails on
  any width or height `@media` rule, any `@container` rule and any raw `vh` or `vw`.

## Identity in use

Aegis earns trust by showing, at every moment, what it may touch and what it is doing:

- **Before the first project**, the start screen states the three rules the engine enforces:
  only targets in scope, nothing sent without the operator's yes, and cloud models off with keys
  in the keyring. Each one is enforced in code (ADR-0010 to ADR-0012, D10, D11), so the screen
  promises nothing the app does not do.
- **While working**, the engagement chips keep scope and proxy state in view, and the scope gate
  notice turns a silent refusal into a sentence with a fix.
- **Kiro's mood follows the work.** Kiro is idle with nothing running, focused while the proxy
  listens, curious when an action waits for approval and content with the panel open. Kiro
  appears in empty states only where the screen waits on the world. It is never decoration on
  a form.

## Guidance layer

Guided is a toggle, not a mode (D19 reconciliation). With guidance on, `Hint` blocks, concept
notes show. With it off they are gone, and every control, tool
and action is still there. Guidance never changes scope, approval or what can be sent.

## Still open

- Tables built by hand: every list of rows that the operator picks from now uses `DataTable`
  (one tab stop, arrows, Home, End), including Collaborator's callbacks, WebSocket messages and
  the Organizer worklist. Match and replace keeps an editable grid of fields, reached by Tab.
- Row menus beyond HTTP history and Logger: the site map is a tree, and the other tables have
  no row actions to offer yet.
- Screenshots of the main tools at the six review sizes are in
  `docs/releases/0.12.0/ui-review/` (Night, Xvfb). Day theme screenshots and an Orca pass are
  still to do.
- The mascot drawing keeps its own blue collar and rim (`kiro/mascot.ts`, brand asset); it was
  left as drawn.
