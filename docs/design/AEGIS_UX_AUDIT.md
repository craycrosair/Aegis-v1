# Aegis UX audit

Date: 15 December 2026. Code audited: `apps/desktop` at commit `3ae35d4` (release 0.10.0),
branch `claude/project-thread-uekdem`. Author: Claude, for the design mandate of
15 December 2026.

This audit reads the whole frontend (`apps/desktop/src`, 22,224 lines in 118 files), the
existing design documents (`docs/ui/DESIGN_SYSTEM.md`, `docs/ui/UI_ARCHITECTURE.md`,
`docs/ui/TOOLING_AUDIT.md`), the decisions that bind the interface (D10, D11, D15, D18, D19,
D20 in `docs/adr/` and the master plan) and the Elvyn design reference pack that ADR-0032
names as the quality bar.

## How this audit was done, and its limits

- **Read, counted, built and tested here.** Every finding names the file it comes from.
  Interaction counts come from following the code paths (each click, key press or field the
  operator must touch), not from timing a person. The unit and component tests were run
  (`npm test`: 12 files, 131 tests, all passing) along with `tsc` and `eslint` (both clean).
  The production bundle was built and measured (below).
- **Not done here.** No screen was rendered in a real browser or in the Tauri window: this
  cloud workspace has no Chromium and no WebKitGTK, so the screenshot, behaviour and
  accessibility runs (`npm run e2e`, `npm run e2e:a11y`, `npm run e2e:scan`) still need the
  Kali machine. No timing was measured and no usability session was run. Every timing in the
  workflow specification is therefore marked **unmeasured** until a Kali run records it.
- **Competitor comparisons** rest on the 14 December feature inventory
  (`/mnt/project-files/aegis/docs/feature-inventory.md`), which cites vendor documentation
  and release notes for Burp Suite Professional 2026.12, Caido 0.60 and ZAP. No competitor
  interface was copied or screenshotted, and none should be (clean-room rule, D7, D8, D14).

## Baseline numbers (measured at 3ae35d4)

| Measure | Value | How |
|---|---|---|
| Production CSS | 55.93 kB (10.21 kB gzip) | `npm run build` |
| Production JS | 472.28 kB (130.56 kB gzip) | `npm run build` |
| Runtime dependencies | 3 (`react`, `react-dom`, `@tauri-apps/api`) | `package.json` |
| Top-level tool tabs | 16 | `TOOL_TABS` in `App.tsx` |
| Tab stops from the top bar to the open tool | 19 (project picker, Go to, Aelo, 16 tool tabs) | each tool tab is its own button |
| Global keyboard shortcuts | 2 (Ctrl+K, Ctrl+L); plus Ctrl+Enter in Repeater and Intercept | `App.tsx`, `RepeaterView.tsx`, `InterceptView.tsx` |
| Command palette entries | 17 (16 tools and Aelo); destinations only, no actions | `paletteItems` in `App.tsx` |
| Themes | 1 (dark) | `design/tokens.css` |
| Undefined CSS variables read with a fallback colour | 17 reads of 6 `--ws-*` names | grep |
| Hard-coded colours outside the token file | 26 in `tools/workbench.css` (diff fills, 8 highlight colours), 6 glow `rgba` values in `styles.css` and `aelo/aelo.css` | grep |
| Raw pixel spacing outside the 4 px scale variables | 65 declarations | grep for `padding`, `margin`, `gap` without `var(--space-*)` |
| "Send to" handlers that drop errors silently | 4 of 7 (Intruder, Scanner, Sequencer, Organizer) | `() => {}` in `App.tsx` lines 682 to 727 |
| UI state kept across restarts | none (the open tool, sub-tabs, panel width and filters reset) | no persistence in app code |

## The same measures on the work branch

Measured on `claude/project-thread-rweytu` on 20 December 2026, after the design work and the
feature thread's work it is merged with (scanner queue, HAR and Burp XML transfer, the Session
tool). Sizes therefore include both.

| Measure | 3ae35d4 | Work branch | How |
|---|---|---|---|
| Production CSS | 55.93 kB (10.21 kB gzip) | 63.30 kB (11.61 kB gzip) | `npm run build` |
| Production JS | 472.28 kB (130.56 kB gzip) | 519.83 kB (142.89 kB gzip) | `npm run build` |
| Runtime dependencies | 3 | 3 | `package.json` |
| Tab stops from the top bar to the open tool | 19 | 4 (project picker, Go to, Aelo, the tool bar) | the tool bar is one tab stop with arrow keys |
| Global keyboard shortcuts | 2 | 7 entries in the registry (Ctrl+K, Ctrl+1–9, Ctrl+comma, Alt+Left, Ctrl+L, Esc, Ctrl+/ or F1) | `ui/shortcuts.tsx` |
| Command palette entries | 17 destinations | 31 plus one per project and the history search (17 tools, 6 sub-tabs, 8 actions) | `paletteItems` in `App.tsx` |
| Themes | 1 | 2 plus "match the system" | `design/tokens.css` |
| Undefined custom properties read | 17 | 0 | `design/tokens-only.test.ts` |
| Hard-coded colours outside the token file | 32 | 0 | `design/tokens-only.test.ts` |
| "Send to" handlers that drop errors | 4 of 7 | 0 | `App.tsx` |
| UI state kept across restarts | none | theme, density, guidance, Aelo width, and per project the open tool and the Proxy and Target sub-tabs | `ui/preferences.ts` |
| Raw pixel spacing outside the scale | 65 | 37, all 1, 2, 3 or 6 px nudges (none larger) | `design/tokens-only.test.ts` |

## What already works and must be preserved

These are approved and in good shape. The design work builds on them; it does not replace
them.

1. **Aelo identity (D15, ADR-0032).** One set of mascot paths (`aelo/mascot.ts`) drives the UI
   and the app icon, six moods, decorative by default. The ink-and-electric-blue palette follows
   the Elvyn pack, with the tertiary text colour already raised to pass WCAG AA.
2. **Contrast discipline.** `docs/ui/DESIGN_SYSTEM.md` lists computed ratios for every text
   pair; brand blue is never used as text.
3. **Accessibility contracts (WP-UI-7).** Focus rings, `aria-current`/`aria-selected` instead of
   colour alone, forced-colours support, focus return from dialogs, keyboard tabs and
   splitters. These are the strongest part of the frontend.
4. **Security boundary in the UI.** One IPC module (`api.ts`, 80 commands), no network from the
   webview, captured data rendered as text nodes only, strict CSP (`style-src 'self'`).
5. **D19 tool tabs, D18 Aelo panel, D20 start-up.** Each tool is a top-level tab; Aelo is closed
   by default and opens with Ctrl+L; the start screen offers last, open, new or no project.
6. **Honest states.** Tools that do not exist have no tab; the Dashboard counts only real data;
   empty states say what to do next.
7. **Shared primitives.** `Hint`, `EmptyState`, `Tabs`, `SplitPane`, `DataTable`, `VirtualTable`,
   `HttpView`, `CommandPalette`, `Icon` (30 drawn icons). No component library, by decision
   (`TOOLING_AUDIT.md`), which keeps the CSP strict and the dependency count at three.

## Findings

Severity: **High** blocks or misleads a core workflow; **Medium** costs time or consistency on a
common path; **Low** is polish.

### Information architecture and navigation

| # | Finding | Evidence | Severity |
|---|---|---|---|
| IA-1 | The 16 tool tabs are one flat row in Burp's order. Related tools (Repeater, Intruder, Access, Sequencer) are not next to each other in a way the bar shows, and nothing marks the stages of an engagement. | `TOOL_TABS`, one separator before Projects | Medium |
| IA-2 | Four tools share two icons: Sequencer reuses Repeater's, Comparer and Organizer both use `list`, Decoder uses the `command` glyph. At icon-only widths (below 1100 px the labels hide) they cannot be told apart. | `App.tsx` `TOOL_TABS`, `styles.css` narrow-window rule | Medium |
| IA-3 | Settings is disabled until a project is open, so app-level choices (theme, Aelo models, About) are unreachable from the start of a session. | `needsProject: true` on Settings | Medium |
| IA-4 | Nothing is remembered. The open tool, Proxy and Target sub-tabs, Aelo's state and every split position reset on restart and on project switch. The master plan requires the open tab to be restored per project. | no persistence in `App.tsx` | Medium |
| IA-5 | There is no way back. "Send to Repeater" jumps tabs; returning to the exact place in History takes a tab click plus a sub-tab click, and the History selection is kept only because the view stays mounted. | `handleSendTo*` set `activeView` | Low |
| IA-6 | Findings are not linked to their evidence. A scanner finding carries `exchange_id`, but the Scanner detail pane shows only text; reaching the request and response means searching History by host and path. | `ScanIssue.exchange_id`, `ScannerView.tsx` detail | High |

### Interaction model

| # | Finding | Evidence | Severity |
|---|---|---|---|
| IX-1 | The command palette only navigates. It cannot run an action (start the proxy, switch project, change theme, search history) and lists 17 entries. Burp 2026.9 lets every action take a hotkey; Caido has a palette (feature inventory, "Workspace and UX"). | `CommandPalette.tsx`, `paletteItems` | High |
| IX-2 | Two global shortcuts. No shortcut opens a given tool, Settings, or a list of shortcuts; shortcuts are not discoverable except in two tooltips. | `App.tsx` key handler | High |
| IX-3 | The tool bar is 16 tab stops. A keyboard user tabs through every tool to reach the open one. | each `tool-tab` is a plain button | Medium |
| IX-4 | The History detail bar shows up to seven "Send to" buttons side by side. They crowd out the message tabs at common widths and repeat in the site map. | `ExchangeDetail` in `HistoryView.tsx` | Medium |
| IX-5 | Four "Send to" actions fail silently. If `history_exchange`, `scan_passive` or `organizer_add` fails, nothing tells the operator. | `() => {}` in `App.tsx` | High |
| IX-6 | No transient confirmation exists. Saves and sends report in a status line inside each view, or not at all; there is no shared toast or announcement. | no toast component | Medium |
| IX-7 | Destructive "Clear findings" runs at once, with no confirmation and no undo. Project delete and CA delete do have typed confirmations. | `ScannerView.tsx` `clear` | Medium |
| IX-8 | No context menus anywhere. Every action needs the detail pane open. | grep `contextmenu` | Low |

### Visual system

| # | Finding | Evidence | Severity |
|---|---|---|---|
| VS-1 | Dark only. The master plan (UI section) and the execution sequence (step 12) require a Day theme with its own contrast pass. | `color-scheme: dark` in `tokens.css` | Medium |
| VS-2 | Colours outside the token file: diff fills and the eight highlight colours in `workbench.css`, glows in `styles.css` and `aelo.css`. They cannot follow a theme. | grep, 32 values | Medium |
| VS-2b | Scanner, Crawl and Sequencer styles read six `--ws-*` variables that no file defines (`--ws-danger`, `--ws-warning`, `--ws-accent`, `--ws-muted`, `--ws-border`, `--ws-surface-*`), so they always fall back to hard-coded colours from another palette (`#f85149`, `#d29922`, `#58a6ff`). Scanner's severity colours are therefore off-brand and untested for contrast. | `workbench.css` lines 541 to 590 | Medium |
| VS-3 | Severity has no tokens. Scanner severity colours live in `workbench.css` classes, so the Dashboard, reports and Aelo cannot reuse them, and there is no "critical" level for future checks. | `.sev-*` in `workbench.css` | Low |
| VS-4 | Spacing drift: 65 padding, margin and gap declarations use raw pixel values rather than the scale. | grep | Low |
| VS-5 | Page headings are inconsistent. Proxy, Intercept, History, Repeater, Scope and Settings open with `h1`; Intruder, Scanner, Crawl, Sequencer and Organizer open with `h2` and no `h1`. Screen-reader users get a different outline per tool. | grep `<h1`/`<h2` | Medium |
| VS-6 | No density setting. The plan names Compact (default) and Comfortable. | `tokens.css` | Low |
| VS-7 | The Tauri window's background is `#1e1e1e` while the app's page is `#0a0a0e`, so a grey frame flashes before the first paint. | `tauri.conf.json` | Low |

### States and feedback

| # | Finding | Evidence | Severity |
|---|---|---|---|
| ST-1 | Scanner's table rows are mouse-only (`onClick` on `tr`, no tab stop, no arrow keys), unlike every `DataTable`. | `ScannerView.tsx` | High (keyboard) |
| ST-2 | Scanner's empty state shows "Loading…" as a heading while loading, then swaps to "No findings yet." in place. | `ScannerView.tsx` | Low |
| ST-3 | Error notices use `role="status"` in some views and `role="alert"` in others for the same kind of failure. | grep `notice-error` | Low |
| ST-4 | The Dashboard's "Start here" hint is the same text whatever the project's state; it never says which step is done. | `OverviewView.tsx` | Medium |

### Guidance

| # | Finding | Evidence | Severity |
|---|---|---|---|
| GD-1 | Guidance is a fixed set of `Hint` blocks. An experienced tester cannot hide them, and a new one gets no sense of progress. D19 removed the Guided/Expert switch because it hid controls; guidance that never hides a control is still allowed. | `Hint` uses in 8 files | Medium |

### Architecture for a lasting design system

| # | Finding | Evidence | Severity |
|---|---|---|---|
| AR-1 | `App.tsx` is 1,378 lines and holds navigation, polling, project state, all "Send to" wiring and the status bar. New shell features would grow it further. | `App.tsx` | Medium |
| AR-2 | `styles.css` (1,798 lines) mixes tokens' consumers, shell, components and per-tool rules. Component styles are not next to their components. | file layout | Low |
| AR-3 | The tokens live only in CSS. Tests cannot check contrast from them, and TypeScript cannot read them. | `tokens.css` | Medium |

## Proposed screens and flows

The specifications are in `AEGIS_INFORMATION_ARCHITECTURE.md` (shell, navigation, search),
`AEGIS_WORKFLOW_SPECIFICATION.md` (end-to-end flows with interaction counts) and
`AEGIS_DESIGN_SYSTEM.md` (tokens, components, states). The order of work and the acceptance
criteria are in `AEGIS_IMPLEMENTATION_PLAN.md`.
