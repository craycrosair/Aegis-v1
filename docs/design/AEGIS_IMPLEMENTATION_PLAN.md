# Aegis design implementation plan

Status: proposed by Claude on 15 December 2026, and being carried out on the work branch in
the order below. Each item lists what "done" means; an item is closed only when its checks
pass, never because it renders.

## Order of work

Dependencies run top to bottom: screens use the shell, the shell uses components, components
use tokens.

| Phase | Item | Depends on | Owner |
|---|---|---|---|
| A. Tokens | A1 Day theme, theme switching, `color-scheme` per theme | — | design (this thread) |
| | A2 Severity, diff and highlight tokens; remove the undefined `--ws-*` reads | A1 | design |
| | A3 Density: Compact (default) and Comfortable | A1 | design |
| | A4 Contrast test for both themes in the unit suite | A1, A2 | design |
| B. Components | B1 Preferences store (`ui/preferences.ts`) | — | design |
| | B2 Toast notifier with live-region announcements | A1 | design |
| | B3 Menu and menu button (keyboard, focus return) | A1 | design |
| | B4 Shortcut registry and shortcut sheet | B1 | design |
| | B5 Severity chip | A2 | design |
| C. Shell | C1 Tool bar: stage groups, one tab stop with arrows, distinct icons, shortcut tooltips | B4 | design |
| | C2 Command palette v2: sections, actions, projects, settings, history search | B4 | design |
| | C3 Global shortcuts: Ctrl+1 to 9, Ctrl+comma, Alt+Left, Ctrl+/ and F1 | B4 | design |
| | C4 Remembered state per project and app | B1 | design |
| | C5 Status bar: scope summary and Kiro approvals | — | design |
| | C6 "Send to" failures shown as toasts | B2 | design |
| | C7 Settings reachable without a project; General section with real controls | B1 | design |
| | C8 Guidance layer: `Hint` follows the setting (the checklist was removed on 20 December; see the design philosophy) | B1 | design |
| D. Screens | D1 Scanner: keyboard table, severity chips, exchange evidence inline, confirm before clearing | B3, B5 | design, small change in a feature panel |
| | D2 History and site map: Send to menu | B3 | design, small change in a feature panel |
| | D3 One `h1` per tool | — | design |
| | D4 Kiro panel: resizable and remembered width | B1 | design |
| E. Proposed to the feature thread | E1 Intercept: Start proxy in its empty state; select the first held message | — | feature thread |
| | E2 Tauri window background to match `--bg-app` | — | feature thread (`tauri.conf.json`) |
| | E3 Inline history matches in the palette (bounded query) | C2 | feature thread (engine query limits) |
| | E4 Customisable tool order and hidden tools (feature inventory, Workspace and UX) | C1, C4 | design, after D |

## Progress on the work branch

Built on `claude/project-thread-rweytu`, which is based on `claude/project-thread-765j5h`.
"Met" means the named unit test passes, together with `tsc`, `eslint --max-warnings 0`,
`vite build`, check-no-stub and check-licensing. Nothing below has been checked on screen.

| Item | State |
|---|---|
| A1–A4 | Met |
| B1, B2, B4, B5 | Met |
| B3 | Met. Shift+F10, the Menu key and right-click open a row's menu in HTTP history and Logger. |
| C1–C8 | Met. C2's history search opens History with the words typed, and lists up to 5 matches inline (E3). |
| D1, D2, D3, D4 | Met. D3 is checked by walking every tool in `Projects.test.tsx`. |
| E1–E3 | Done by the feature thread on 20 December (`5a42adc`): Intercept's empty state starts the proxy and the oldest held message is shown first; the native window opens in the Night background and follows the theme; Ctrl+K lists up to 5 HTTP history matches. |
| E4 | Done on 20 December: Settings, Tool bar reorders tools within their stage and hides tools; pinned Dashboard, Projects and Settings; hidden tools stay in Ctrl+K; Ctrl+1 to Ctrl+9 follow the tools shown (`toolbar.ts`, `toolbar.test.ts`). |
| New tools, 20 December | Collaborator and the WebSocket tab, replay and Hold group (feature thread, B1b and C4) brought onto the design system: shared table, empty states, copy feedback, no example values, keyboard audit and keyboard-use tests. Organizer rebuilt on the shared table with a state group. Keyboard use now passes for Proxy settings, Match and replace and Organizer, and then for every remaining screen: start, Set up, Dashboard, Scope, Access, Session, Decoder, Comparer, Projects and Agents. |

## Acceptance criteria

Each criterion is checked by a test in the unit suite (U), by a script (S), or on Kali (K).
Kali checks are deferred by the user (15 December) until the app is useful to pentesters.

| Item | Criterion | Check |
|---|---|---|
| A1 | Setting Day sets `data-theme="day"` and `color-scheme: light` on the root; Night and "match the system" work; the choice survives a reload | U |
| A2 | No `var(--ws-` reads remain; no read of an undefined custom property; no hex or `rgb()`/`rgba()` colour outside `design/tokens.css` | U (`design/tokens-only.test.ts`) |
| A3 | Comfortable raises row and control heights by 4 px through tokens only | U |
| A4 | Every listed text pair is at least 4.5:1 and every listed non-text pair at least 3:1 in both themes, computed from `tokens.css` | U |
| B1 | Preferences load with defaults when storage is empty, corrupt or from another version, and never throw | U |
| B2 | Errors are announced in an assertive live region, other toasts in a polite one; every toast has a dismiss button; toasts other than errors leave after 5 s | U |
| B3 | Menu opens from its button with Enter, Space or Down, from a row with Shift+F10; arrows, Home, End and type-ahead move; Esc closes and returns focus | U |
| B4 | Every shortcut shown in a tooltip, the palette or the sheet comes from the registry; the sheet lists all of them | U |
| C1 | The tool bar is one tab stop; Left and Right move and activate; Home and End jump; disabled tools are skipped | U |
| C2 | Actions run from the palette; unavailable entries show their reason and cannot be picked; "Search HTTP history for x" opens History with that search | U |
| C3 | Ctrl+3 opens the third tool; Alt+Left returns to the previous tool; shortcuts other than Ctrl+K, Ctrl+L, Ctrl+/ and Esc do nothing while typing in a field | U |
| C4 | Reopening a project restores its tool and sub-tabs; storage holds no captured data | U |
| C5 | The status bar names the include-rule and exclude-rule counts, or says "no targets yet" when there is no include rule | U |
| C6 | A failed Send to shows an error toast and stays on the current tool | U |
| C7 | Settings opens with no project and shows only the app-wide sections (General, Kiro, Security, Integrations, About); the project sections appear once a project is open | U |
| C8 | With guidance off no `Hint` renders and every control is still present; no setup checklist or wizard exists | U |
| D1 | Scanner rows are reachable and selectable by keyboard; the detail pane shows the finding's exchange when it has one; Clear asks first | U |
| D2 | History and site map show Send to Repeater plus one Send to menu; every action still reachable by keyboard | U |
| D3 | Each tool's first heading is a single `h1` | U |
| D4 | The panel width changes by keyboard (arrows on its edge) and comes back after reload | U |
| all | `tsc`, `eslint --max-warnings 0`, `vitest` and `vite build` pass; check-no-stub and check-licensing pass | S |
| all | `npm run e2e`, `npm run e2e:a11y`, `npm run e2e:scan` pass on Kali, both themes | K (deferred) |

## Per-screen quality gate

No screen is complete because it renders. Before a screen is called done, each row is checked
and the result recorded in the screen's line of [`QUALITY_GATE.md`](QUALITY_GATE.md). That file
records what the unit suite shows today; the on-screen checks are open for every screen.

| Check | Pass means |
|---|---|
| Visual consistency | Tokens only; components from `ui/`; one primary action; one `h1` |
| Usability | The screen's workflow in the specification completes within its target count |
| Accessibility | Names on every control; state by attribute, not colour; forced colours; 200 % zoom; Orca reads the main flow |
| Responsiveness | Works from the minimum window (760 × 480) to 2560 px wide without horizontal page scroll |
| Performance | No unbounded list; tables virtualise past 1,000 rows; polls bounded |
| Keyboard | Every action reachable; focus visible and returned after dialogs and menus |
| Empty state | Says why it is empty and offers the next action |
| Error state | Says what failed and where, in words |
| Real data | Shown only from engine commands; no sample, demo or invented data |
| Workflow completion | The workflow ends in a real result (a send, a saved change, an export) |

## Kali checks (deferred)

The user said on 15 December 2026: "No kali tests until it is something useful by pentesters".
These stay listed so nothing is forgotten, and none is offered or run until then.

| Id | Check |
|---|---|
| K-1 | Timing protocol in the workflow specification, W2, W3, W6, W7 |
| K-2 | `npm run e2e`, `npm run e2e:a11y`, `npm run e2e:scan`, Night and Day |
| K-3 | Screenshots of every tool in both themes at 1280 × 800 and 1920 × 1080 into `docs/ui/evidence/` |
| K-4 | Orca pass on the shell, palette, menu and toasts |
| K-5 | Real Tauri window: preferences survive an app restart (WebKitGTK local storage) |
| K-6 | Real Tauri window: Scanner's Export HTML saves a file |

## Delegation to agy

`agy` is not installed in this cloud workspace, so phases A to D are built and reviewed here
directly. For later work on the Kali machine, these briefs fit agy (ADR-0008, run only through
`scripts/agy-delegate.sh`; Claude reviews the patch and runs the tests):

1. **Raw spacing sweep (VS-4), done here on 20 December without agy:** 29 declarations moved
   onto `--space-*` (10, 14 and 18 px snapped to the nearest step, 5 and 7 px to 4 and 8);
   the rest are 1, 2, 3 or 6 px optical nudges, which `design/tokens-only.test.ts` allows and
   nothing larger. Original brief: replace raw pixel padding, margin and gap values in
   `styles.css` and `tools/workbench.css` with the `--space-*` scale where the value is on the
   scale; list the ones that are not. Brief names `docs/design/AEGIS_DESIGN_SYSTEM.md`.
2. **Component catalogue page:** a dev-only route rendering every `ui/` component in every
   state, both themes, for screenshot comparison. Brief names the same document and
   `docs/ui/DESIGN_SYSTEM.md`.
3. **Customisable tool order (E4):** after D is merged.

## Roadmap proposals for the feature thread

Not edited here, because `master-plan.md` and `work-packages.md` belong to the feature thread:

- WP-4.1 (design system and tokens) can be marked as delivered for tokens, Day theme, density
  and contrast tests once A passes on Kali; the W3C tokens JSON file it names stays open.
- WP-4.2 (shell and palette) gains C1 to C8 as its delivered scope; the blob protocol stays open.
- The master plan's "Radix where new primitives are needed" is superseded by `TOOLING_AUDIT.md`:
  primitives stay in-house to keep the CSP strict and dependencies at three. The master plan's
  "Inter and JetBrains Mono" is superseded by D15's "Aegis bundles no web font".
