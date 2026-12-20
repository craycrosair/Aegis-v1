# Aegis per-screen quality gate

Status: started by Claude on 15 December 2026 for the work branch. The gate is defined in
[`AEGIS_IMPLEMENTATION_PLAN.md`](AEGIS_IMPLEMENTATION_PLAN.md#per-screen-quality-gate).

**No screen is marked done yet.** A screen is done only when every check below passes. Four of
the checks need the app on screen: 200 % zoom, forced colours, an Orca pass, and window sizes
from 760 × 480 to 2560 px. This cloud workspace cannot render the app. On 15 December the user
also deferred Kali runs until the app is useful to pentesters. Those columns therefore read
"open" for every screen, and stay open until a run records them in `docs/evidence/design/`.

## What each column means

| Column | Checked by | Pass means |
|---|---|---|
| Tokens | `design/tokens-only.test.ts`, `design/contrast.test.ts` | No colour outside `tokens.css`; no read of an undefined property; both themes meet AA |
| h1 | `Projects.test.tsx` walks every tool | Exactly one `h1` on the screen |
| Keyboard | Named unit test | Every action on the screen is reachable and works from the keyboard in the test |
| Real data | Code read plus `scripts/check-no-stub.py` | Everything shown comes from an engine command; no sample, demo or invented data |
| On screen | Kali or another real WebKitGTK window | Zoom, forced colours, Orca, window sizes, both themes |

"Code read" means the screen's source was read for this check, not that it was run.

## Screens

| Screen | Tokens | h1 | Keyboard | Real data | On screen |
|---|---|---|---|---|---|
| Shell: tool bar, status bar, top bar | pass | n/a (shell) | pass: `ui/design.test.tsx` (one tab stop, arrows, Ctrl+1–9, Alt+Left) | pass (code read) | open |
| Command palette | pass | n/a (dialog) | pass: `ui/design.test.tsx` (groups, disabled items skipped, history search) | pass (code read) | open |
| Shortcut sheet | pass | n/a (dialog) | pass: `ui/design.test.tsx` (Ctrl+/ opens, Esc closes) | pass (registry) | open |
| Toasts | pass | n/a | pass: `ui/design.test.tsx` (dismiss button, error stays) | pass | open |
| Kiro panel edge | pass | n/a | pass: `ui/design.test.tsx` (arrows, Home, End, remembered) | pass | open |
| Start screen | pass | pass | not tested by keyboard (behaviour: `views/StartView.test.tsx`, `startup/Startup.test.tsx`) | pass (code read) | open |
| Dashboard and checklist | pass | pass | pass: checklist hide and tick from state (`ui/design.test.tsx`) | pass: steps tick from project state | open |
| Target: site map | pass | pass (visually hidden) | Send to menu component only (`ui/design.test.tsx`); screen not tested by keyboard (behaviour: `tools/tools.test.tsx`) | pass (code read) | open |
| Target: scope | pass | pass | not tested by keyboard (behaviour: `Projects.test.tsx`, `ui/a11y.test.tsx`) | pass | open |
| Proxy: intercept, history, match and replace, settings | pass | pass | not tested by keyboard (behaviour: `tools/tools.test.tsx`) | pass (code read) | open |
| Crawl | pass | pass | not tested by keyboard | pass (code read) | open |
| Repeater | pass | pass | not tested by keyboard (behaviour: `tools/tools.test.tsx`) | pass (code read) | open |
| Intruder | pass | pass | not tested by keyboard (behaviour: `IntruderView.test.tsx`) | pass (code read) | open |
| Access | pass | pass | not tested by keyboard (behaviour: `tools/tools.test.tsx`) | pass (code read) | open |
| Session | pass | pass | not tested by keyboard (behaviour: `tools/SessionView.test.tsx`) | not yet read (added by the feature thread on 17 December) | open |
| Sequencer | pass | pass | not tested by keyboard | pass (code read) | open |
| Scanner | pass | pass | pass: `tools/ScannerView.design.test.tsx` (table by keyboard, evidence, confirm clear) | pass | open |
| Logger | pass | pass | not tested by keyboard (behaviour: `tools/tools.test.tsx`, history view) | pass (code read) | open |
| Organizer | pass | pass | not tested by keyboard | pass (code read) | open |
| Decoder | pass | pass | not tested by keyboard (behaviour: `tools/workbench.test.tsx`, `App.test.tsx`) | pass | open |
| Comparer | pass | pass | not tested by keyboard (behaviour: `tools/workbench.test.tsx`) | pass | open |
| Projects | pass | pass | not tested by keyboard (behaviour: `Projects.test.tsx`) | pass | open |
| Agents | pass | pass | not tested by keyboard (behaviour: `App.test.tsx`) | pass | open |
| Settings | pass | pass | pass: General controls (`ui/design.test.tsx`), sections without a project (`Projects.test.tsx`) | pass | open |

"Not tested by keyboard" means the screen's behaviour has tests that click, but no test drives
its actions from the keyboard. Each is a gap to close before the screen can pass.

## How a screen moves to done

1. Close its keyboard gap with a unit test that drives every action.
2. Run the on-screen checks in both themes and both densities, and save the screenshots and
   notes under `docs/evidence/design/` with the build hash.
3. Change the row's last two columns to pass, naming the evidence file.
