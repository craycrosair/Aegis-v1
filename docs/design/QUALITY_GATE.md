# Aegis per-screen quality gate

Status: started by Claude on 15 December 2026 for the work branch. The gate is defined in
[`AEGIS_IMPLEMENTATION_PLAN.md`](AEGIS_IMPLEMENTATION_PLAN.md#per-screen-quality-gate).

**No screen is marked done yet.** A screen is done only when every check below passes. Four of
the checks need the app on screen: 200 % zoom, forced colours, an Orca pass, and window sizes
from 760 × 480 to 2560 px. On 15 December the user also deferred Kali runs until the app is
useful to pentesters. The "On screen" column therefore reads "open" for every screen until a
run covers all of it.

**0.12.0 window run, 21 December 2026.** The cloud workspace can now run the app: a real Aegis
window on WebKitGTK 2.52.6 with software rendering under Xvfb and xfwm4. The six review sizes
(1024x600 to 1920x1080) and 200% text size were seen there for the shell, History, Repeater,
Intruder, Sequencer, Scanner, the Dashboard, Settings, the start screen, the site map and the
Aelo panel, in Night and Day. Results and screenshots are in
[`docs/releases/0.12.0/UI_UX_REVIEW.md`](../releases/0.12.0/UI_UX_REVIEW.md). Forced colours
(WebKitGTK under Xvfb does not enter that mode), Orca and a Kali run are still open, so no row
below is marked done.

## What each column means

| Column | Checked by | Pass means |
|---|---|---|
| Tokens | `design/tokens-only.test.ts`, `design/contrast.test.ts` | No colour outside `tokens.css`; no read of an undefined property; both themes meet AA |
| h1 | `Projects.test.tsx` walks every tool | Exactly one `h1` on the screen |
| Keyboard audit | `test/keyboardAudit.ts`, run by `Projects.test.tsx` on every tool and sub-tab and on the start screen | Every control has a name; every enabled control is reachable by Tab or by the arrow keys of its group; no positive tabindex; nothing reacts only to a mouse click |
| Keyboard use | Named unit test | The screen's main actions are driven from the keyboard in a test |
| Real data | Code read plus `scripts/check-no-stub.py` | Everything shown comes from an engine command; no sample, demo or invented data |
| On screen | Kali or another real WebKitGTK window | Zoom, forced colours, Orca, window sizes, both themes |

"Code read" means the screen's source was read for this check, not that it was run.

The keyboard audit runs on an open project with no traffic, so it sees each screen's empty
state. Screens with data are audited where a test puts them in that state: Scanner with
findings and evidence open (`tools/ScannerView.design.test.tsx`), and HTTP history with rows and
a row menu open (`tools/tools.test.tsx`).

## Screens

| Screen | Tokens | h1 | Keyboard audit | Keyboard use | Real data | On screen |
|---|---|---|---|---|---|---|
| Shell: tool bar, status bar, top bar | pass | n/a (shell) | pass | pass: `ui/design.test.tsx` (one tab stop, arrows, Ctrl+1–9, Alt+Left) | pass (code read) | open |
| Command palette | pass | n/a (dialog) | pass (opened in `ui/design.test.tsx`) | pass: `ui/design.test.tsx` (groups, disabled items skipped, history search) | pass (code read) | open |
| Shortcut sheet | pass | n/a (dialog) | pass (opened in `ui/design.test.tsx`) | pass: `ui/design.test.tsx` (Ctrl+/ opens, Esc closes) | pass (registry) | open |
| Toasts | pass | n/a | pass (opened in `ui/design.test.tsx`) | pass: `ui/design.test.tsx` (dismiss button, error stays) | pass | open |
| Aelo panel edge | pass | n/a | pass (opened in `ui/design.test.tsx`) | pass: `ui/design.test.tsx` (arrows, Home, End, remembered) | pass | open |
| Start screen | pass | pass | pass (and the archive import panel, `views/StartView.test.tsx`) | pass: Enter starts, Back returns focus to New project or Import archive, and the archive import opens on its passphrase and returns there after a refusal (`views/StartView.test.tsx`) | pass (code read) | open |
| Set up | pass | pass | pass (each step audited in `Projects.test.tsx`) | pass: Next lands on the new step's heading (`Projects.test.tsx`) | pass: done marks from scope rules, proxy status and certificate status | open |
| Dashboard | pass | pass | pass | pass: audited with live traffic, findings and scope in place; each card's link opens its tool (`Projects.test.tsx`) | pass: newest traffic, recorded count, findings and scope from engine commands while open | open |
| Target: site map | pass | pass (visually hidden) | pass | Send to menu component only (`ui/design.test.tsx`); screen not tested by keyboard (behaviour: `tools/tools.test.tsx`) | pass (code read) | open |
| Target: scope | pass | pass | pass | pass: Enter adds a rule and returns focus to Host with a spoken confirmation; Remove asks with focus on Cancel and Esc backs out (`ui/a11y.test.tsx`) | pass | open |
| Proxy: intercept, history, match and replace, settings | pass | pass | pass | pass: Intercept forwards with Ctrl+Enter and its Hold group toggles WebSocket holding; HTTP history rows are sent from the row menu by Shift+F10 and the Menu key; match and replace keeps focus on moved, added and removed rules and saves or tries with Ctrl+Enter; settings keep focus across Start and Stop, Lock and Unlock, and delete the certificate with Enter or back out with Esc (`tools/tools.test.tsx`) | pass (code read) | open |
| Proxy history and Logger: WebSocket tab and replay | pass | n/a (tab) | pass (`tools/WsMessages.test.tsx`, `tools/WsReplay.test.tsx`) | pass: messages picked with the arrow keys, Ctrl+Enter sends on the replay | pass: messages from the engine's record; nothing pre-filled | open |
| Crawl | pass | pass | pass | pass: Ctrl+Enter starts a crawl from the seed field, once (`tools/primaryAction.test.tsx`) | pass (code read) | open |
| Repeater | pass | pass | pass | pass: Ctrl+Enter sends from the editor (`tools/tools.test.tsx`) | pass (code read) | open |
| Intruder | pass | pass | pass | pass: Ctrl+Enter starts the attack or says what is missing (`tools/primaryAction.test.tsx`) | pass (code read) | open |
| Access | pass | pass | pass | pass: Ctrl+Enter runs the test from outside its forms (`tools/tools.test.tsx`) | pass (code read) | open |
| Session | pass | pass | pass | pass: Ctrl+Enter saves the rule, macro or cookie being edited (`tools/SessionView.test.tsx`) | pass: read on 20 December; the sample extractor (name and pattern) and the example placeholders were removed, a hint says what each pattern is, and the status-code list starts at 401 and 403, a working value the rule saves as is, not a sample (`tools/SessionView.test.tsx`) | open |
| Sequencer | pass | pass | pass | pass: Ctrl+Enter starts a collection once the form is complete (`tools/primaryAction.test.tsx`) | pass (code read) | open |
| Scanner | pass | pass | pass | pass: `tools/ScannerView.design.test.tsx` (table by keyboard, evidence, confirm clear) | pass | open |
| Collaborator | pass | pass | pass (`tools/CollaboratorView.test.tsx`) | pass: callbacks picked with the arrow keys; Copy says whether it worked; Clear callbacks moves focus into its confirmation, Esc keeps them, and focus goes on to Poll now after clearing; the poll secret's rule is under the field and a secret the engine would refuse is named on leaving it, and Save puts focus back on it | pass: settings, payloads and callbacks from engine commands; no example values in the form | open |
| Logger | pass | pass | pass | pass for row actions (same table and menu as HTTP history) | pass (code read) | open |
| Organizer | pass | pass | pass (`tools/OrganizerView.test.tsx`) | pass: entries picked with the arrow keys, state set from a labelled group, Ctrl+Enter saves the note | pass (code read) | open |
| Decoder | pass | pass | pass | pass: Ctrl+Enter applies the pane's transform and focus moves to the new pane; removing a pane returns focus to the one above (`tools/workbench.test.tsx`) | pass | open |
| Comparer | pass | pass | pass | pass: N and P (or J and K) step through changes in the focused differences, with Previous and Next buttons and "Change 1 of 2" (`tools/workbench.test.tsx`) | pass | open |
| Projects | pass | pass | pass | pass: each row's Open, Restore and Delete is named by its project; the delete confirmation takes focus, Enter deletes once the name matches, Esc backs out (`Projects.test.tsx`) | pass | open |
| Agents | pass | pass | pass | pass: a Copy for each snippet that says whether it worked; Share and Stop sharing hand focus to each other (`App.test.tsx`) | pass | open |
| Aelo panel | pass | n/a (panel) | pass (opened with Ctrl+L in the walk) | Ctrl+L opens and closes it (`App.test.tsx`); edge resize (`ui/design.test.tsx`) | pass (code read) | open |
| Settings | pass | pass | pass | pass: General controls (`ui/design.test.tsx`), sections without a project (`Projects.test.tsx`), Tool bar reorder, hide and restore with focus kept (`views/settings/Settings.test.tsx`) | pass | open |

"Not yet" in Keyboard use means the screen's behaviour has tests that click, and the audit shows
every control can be reached, but no test drives its main actions from the keyboard yet.

## How a screen moves to done

1. Close its keyboard gap with a unit test that drives every action.
2. Run the on-screen checks in both themes and both densities, and save the screenshots and
   notes under `docs/evidence/design/` with the build hash.
3. Change the row's last two columns to pass, naming the evidence file.
