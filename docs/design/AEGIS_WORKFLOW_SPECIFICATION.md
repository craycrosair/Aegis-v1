# Aegis workflow specification

Status: proposed by Claude on 15 December 2026. Baselines are from `3ae35d4` (0.10.0). The
summary table also gives counts for the design work on branch `claude/project-thread-rweytu`,
counted the same way from its code.

## How to read the numbers

- **Interactions** are counted by following the code: each click, key press that changes
  state, or field the operator must fill counts as one. Typing inside one field counts once.
  Steps outside Aegis (browsing in the browser) are listed but not counted.
- **Counted** means the number comes from the code at the named commit. It is exact for the
  path described and says nothing about how long a person takes.
- **Time** is **unmeasured** for every workflow. No timing was taken: this workspace cannot
  run the app, and on 15 December the user deferred Kali runs until the app is useful to
  pentesters. The protocol at the end says how a later run records it. Until then no time
  claim may be made about Aegis, and no comparison with Burp, Caido or ZAP timings is made at
  all, because none was measured on the same machine.

Competitor notes describe documented features (feature inventory of 14 December), not
measured behaviour.

## W1. First intercepted request on a new install

Start: the start screen, no projects, no CA.

| Step | 0.10.0 (counted) | Target |
|---|---|---|
| Create project: name, Next | 1 field, 1 click | same |
| First target: host, Next | 1 field, 1 click | same |
| Finish | 1 click | same (lands on Target, D20) |
| Reach Proxy | 1 click (Proxy tab) | 1 key (Ctrl+3) or click |
| Reach the listener | 1 click (Open Proxy from the Intercept empty state) | 0: the Intercept empty state offers Start proxy itself |
| Create the CA (keyring) | 1 click | 1 click |
| Start proxy | 1 click | 1 click |
| Open a browser | 1 click | 1 click |
| *Browse to the target* | outside Aegis | outside Aegis |
| Back to Intercept | 1 click (sub-tab) | 1 click, or 0 if started from Intercept |
| Hold requests | 1 click | 1 click |
| *Reload the page* | outside Aegis | outside Aegis |
| Select the held request | 1 click | 0: the first held message is selected |
| **Total** | **2 fields, 11 interactions** | **2 fields, 8 interactions** |

Time: unmeasured. Master plan goal: first intercepted request in under five minutes on a fresh
Kali install (measured in WP-10.4).

Owner of the target: the shell (this work) for Ctrl+3; the Proxy feature panel for the two
Intercept changes (proposed to the feature thread, see the implementation plan).

## W2. Replay a request from history

Start: project open, on the Dashboard, traffic recorded.

| Step | 0.10.0 (counted) | Target |
|---|---|---|
| Open Proxy | 1 click | 1 (Ctrl+3); HTTP history comes back if it was the last sub-tab |
| Open HTTP history | 1 click | 0 when restored, else 1 |
| Select the exchange | 1 | 1 (arrows work) |
| Send to Repeater | 1 | 1 |
| Send | 1 (Ctrl+Enter or button) | 1 |
| **Total** | **5** | **4** |

Then returning to History: 0.10.0 needs 1 to 2 clicks; target 1 key (Alt+←).

## W3. Locate a finding and its evidence

Start: project open, scanner findings exist, on any tool.

| Step | 0.10.0 (counted) | Target |
|---|---|---|
| Open Scanner | 1 | 1 (palette or tab) |
| Select the finding | 1 (mouse only) | 1 (mouse or arrows) |
| See the request and response it came from | Proxy, HTTP history, show filters, type host, type path, apply, select: 2 fields and 5 clicks | 0: shown in the detail pane |
| **Total** | **2 fields, 7** | **2** |

## W4. Understand a scanner result

Same path as W3. 0.10.0 shows title, severity, confidence, location, explanation, evidence
text and remediation; the exchange itself needs W3's search. Target adds the request and
response inline, with Send to Repeater to confirm by hand, and Aelo can be asked about it with
"Include what is open".

## W5. Export a report

| Step | 0.10.0 (counted) | Target |
|---|---|---|
| Open Scanner | 1 | 1 |
| Export HTML or XML | 1 | 1 |
| **Total** | **2** | **2** |

Not verified: whether the webview's download (an `<a download>` with a blob URL) saves a file in
the Tauri window on WebKitGTK. Kali check K-6 in the implementation plan. The Reports tool in
the master plan's screen inventory replaces this when it ships.

## W6. Reach any tool by keyboard

| From | 0.10.0 (counted) | Target |
|---|---|---|
| Main pane to a given tool | up to 19 Tab presses, then Enter | 1 chord (Ctrl+1 to 9), or Ctrl+K, type, Enter |
| Tool bar, next tool | 1 Tab per tool | 1 arrow per tool; the bar is one tab stop |
| Settings | Tab presses; impossible without a project | Ctrl+, from anywhere |

## W7. Change theme, density or guidance

0.10.0: not possible (one theme, no density, guidance fixed). Target: Ctrl+K, type, Enter (3),
or Settings, General (2 clicks and a choice).

## W8. Send to a tool when the engine refuses

0.10.0: Send to Intruder, Scanner, Sequencer and Organizer drop the error; the operator sees
nothing happen. Target: an error toast that names the tool and the engine's message, and the
view does not switch. Counted as a correctness fix, not a speed one.

## W9. Ask Aelo about the selected request

0.10.0: Ctrl+L, type, Enter (3), with "Include what is open" ticked by default. Target: same;
the panel keeps its width across sessions and can be resized from the keyboard.

## Summary of counted targets

| Workflow | 0.10.0 | Target | Work branch (counted) | Notes |
|---|---|---|---|---|
| W1 first intercepted request | 2 fields, 11 | 2 fields, 8 | 2 fields, 11 | Proxy is Ctrl+3 now, which is still one step. The two Intercept changes belong to the feature thread (E1). |
| W2 replay from history | 5 | 4 | 4 | Ctrl+3 returns to the last Proxy sub-tab, which is remembered per project. |
| W2b back to history | 1 to 2 | 1 | 1 | Alt+← |
| W3 finding to its evidence | 2 fields, 7 | 2 | 2 | Open Scanner, select; the exchange shows in the detail pane |
| W6 reach a tool by keyboard | up to 19 | 1 | 1 for the first nine tools; 3 for the rest (Ctrl+K, type, Enter) | Ctrl+, opens Settings in 1 |
| W7 theme, density, guidance | not possible | 3 | 3 (palette) or 2 (Ctrl+, then the choice) | |
| W8 failed Send to | silent | toast | toast for Intruder, Sequencer and Organizer | Scanner now queues the request in its own tab (feature thread), so it has nothing to drop |

Not built yet: W4's Send to Repeater from the finding's detail pane.

## Timing protocol (K-1 in the implementation plan, deferred)

Deferred by the user on 15 December 2026 until the app is useful to pentesters. When it runs,
it runs on the Kali machine that holds the M1 install, after installing the build under test.

1. Machine time: the Playwright harness (`apps/desktop/e2e/`) scripts W2, W3, W6 and W7
   against the built frontend with the mocked IPC and records wall-clock time per step, five
   runs, median reported. This times the interface, not the engine.
2. Human time: one tester, stopwatch, five runs per workflow on the real app against a lab
   target they are authorised to test (for example a local OWASP Juice Shop), median and range
   reported, with the build hash.
3. Results go into `docs/evidence/design/` with the date, build, machine and raw numbers. Only
   then may a workflow's time be quoted, and only for that build and machine.
