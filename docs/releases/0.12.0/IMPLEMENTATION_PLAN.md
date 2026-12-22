# Aegis 0.12.0: implementation plan

Status: Phase 0 written 21 December 2026 by the integrator (research thread). The owner said go on
21 December 2026, with the work split across parallel agents.

## 1. Phase 0: where we start

### What 0.11.0 is

| | |
|---|---|
| Package | `Aegis_0.11.0_amd64.deb`, 14,684,788 bytes, sha256 `9c8880cc41513da37b02311b1fb7f8b53532a97c634fd68a633f4b161230c0be` |
| Source | commit `8856ba7` on `claude/project-thread-765j5h` (includes design `1dc8f6c`) |
| Not in 0.11.0 | design `4826e68` (E4: keyboard use on every remaining screen, reorder and hide tools), merged after the build |
| Integration head at Phase 0 | `4826e68`, fast-forwarded onto `claude/project-thread-765j5h` |

### Baseline checks at `4826e68`

Run in the cloud workspace on 21 December 2026, from the repository root. Exit code 0 means passed.

| Check | Command | Exit | Result |
|---|---|---|---|
| Rust format | `cargo fmt --all --check` | 0 | |
| Rust lints | `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 | |
| Rust tests | `cargo test --workspace --locked --no-fail-fast` | 0 | 538 passed, 0 failed, 5 ignored |
| Dependency licences and bans | `cargo deny check` | 0 | |
| Rust advisories | `cargo audit` | 0 | |
| UI types | `npm --prefix apps/desktop run typecheck` | 0 | |
| UI lint | `npm --prefix apps/desktop run lint` | 0 | |
| UI tests | `cd apps/desktop && npx vitest run` | 0 | 524 passed in 29 files |
| UI build | `npm --prefix apps/desktop run build` | 0 | |
| npm advisories | `npm audit --prefix apps/desktop --audit-level=high` | 0 | 0 vulnerabilities |
| Crate boundaries | `python3 scripts/check-boundaries.py` | 0 | |
| Skills | `python3 scripts/check-skills.py` | 0 | |
| No stubs | `python3 scripts/check-no-stub.py` | 0 | |
| Third-party notices | `python3 scripts/third-party-notices.py --check` | 0 | |
| Licensing | `bash scripts/check-licensing.sh` | 0 | |
| Socket guards | `bash scripts/test-guards.sh` | 0 | |
| Forgery | `bash scripts/test-forgery.sh` | 0 | |
| Shell scripts | `shellcheck scripts/*.sh` | 0 | |
| Secrets in history | `gitleaks git --no-banner --redact .` | 0 | |
| Secrets in the tree | `gitleaks dir --no-banner --redact <git archive of HEAD>` | 0 | |
| Network namespaces | `bash scripts/test-netns.sh` | 2 | **Not runnable here**: `RTNETLINK answers: Operation not supported` (the cloud workspace has no network namespaces). Runs on Kali |

`scripts/check.sh` runs all of these in one go; it stops at `test-netns.sh` in this workspace.

### Feature inventory

Statuses: **Verified** (automated tests pass and the owner's 0.11.0 run used it without a finding),
**Unverified** (automated tests pass; not yet used in a real window, or no owner result is
recorded for it), **Partial** (part of the Burp feature exists), **Broken** (the owner's run found
it not working), **Planned**, **Absent**, **Blocked**. "Broken in part" means the owner used the
area and it worked, apart from the finding named.

Source of the owner results: section 4 of the owner's 0.12.0 prompt (their hand test of 0.11.0 on
Kali Rolling 2026.3, XFCE on X11, software-rendered WebKitGTK, 1920×982, every target a local
service on 127.0.0.1), copied as written to the channel's shared folder as
`aegis/docs/owner-test-0.11.0.md`. The owner counted 15 passes, 2 failures, 1 partial and 8 not
tested. Their report lists what worked (4.1), what did not (4.2) and what was not tested (4.3); it
does not number the 26 checks, so this table maps their wording to areas.

The paths in the owner's 4.1 list must not be removed, mocked or made worse; the release gate
holds them (see `VALIDATION.md`, "Paths that must keep working").

| # | Area | Status | Evidence and notes |
|---|---|---|---|
| 1 | Proxy, HTTPS interception, HTTP/1.1 and HTTP/2 | Verified | Owner: proxy started on 127.0.0.1:8080 when a project opened; HTTPS to an in-scope local service intercepted; out-of-scope TLS passed through without being read. Proxy and engine tests |
| 2 | CA creation, lock and unlock | Verified | Owner: CA created, locked and unlocked; private key encrypted and held in the desktop keyring |
| 3 | Browser launched by Aegis | Broken in part | Owner: non-loopback traffic reached the proxy; Chromium sent 127.0.0.1 around it (F-03) |
| 4 | Intercept (requests, responses, WebSocket) | Broken in part | Owner: request and response hold, edit and forward worked; hold time counted as latency (F-09). WebSocket hold not tested by the owner (blocked by F-03); cloud tests only |
| 5 | HTTP history and search | Broken in part | Owner: 119 exchanges captured; path column hidden at 1100×720 (F-07) |
| 6 | Dashboard | Broken in part | Owner: counts and severity summaries shown; dashboard said 118 recorded while History held 119 (F-15) |
| 7 | Match and replace | Unverified | Owner: its editor was sized well; no test result recorded |
| 8 | Repeater with environments | Verified | Owner: requests sent from Repeater; the MCP bridge opened a Repeater tab. Environments not exercised |
| 9 | WebSocket history and replay | Unverified | Cloud tests only; owner's WebSocket checks blocked by F-03 |
| 10 | Intruder | Broken in part | Owner: attack with three payloads and URL encoding worked; positions editor two lines high, Enter does not add a payload line (F-08) |
| 11 | Session handling (cookie jar, macros, rules) | Unverified | Owner: not tested |
| 12 | Passive and active scanner | Broken in part | Owner: passive and active scans of the local lab worked, reflected XSS found; one parameter gave 5 identical High and 11 Medium findings (F-10) |
| 13 | Collaborator client and `aegis-oob` | Broken in part | Owner: DNS, HTTP and HTTPS callbacks tied to the payload. Poll address port and scheme handling (F-05). Reviewed and cleared before 0.11.0 |
| 14 | Crawl | Partial | No JavaScript crawling |
| 15 | Access control testing | Unverified | No owner result recorded |
| 16 | Sequencer and Comparer | Verified | Owner: Sequencer analysed a planted weak token; Comparer took items and showed the diff. Sequencer base request editor two lines high (F-08) |
| 17 | Decoder, Logger, Organizer | Unverified | Owner: not tested |
| 18 | Site map | Unverified | Owner: not tested |
| 19 | Scope | Broken in part | Owner: one-form scope rule for 127.0.0.1:8000 with private networks allowed worked; start screen wording does not match what scope does (F-06) |
| 20 | Import and export (HAR, Burp XML, Burp issues, reports, project archives) | Broken | Owner: no dialog, file, error or log line for any export or for traffic import (F-02) |
| 21 | Project lifecycle | Partial | Owner: one-form project creation worked; step-by-step setup and the port-in-use error not tested. Archives built; temporary project parked (B6 part 2) Archive import not releasable until A-1 (KNOWN_GAPS SEC-10) is fixed |
| 22 | Aelo chat and models | Unverified | Owner could not chat (F-13) and approvals did not update (F-12); both fixed in the cloud, and Aelo now hosts the operator's own agents (ADR-0043, review passed). Kali check open |
| 23 | MCP bridge and agent sharing | Broken in part | Owner, with Claude Code: status, project, scope, history and exchange reads, masked headers, out-of-scope proposals refused, approve and reject, request sent, Repeater tab opened. Request bodies reach the agent unmasked (F-01, critical) |
| 24 | Window, keyboard, shutdown, command line, logs | Broken in part | Owner: Ctrl+L, Ctrl+K and Ctrl+1 to Ctrl+9 worked. Resize dead region (F-04); raw TLS library errors, GLib errors on close, socket left behind, `--version` opens the window, no Ctrl+Q, empty logs (F-11). Theme controls not tested |
| 25 | Upstream proxy | Partial | B4 (ADR-0044): HTTP, HTTPS and SOCKS5 upstreams with settings, keyring passwords and wiring; per-host rate on every send (`fb988b5`, `1914f8f`, `c896725`, `74fea1f`, `ffd5c1d`). Review passed with two Lows: releasable. Cloud tests only |
| 26 | Scanner insertion points (JSON, XML, multipart, headers, path) | Unverified | C2 done in the cloud: parameters, JSON values and numbers, XML, multipart, cookies, headers and path segments, with light, normal and thorough depth (`fd922e7`, `e617959`). Cloud tests only |
| 27 | Extension runtime | Planned | D1, ADR-0039 accepted |
| 28 | Race sending (request groups) | Blocked | Stopped by a platform safety check; not retried |
| 29 | DOM and client-side testing, request smuggling, headless daemon and CLI | Absent | |
| 30 | Kali verification of the current build | Partial | Owner's hand test of 0.11.0 only; no automated Kali run, and no accelerated-graphics or other-resolution coverage |

## 2. The owner's 0.11.0 findings and who owns them

Tested on Kali with software-rendered WebKitGTK against a local lab.

| ID | Finding | Owner | Priority | Where to start |
|---|---|---|---|---|
| F-01 | Request bodies reach the agent unredacted | Trust and Aelo | P0 | `aegis-mcp` `aegis_get_exchange` masks secret headers only |
| F-02 | Import and export dialogs do not open | Proxy and traffic | P0 | `apps/desktop/src-tauri/src/commands.rs` `ask_save_path` / `ask_open_path` (`rfd`); affects HAR, Burp XML, reports and project archives |
| F-03 | Chromium sends loopback targets around the proxy | Proxy and traffic | P0 | `crates/aegis-browser/src/lib.rs`: no `--proxy-bypass-list=<-loopback>` |
| F-04 | A region of the window stops responding after a resize | Design | P1 | |
| F-05 | Collaborator port and scheme handling | Scanner and Collaborator | P0 | Poll address model in `aegis-core/src/oob.rs` |
| F-06 | Scope wording does not match what scope does | Trust and Aelo | P0 | |
| F-07 | History hides the path | Design | P1 | |
| F-08 | Two-line editors; Enter does not add a line in Intruder payloads | Design | P1 | |
| F-09 | Intercept hold time counted as latency | Proxy and traffic | P1 | |
| F-10 | Duplicate findings | Scanner and Collaborator | P1 | |
| F-11 | Raw TLS library errors, GLib errors on close, socket left behind, `--version` opens the window, no Ctrl+Q, empty logs | Proxy and traffic | P1 | `apps/desktop/src-tauri/src/main.rs` has no argument handling |
| F-12 | Aelo approval cards do not update on their own | Trust and Aelo | P0 | |
| F-13 | The owner cannot chat with Aelo | Trust and Aelo | P0 | |
| F-14 | lintian: no manual pages, long description line | Integrator | P2 | Fixed in Phase 0 (section 5) |
| F-15 | Dashboard count one lower than History (118 against 119) | Proxy and traffic | P1 | Where the dashboard and History each count exchanges |

## 3. Who does what

| Agent | Branch | Owns |
|---|---|---|
| Design | `claude/project-thread-rweytu` | Workbench layout, editors, history columns, resize, every screen's look and keyboard use, `docs/design/**` |
| Trust and Aelo | its own session branch | Redaction boundary for agents and models, MCP, Aelo chat and models, approval reactivity, scope wording |
| Proxy and traffic | its own session branch | File dialogs, browser proxy settings, intercept timing, counts, shutdown, command line, logs, TLS error text |
| Scanner and Collaborator | its own session branch | Finding de-duplication, Collaborator address model, insertion points (C2) |
| Integrator and release (this thread) | `claude/project-thread-765j5h` | Merging, full gate after every merge, this plan, the 0.12.0 changelog and validation, independent reviews, packaging |

Agents started from `4826e68`; on their next sync they take `a453890` (Phase 0 on top of
`4826e68`), then the current head of `765j5h`. Agents push only their own branch; the integrator merges into `765j5h` and reports any
collision or regression to the coordinator.

## 4. Phases

**P0, trust and reliability (first):** F-01, F-02, F-03, F-05, F-06, F-12, F-13. An independent
security review starts when F-01 (redaction) and F-05 (Collaborator) land; nothing from those two
ships before it passes.

**P1, workbench layout:** F-04, F-07, F-08, F-09, F-10, F-11, F-15, and the Design agent's workbench
layout work.

**P2, depth and polish:** F-14, temporary project (B6 part 2), upstream proxy (B4), insertion
points (C2), then the extension runtime (D1).

## 5. Traceability

Updated by the integrator at each merge. "Evidence" names the test or record that shows the fix.

| Finding | Work item | Owner | Status | Evidence |
|---|---|---|---|---|
| F-01 | Redact request and response bodies before they reach an agent or a model | Trust and Aelo | Fixed in the cloud, independent re-check passed (releasable); N-6 fixed (`b0729db`); Kali check open | ADR-0042; `aegis-redact` unit and property tests (`tests/adversarial.rs`, the owner's `pass=password123` case); `aegis-core/tests/ai.rs` `request_bodies_and_response_secrets_never_reach_the_agent`, `references_are_filled_in_only_for_their_own_origin`, `a_hidden_value_moved_into_repeater_cannot_be_read_back`, `an_echoed_secret_is_hidden_even_from_an_exchange_never_read`; `aegis-redact/tests/corpus.rs`; `docs/releases/0.12.0/SECURITY_REVIEW.md`; review `docs/evidence/reviews/ADR-0042-redaction-review.md`; `ADR-0042-redaction-rereview.md` (`92eeebf`) |
| F-02 | File dialogs work on Kali (and fail with a clear message where they cannot) | Proxy and traffic | Fixed in the cloud; Kali check open | GTK chooser on the main thread; `file_dialog.rs` tests, `TrafficTransfer.test.tsx` (`53adf1a`, `12b3449`) |
| F-03 | Chromium proxies loopback targets | Proxy and traffic | Fixed in the cloud; Kali check open | `chromium_sends_loopback_targets_through_the_proxy`, `firefox_sends_loopback_targets_through_the_proxy`, `a_lab_addressed_by_its_loopback_ip_is_recorded` (`95dec8c`) |
| F-04 | Resize leaves no dead region | Design | In progress; Kali check needed | DMA-BUF renderer turned off on VMware and VirtualBox (`76085af`, `224cfc7`); not reproducible under Xvfb, cause unconfirmed |
| F-05 | Collaborator accepts the ports and schemes the owner used | Scanner and Collaborator | Fixed in the cloud; independent check and its addendum passed; releasable; Kali check open | `crates/aegis-scope/tests/adversarial.rs`, `crates/aegis-core/tests/live.rs`, `CollaboratorView.test.tsx` (`96b9d35`, `2538ede`); `docs/evidence/reviews/ADR-0038-collaborator-port-check.md` |
| F-06 | Scope wording matches behaviour | Trust and Aelo | Fixed in the cloud | Start screen, Proxy listener, Scope and Agents copy name what is passed through, captured, decrypted and actively sent; `Scope.test.tsx` (`bc1543b`) |
| F-07 | Path visible in History | Design | Fixed in the cloud | `apps/desktop/src/tools/columnLayout.test.tsx` (`c563530`); Kali check pending |
| F-08 | Multi-line payload editors | Design | Fixed in the cloud | `apps/desktop/src/ui/MessageEditor.test.tsx`, `primaryAction.test.tsx` (`8b508c7`); Kali check pending |
| F-09 | Hold time is not latency | Proxy and traffic | Fixed in the cloud; Kali check open | Schema 15 `hold_ms`; `time_held_in_intercept_is_recorded_apart_from_the_total`, `hold_time_is_stored_apart_from_the_total`, `timing.test.ts` (`cc89fc2`, `a39f683`) |
| F-10 | One finding per issue and location | Scanner and Collaborator | Fixed in the cloud | `crates/aegis-store/tests/scan_issues.rs`, `crates/aegis-core/tests/live.rs` in `da262c0`; Kali check pending |
| F-11 | Clean shutdown, `--version`, Ctrl+Q, useful logs, readable TLS errors | Proxy and traffic | Fixed in the cloud; Kali check open | `version_and_help_are_answered_without_a_window`, `logging.rs` tests, typed `TlsFailure` (`53adf1a`, `bf4ea64`); shutdown checked under Xvfb |
| F-12 | Approvals update without a reload | Trust and Aelo | Fixed in the cloud (`bc1543b`); Kali check open | `ai_chat_watch` long-poll (no polling); `the_window_hears_of_a_new_card_at_once`; `aelo.test.tsx` "shows a card the moment it is proposed, with the panel open" and "keeps the pending count while the panel is open" |
| F-13 | Aelo chat works with the owner's model | Trust and Aelo | Fixed in the cloud: models without tool calling answer; Aelo hosts the operator's own agents (Claude Code, Gemini CLI; Codex and Antigravity not yet verified) in a sandbox, review passed; Kali check open | `a_model_without_tools_still_answers_and_says_so`, `an_unreachable_local_model_gets_a_useful_message`; `aegis-agenthost` conformance and sandbox tests; `aegis-core/tests/hosted.rs`; `aelo.test.tsx` agent picker and Stop; agent host `dfb3f51`, `180a5fd`, `f5a0544`, `24ee815`; `ADR-0043-agenthost-review.md` |
| F-14 | Manual pages and a wrapped description | Integrator | Fixed | `packaging/man/*.1`, `scripts/build-deb.sh`, lintian run in `VALIDATION.md` |
| F-15 | Dashboard and History agree on the count | Proxy and traffic | Fixed in the cloud; Kali check open | History page and count in one transaction; `Projects.test.tsx`, `timing.test.ts` (`cc89fc2`) |

## 6. Release freeze (21 Dec 2026)

0.12.0 is frozen with Proxy's Repeater Follow redirect (`f7a824a`, migration `project_0020`),
Trust `8240dd8`, Scanner `02f4277` and Design `475d4c4` as the last work in. Later work goes to
0.12.1: Trust's agent sandbox check (`58591a3`, which waits on its C-1 fix) and Scanner
`f912927`. The package is built from the frozen tip and recorded in `VALIDATION.md`.

## 7. 0.12.1 plan (from 22 Dec 2026)

Two sources: the owner's 0.12.0 Kali run (`docs/evidence/kali/owner-test-0.12.0.md`, NO-GO on
G7, G8 and G15) and the bug hunt of the same day (`docs/evidence/reviews/bug-hunt-2026-12-22-ranked-list.md`,
79 bugs; details in the shared folder's `engine.md`, `trust.md` and `interface.md`). IDs: E for the
engine, T for Aelo, agents and redaction, U for the window. Each fix comes from its area's own
branch, is reviewed, and is merged here only after the review passes. The version bump and the
package wait for the coordinator.

Already merged for 0.12.1, each reviewed: Scanner `f912927` (a host scan's crawl shown as it goes)
and `8c9be69` (a host scan takes its scheme and port from its start entry, closes SEC-15); Trust
`58591a3`, `3ac0954` and `c20b54d` (a sandbox check in Aelo's "Your agents"); `aegis-mcp` and
`aegis-oob` answer `--version`.

### The owner's Kali failures

| Kali | Test | Bug | Area |
|---|---|---|---|
| F1 | G8, P3-ws-intercept | E-3: `ws://` through CONNECT neither recorded nor held | Engine |
| F2 | G15 | Claude Code cannot start in Aelo: pasta cannot join the sandbox's namespaces (SEC-21) | Aelo and agents |
| F3 | G7 | CONNECT rows exported and shown with a doubled host; HAR import gives the wrong host | Engine |
| F4 | N2 | U-1: Follow redirect sends no `exchangeId` | Window |
| F5 | N4 | A fixed issue stays Open and High after a rescan; an encoded occurrence keeps it open (related to E-5, E-6) | Engine |
| UR-1 | outside the IDs | Scrolling past the end of a long Aelo chat blanks the window and can hide waiting cards | Window |
| UR-2 | outside the IDs | Aelo stops after 8 steps while approvals wait | Aelo and agents |
| OBS-3 | outside the IDs | "Preview the selected exchange" box is one line tall; raw Markdown in Aelo; chat empty after a restart | Window |

### High, in fix order

U-2 (a running active scan or Intruder attack can become impossible to stop), T-1 (agents in two
projects read each other's project; SEC-16), U-1 (Follow redirect), U-3 (Intruder marks the wrong
characters in multi-line bodies), U-4 (Repeater loses edits), E-1 (the active scanner fails on
requests recorded over HTTP/2), E-2 (held HTTP/2 messages lost when the server closes), E-3
(`ws://` through CONNECT; SEC-17).

### Medium and Low, by area

- **Engine:** Medium E-4 to E-10, E-12 to E-14 (E-12, E-14 in SEC-19), E-16 to E-20; Low E-21 to E-29.
- **Aelo, agents and redaction:** Medium T-2 to T-13 (masking T-2 to T-5 in SEC-18, agent files
  T-9 and T-10 in SEC-20); Low T-14 to T-21 (T-15 needs a product decision, SEC-22).
- **Window:** Medium U-5 to U-18 (U-14: the proxy is off after switching projects, also seen on
  Kali); Low U-19 to U-31.

The owner also asked for an opt-in per-project mode in which Aelo sends low-risk in-scope requests
on its own, with limits and a Stop button, and an "Approve all" for a batch. That is a product
change, not a bug, and is not planned here until the coordinator schedules it.
