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
it not working), **Planned**, **Absent**, **Blocked**.

The owner's 0.11.0 run had 15 passes, 2 failures, 1 partial and 8 not tested. The integrator
has the list of shortcomings from that run (section 2), but not which check each pass belongs
to, so nothing is marked Verified yet. The Quality and release agent fills this in from the
owner's report.

| # | Area | Status | Evidence and notes |
|---|---|---|---|
| 1 | Proxy, HTTPS interception, HTTP/1.1 and HTTP/2 | Unverified | Proxy and engine tests. Owner: browser on Chromium bypasses the proxy for loopback targets (F-03) |
| 2 | Intercept (requests, responses, WebSocket) | Broken in part | Owner: hold time counted as latency (F-09). WebSocket hold built and tested in the cloud only |
| 3 | HTTP history and search | Broken in part | Owner: path column hidden (F-07) |
| 4 | Match and replace | Unverified | |
| 5 | Repeater with environments | Unverified | |
| 6 | WebSocket history and replay | Unverified | Cloud tests only |
| 7 | Intruder | Broken in part | Owner: two-line payload editors, Enter does not add a line (F-08) |
| 8 | Session handling (cookie jar, macros, rules) | Unverified | |
| 9 | Passive and active scanner | Broken in part | Owner: duplicate findings (F-10) |
| 10 | Collaborator client and `aegis-oob` | Broken in part | Reviewed and cleared; owner hit port and scheme handling (F-05) |
| 11 | Crawl | Partial | No JavaScript crawling |
| 12 | Access control testing | Unverified | |
| 13 | Sequencer, Decoder, Comparer, Organizer | Unverified | |
| 14 | Site map and scope | Broken in part | Owner: scope wording is inaccurate (F-06) |
| 15 | Import and export (HAR, Burp XML, Burp issues, reports, project archives) | Broken | Owner: import and export dialogs do not open (F-02) |
| 16 | Project lifecycle | Partial | Archives built; temporary project planned (B6 part 2, parked) |
| 17 | Kiro chat and models | Broken | Owner cannot chat with Kiro (F-13); approvals do not update by themselves (F-12) |
| 18 | MCP bridge and agent sharing | Broken in part | Agent request bodies are not redacted (F-01) |
| 19 | Window, shutdown, command line, logs | Broken in part | Resize dead region (F-04); GLib errors on close, socket left behind, `--version` opens the window, no Ctrl+Q, empty logs, raw TLS library errors (F-11) |
| 20 | Upstream proxy | Planned | B4, ADR first |
| 21 | Scanner insertion points (JSON, XML, multipart, headers, path) | Planned | C2 |
| 22 | Extension runtime | Planned | D1, ADR-0039 accepted |
| 23 | Race sending (request groups) | Blocked | Stopped by a platform safety check; not retried |
| 24 | DOM and client-side testing, request smuggling, headless daemon and CLI | Absent | |
| 25 | Kali verification of the current build | Partial | Owner's hand test of 0.11.0; automated Kali run not set up |

## 2. The owner's 0.11.0 findings and who owns them

Tested on Kali with software-rendered WebKitGTK against a local lab.

| ID | Finding | Owner | Priority | Where to start |
|---|---|---|---|---|
| F-01 | Request bodies reach the agent unredacted | Trust and Kiro | P0 | `aegis-mcp` `aegis_get_exchange` masks secret headers only |
| F-02 | Import and export dialogs do not open | Proxy and traffic | P0 | `apps/desktop/src-tauri/src/commands.rs` `ask_save_path` / `ask_open_path` (`rfd`); affects HAR, Burp XML, reports and project archives |
| F-03 | Chromium sends loopback targets around the proxy | Proxy and traffic | P0 | `crates/aegis-browser/src/lib.rs`: no `--proxy-bypass-list=<-loopback>` |
| F-04 | A region of the window stops responding after a resize | Design | P1 | |
| F-05 | Collaborator port and scheme handling | Scanner and Collaborator | P0 | Poll address model in `aegis-core/src/oob.rs` |
| F-06 | Scope wording does not match what scope does | Trust and Kiro | P0 | |
| F-07 | History hides the path | Design | P1 | |
| F-08 | Two-line editors; Enter does not add a line in Intruder payloads | Design | P1 | |
| F-09 | Intercept hold time counted as latency | Proxy and traffic | P1 | |
| F-10 | Duplicate findings | Scanner and Collaborator | P1 | |
| F-11 | Raw TLS library errors, GLib errors on close, socket left behind, `--version` opens the window, no Ctrl+Q, empty logs | Proxy and traffic | P1 | `apps/desktop/src-tauri/src/main.rs` has no argument handling |
| F-12 | Kiro approval cards do not update on their own | Trust and Kiro | P0 | |
| F-13 | The owner cannot chat with Kiro | Trust and Kiro | P0 | |
| F-14 | lintian: no manual pages, long description line | Integrator | P2 | Fixed in Phase 0 (section 5) |

## 3. Who does what

| Agent | Branch | Owns |
|---|---|---|
| Design | `claude/project-thread-rweytu` | Workbench layout, editors, history columns, resize, every screen's look and keyboard use, `docs/design/**` |
| Trust and Kiro | its own session branch | Redaction boundary for agents and models, MCP, Kiro chat and models, approval reactivity, scope wording |
| Proxy and traffic | its own session branch | File dialogs, browser proxy settings, intercept timing, counts, shutdown, command line, logs, TLS error text |
| Scanner and Collaborator | its own session branch | Finding de-duplication, Collaborator address model, insertion points (C2) |
| Integrator and release (this thread) | `claude/project-thread-765j5h` | Merging, full gate after every merge, this plan, the 0.12.0 changelog and validation, independent reviews, packaging |

Every agent branches from the newer of `rweytu` `4826e68` and `765j5h` `8856ba7`, which is
`4826e68`. Agents push only their own branch; the integrator merges into `765j5h` and reports any
collision or regression to the coordinator.

## 4. Phases

**P0, trust and reliability (first):** F-01, F-02, F-03, F-05, F-06, F-12, F-13. An independent
security review starts when F-01 (redaction) and F-05 (Collaborator) land; nothing from those two
ships before it passes.

**P1, workbench layout:** F-04, F-07, F-08, F-09, F-10, F-11, and the Design agent's workbench
layout work.

**P2, depth and polish:** F-14, temporary project (B6 part 2), upstream proxy (B4), insertion
points (C2), then the extension runtime (D1).

## 5. Traceability

Updated by the integrator at each merge. "Evidence" names the test or record that shows the fix.

| Finding | Work item | Owner | Status | Evidence |
|---|---|---|---|---|
| F-01 | Redact request and response bodies before they reach an agent or a model | Trust and Kiro | Open | |
| F-02 | File dialogs work on Kali (and fail with a clear message where they cannot) | Proxy and traffic | Open | |
| F-03 | Chromium proxies loopback targets | Proxy and traffic | Open | |
| F-04 | Resize leaves no dead region | Design | Open | |
| F-05 | Collaborator accepts the ports and schemes the owner used | Scanner and Collaborator | Open | |
| F-06 | Scope wording matches behaviour | Trust and Kiro | Open | |
| F-07 | Path visible in History | Design | Open | |
| F-08 | Multi-line payload editors | Design | Open | |
| F-09 | Hold time is not latency | Proxy and traffic | Open | |
| F-10 | One finding per issue and location | Scanner and Collaborator | Open | |
| F-11 | Clean shutdown, `--version`, Ctrl+Q, useful logs, readable TLS errors | Proxy and traffic | Open | |
| F-12 | Approvals update without a reload | Trust and Kiro | Open | |
| F-13 | Kiro chat works with the owner's model | Trust and Kiro | Open | |
| F-14 | Manual pages and a wrapped description | Integrator | Fixed | `packaging/man/*.1`, `scripts/build-deb.sh`, lintian run in `VALIDATION.md` |
