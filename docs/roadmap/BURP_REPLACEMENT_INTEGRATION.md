<!-- SPDX-FileCopyrightText: 2026 The Aegis Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Burp Suite Pro replacement: research integrated against the code

Baseline: the research report "Aegis vs Burp Suite Pro: replacement research" (15 Dec 2026),
which the owner set as the competitive baseline. That report read only the 0.10.0 status
report, not the code. This file checks each of its claims against the repository at
`3ae35d4` (0.10.0) and records what the programme does about it. It does not repeat the
research; the research stays the source for Burp, Caido and ZAP behaviour.

Status words:

- **Implemented**: code exists and its cloud tests pass. Not proven on Kali unless the
  [acceptance tracker](../evidence/ACCEPTANCE_TRACKER.md) says so.
- **Partial**: some of the capability exists; the missing part is named.
- **Missing**: not in the tree.
- **Blocked**: stopped by a decision or a stop that this programme does not override.

## 1. Gap matrix (research claim vs repository evidence)

| # | Research claim | Verdict | Evidence in the repository | Correction to the research |
|---|---|---|---|---|
| 1 | HTTPS interception over HTTP/1.1 and HTTP/2 | Implemented | `crates/aegis-proxy/src/h1.rs`, `h2.rs`, `certs.rs`, `tunnel.rs`; tests `crates/aegis-proxy/tests/proxy.rs` | none |
| 2 | WebSockets "not described" | **Built (cloud)** | Recording built in B1 (20 Dec 2026): the relay forwards byte for byte and records every message in both directions, unmasked and inflated (`permessage-deflate`), under the upgrading exchange (`aegis-http/src/ws.rs`, `aegis-proxy/src/ws.rs`, History, WebSocket tab). Replay built in B1b (20 Dec 2026): a new connection opened with the recorded handshake, sent as recorded through the scope gate under the scope lease; the operator sends text or Base64 binary messages, pings are answered, and both directions are recorded under the replay's own exchange (`aegis-proxy/src/ws_replay.rs`, History, WebSocket tab, Replay). Interception built in B1b (20 Dec 2026): with WebSocket ticked in Intercept's Hold group (beside Requests and Responses), a message that fits one frame is held in Intercept and forwarded, edited or dropped; history keeps what was sent and the connection's note counts edits and drops; a handshake made while it is on is offered no compression (the `Sec-WebSocket-Extensions` offer is removed and noted), because a replaced or dropped compressed message would break the shared compression state. Limits: messages split over several frames, connections that negotiated compression, frames over 4 MiB and WebSockets over HTTP/2 are passed on unheld; bytes that are not valid frames pass on as received. Replay does not apply session-handling rules, and the server's `Sec-WebSocket-Accept` is shown but not checked | `crates/aegis-proxy/tests/proxy.rs` `websocket_messages_are_recorded_in_both_directions`; `crates/aegis-proxy/tests/ws_replay.rs`; `crates/aegis-core/tests/live.rs` `a_recorded_websocket_handshake_is_replayed_and_its_messages_recorded`, `holding_websocket_messages_is_saved_with_the_project_apart_from_http`; `ws_replay.rs` `websocket_messages_are_held_edited_and_dropped_in_intercept` |
| 3 | Intercept, match and replace | Implemented | `aegis-proxy/src/intercept.rs`, `rewrite.rs`, `store/src/match_rule.rs`, `tools/InterceptView.tsx`, `MatchReplaceView.tsx` | none |
| 4 | Repeater with variables | Implemented | `aegis-proxy/src/repeater.rs`, `core/src/environment.rs`, `store/src/environment.rs`, `tools/EnvironmentsPanel.tsx`; follow redirects by a press or on their own (never, same host, in scope), hop limit, cookies only when ticked (`core/src/redirect.rs`, migration `project_0020`) | none |
| 5 | Request groups and race sending | **Blocked** (B3) | Nothing in the tree; the single-packet HTTP/2 work was stopped by a platform safety check on 14 Dec 2026 | The research asks to "resolve the earlier safety stop". A safety stop is final and is not retried or worked around; B3 stays blocked (see §4) |
| 6 | Intruder | Implemented | `aegis-proxy/src/intruder.rs` (`AttackType`: Sniper, BatteringRam, Pitchfork, ClusterBomb), cap `MAX_RUN_REQUESTS = 5_000` in `core/src/intruder.rs` | none |
| 7 | Session handling (cookie jar, macros, validity rules) | Implemented | `crates/aegis-core/src/session.rs`, `crates/aegis-proxy/src/session.rs`, `crates/aegis-store/src/session.rs`, `crates/aegis-model/src/session.rs`, `apps/desktop/src/tools/SessionView.tsx`; tests `crates/aegis-core/tests/live.rs`, `crates/aegis-store/tests/session.rs`, `SessionView.test.tsx` | Operator acceptance (R-04) pending |
| 8 | Crawling | Partial | `core/src/crawl.rs`: breadth-first, `MAX_CRAWL_PAGES = 300`, `MAX_CRAWL_DEPTH = 10`; `proxy/src/crawl.rs` builds GET requests only; no JavaScript | none |
| 9 | Authenticated scanning | Partial | B2 session rules apply cookie jar, pre-send refresh, and validity-triggered login macros across Scanner, Crawl, Intruder, and Repeater (`core/src/session.rs`); automated browser login recorder (C3) remains planned | none |
| 10 | Active scanning | Partial | 7 checks in `proxy/src/active.rs`. Engine probes selected exchanges at their own method (`core/src/scan.rs` `scan_active_inner`, `explicit`); the Scanner tab calls `scanActive(projectId)` with no ids, so the UI reaches only the GET-only broad scan. Insertion points are query and form-body values only (`active.rs` `insertion_points`). Failed probes are dropped with `Err(_) => continue`, so errors are invisible | Confirms the research; adds the silent error drop |
| 11 | Send to Scanner | Partial | `App.tsx` calls `scanPassive(projectId, [row.id])` only; failures are not shown | none |
| 12 | Passive scanning | Implemented | `aegis-proxy/src/passive.rs`, `MAX_SCAN_EXCHANGES = 20_000` | No consolidation of repeated issues across hosts beyond upsert by kind/host/path |
| 13 | API testing | Partial | `core/src/import.rs` + `tools/ImportPanel.tsx` import OpenAPI, Swagger and Postman into Repeater; no API scan, no GraphQL | none |
| 14 | Out-of-band (Collaborator) | **Partial** | Client built in C4 (20 Dec 2026) under ADR-0038: per-project settings (poll address on this machine, payload domain; off by default), the poll secret in the OS keyring (`CallbackKeyring`, removed with the project), the poll host and payload domain refused when any include rule names them whatever its port, scheme or path, and every dialled address checked against loopback and the scope's ranges; payload hosts of 100 random bits recorded with their purpose; paged one-GET polls through `Egress::service_call` (5 s, 256 KiB) only while the Collaborator screen is open; only this project's callbacks kept, with warnings when the server restarted or dropped some (project schema 13). The active scanner plants SSRF and command-injection payloads and raises findings from callbacks (C4 part 2). Reviewed three times and cleared for release on 20 Dec 2026 (challenge-response poll that never sends the secret, signed pages, paging measured as sent) | `crates/aegis-core/tests/live.rs` (Collaborator tests, R1 to R4); `crates/aegis-store/tests/oob.rs`; `crates/aegis-oob` tests; `CollaboratorView.test.tsx` |
| 15 | DOM / client-side testing | Missing | none | Out of 1.0 per the research's own definition |
| 16 | Access control testing | Implemented | `core/src/access.rs`, `store/src/access.rs`, `tools/AccessView.tsx` (≤ 8 roles, ≤ 25 requests per run) | none |
| 17 | Sequencer | Implemented | `core/src/sequencer.rs`, `proxy/src/sequencer.rs` | none |
| 18 | Request smuggling tooling | Missing | none | Out of 1.0 |
| 19 | Extensions | Missing | No runtime; `wasmtime` not a dependency | Decided in ADR-0039 (Accepted) |
| 20 | Headless engine daemon / CLI | Missing | The engine lives in the Tauri process (`apps/desktop/src-tauri`); `aegis-ipc` is the agent socket only | none |
| 21 | MCP and AI | Implemented | `crates/aegis-mcp`, `crates/aegis-ai`, Aelo panel (`apps/desktop/src/aelo`) | none |
| 22 | Burp data interop, HAR, upstream proxy | Partial | HAR 1.2 and Burp saved-items XML import and export, and Burp issues XML export, built in B5 (`crates/aegis-core/src/interop.rs`). Upstream proxies (HTTP, HTTPS, SOCKS5, per-host rules) in `aegis-net` since B4 (ADR-0044) | `crates/aegis-core/tests/interop.rs`, `crates/aegis-net/tests/upstream.rs` |
| 23 | Reporting | Partial | `core/src/report.rs`: HTML and XML (own schema). No Burp issues XML schema, no Markdown/DOCX, no CVSS | none |
| 24 | Project lifecycle | Partial | One SQLite database per project (`store/src/project_db.rs`). Encrypted project archives (B6, ADR-0041): save any open project as one `.aegis-project` file (Argon2id + XChaCha20-Poly1305 stream, passphrase of 12 or more characters) and add one back as a new project after integrity, schema-identity and foreign-key checks; wrong passphrase, damage, cuts and added bytes create nothing. Not built yet: temporary project, start-up configuration file | `crates/aegis-ca/src/archive.rs` tests; `crates/aegis-store/tests/archive.rs`; `crates/aegis-core/tests/live.rs` `a_project_round_trips_through_an_encrypted_archive_and_bad_ones_fail_closed`; `ProjectArchive.test.tsx` |
| 25 | Kali verification | Missing for ≥ 0.3.0 | `docs/evidence/M1/results.md`: AT-01 partial, AT-02..AT-13 NEEDS-OPERATOR; nothing after 0.2.0 driven on Kali | none |

## 2. Architecture recommendations: keep, improve, redesign

| Recommendation | Decision | Why |
|---|---|---|
| Keep one egress crate, scope + lease gate, byte codec, sealed CA, SQLite per project, MCP approval model | **Keep** | Already the design (ADR-0003, 0004, 0006, 0007) |
| Split `aegis-proxy` (9.0k lines) into proxy, tools, scan, crawl crates | **Defer** | A split is a rewrite of working code with no user-visible gain today. Do it when C2 (scan engine) starts, moving `active.rs`/`passive.rs` only |
| SQLite WAL, content-addressed bodies, virtualised tables | **WAL and table virtualisation: verify first**; content-addressed bodies deferred to E1 | Measure with R-13 before rewriting storage |
| HTTP/2 frame control for single-packet | **Blocked** | Tied to the B3 safety stop |
| WebSockets in proxy, history, intercept, Repeater | **Do (B1)** | Pass-through exists; recording is additive |
| Engine as daemon (C1) | **Plan, not yet** | Large; core manual workflows come first. Every new subsystem is built in `aegis-core` behind `Engine`, which is the daemon's future body, so nothing built now is thrown away |
| Browser as a DevTools-controlled instrument (C3) | **Plan** | Needs a new process and socket exception in `scripts/check-boundaries.py`; owned by `aegis-browser` |
| Extensions as Wasm components (D1) | **Accepted** (ADR-0039) | |
| OOB as declared infrastructure (C4) | **Accepted** (ADR-0038, via `service_call`) | |

## 3. Work packages (research IDs mapped onto this programme)

The research's 21 work packages are adopted as **Phase R**, appended to the existing
programme in `work-packages.md` (shared project folder). Nothing in Phases 0–10 is removed;
where a Phase-R package covers an existing one, the existing one is marked as superseded
there. Order is by dependency, then by how often an ordinary engagement needs it.

| Order | WP | Title | Depends on | Status |
|---|---|---|---|---|
| 1 | A1 | Kali acceptance run of the current build | — | Job written: [`docs/evidence/kali/KALI_JOB.md`](../evidence/kali/KALI_JOB.md). Held by the owner on 15 Dec 2026 until the build is useful to pentesters day to day; every R-xx stays NOT RUN until then |
| 2 | A2 | Wire the scanner UI (active on selection, Send to Scanner active, errors shown) | — | Built (cloud checks); Kali NOT RUN |
| 3 | B5 | HAR and Burp saved-items XML import/export; Burp issues XML export | — | Built (cloud checks); Kali NOT RUN |
| 4 | B2 | Session handling: cookie jar, session rules, login macros, validity checks | — | Implemented (unit, integration & frontend tests pass); Kali operator acceptance (R-04) pending |
| 5 | B1 | WebSocket message recording, history, replay and interception | — | Built (cloud checks; Kali NOT RUN): recording and history (B1), replay and interception (B1b) |
| 6 | C4 | Collaborator client (ADR-0038) | ADR-0038 | Done (cloud checks): client, Collaborator screen and scanner payloads; cleared for release by the independent reviewer |
| 7 | B6 | Temporary project, project bundle export/import, start-up config | ADR-0041 | Encrypted archives built (cloud checks); temporary project and configuration file next |
| 8 | B4 | Upstream proxy (HTTP/SOCKS5) through `aegis-net` | ADR-0044 | Built (21 Dec 2026, cloud checks; Kali NOT RUN): HTTP, HTTPS and SOCKS5 upstreams per project with ordered per-host rules, passwords in the keyring, history records the upstream; engine part passed independent review (`ADR-0044-upstream-review.md`), settings and wiring (`74fea1f`) under re-check |
| 9 | C2 | Scan engine core: insertion points (JSON, XML, multipart, cookie, header, path, nested), tiers, error accounting | — | **Done (21 Dec 2026, 0.12.0):** the operator chooses parameters (query, form and multipart fields; file parts left alone), JSON values by path (strings, and numbers sent as strings), XML element text and attribute values by path, cookies, headers and path segments per scan (`aegis-proxy` `insertion_points_for`, `ScanInsertionPoints`); payloads are encoded for each place so the body stays well-formed; an XML body with a document type or other declaration, or that does not nest, gives no points; `Host`, `Cookie` as a whole and framing headers are never points; the scope is read again for each request before its probes. Tiers (`ScanTier`): light keeps the checks read from how the value comes back, normal sends every check once, thorough adds database-error variants and a Windows traversal path. Error accounting was already in |
| 10 | C5 | Check library (SQLi boolean/time/OOB, XSS, cmdi OOB, SSRF/XXE OOB, CORS …) | C2, C4 | Planned |
| 11 | A3 | Benchmark harness (OWASP Benchmark, WAVSEP, Juice Shop, Aegis lab) | — | Planned; runs on Kali (cloud has no container registry access) |
| 12 | C6 | API scanning (OpenAPI, Postman, GraphQL) | C2 | Planned |
| 13 | E2 | Reporting and evidence (CVSS, Markdown, DOCX, highlighted evidence) | — | Planned |
| 14 | D1 | Extension runtime (ADR-0039) | ADR-0039 | Planned |
| 15 | D2 | Declarative check language | C2, D1 | Planned; BCheck importer needs a legal check first |
| 16 | C1 | Engine daemon | A1 | Planned |
| 17 | D3 | CLI and CI | C1 | Planned |
| 18 | D4 | MCP expansion | C1 | Planned |
| 19 | C3 | Browser automation (DevTools) | C1, B2 | Planned |
| 20 | E1 | Performance and soak | C1 | Planned |
| 21 | E3 | Independent security review of new egress paths and the extension host | B4, C3, C4, D1 | Per package, plus a final pass |
| — | B3 | Request groups and race sending | — | **Blocked** by the safety stop |

**Reordering against the research.** The research put C1 (daemon) before the scanner. This
programme builds B2, B5, B1, C4 and C2 inside `aegis-core` first, because each is a
self-contained engine feature that the daemon will host unchanged, and each is something a
tester uses every day. C1 moves the same `Engine` behind a socket later.

## 4. Unresolved questions from the research, answered

| Question | Answer |
|---|---|
| WebSockets in the code? | Recorded since B1; replayed and intercepted since B1b, with the limits in row 2. |
| ADR-0038 | Accepted: option A, realised through the existing `Egress::service_call` path. |
| ADR-0039 | Accepted: Wasmtime components, deny-by-default capabilities, no sockets. |
| The single-packet safety stop | It was a platform safety check, not a design finding. It is not retried and no other route to the same code is attempted. B3 stays blocked; the research's "resolve the earlier safety stop" is declined. |
| Chromium automation boundary | `aegis-browser` owns the DevTools controller; the exception goes in `scripts/check-boundaries.py` with its own ADR when C3 starts. |
| Burp baseline runs | Need a Burp Pro licence on the Kali machine; only the owner can provide one. R-06..R-08 and R-13 cannot pass without it. |
| BCheck subset legality | Open; D2's importer is not built until a licence or legal check is recorded. The Aegis check language is built regardless. |
| Solo or team | Treated as solo for 1.0 (no team features). |

## 5. Delegation to Antigravity (agy)

Per-package execution prompts for agy are in `agy-master-prompt.md` (shared folder, section
"Phase R prompts"). `agy` runs only through `scripts/agy-delegate.sh` (ADR-0008). The cloud
build session cannot reach agy; whatever agy produces is integrated, reviewed and tested
here before it lands.
