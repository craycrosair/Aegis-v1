<!-- SPDX-FileCopyrightText: 2026 The Aegis Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Acceptance tracker: Burp Suite Pro replacement

One table for every acceptance test that stands between Aegis and replacing Burp Suite
Professional: the M1 tests (AT-01..AT-14, `execution-sequence.md`) and the replacement tests
(R-01..R-15, from the research baseline, see
[BURP_REPLACEMENT_INTEGRATION.md](../roadmap/BURP_REPLACEMENT_INTEGRATION.md)).

## Rules

1. A test is **PASSED** only when its evidence file is committed under `docs/evidence/` and
   that file shows the measured output, the build (version and commit) and who ran it.
   A claim without a file stays at its previous status.
2. Replacement tests (R-xx) count only when run on Kali by an operator other than the build
   session (the research's rule). Cloud unit tests are **build evidence**, never acceptance
   evidence, and are listed separately.
3. A test that passed on an older build is **STALE** for a newer build until re-run, unless
   the change log shows the newer build did not touch what it measures.
4. Statuses: `PASSED`, `PARTIAL` (some clauses passed, each named), `FAILED`, `NOT RUN`,
   `NEEDS-OPERATOR` (needs a person at the window), `BLOCKED` (by a decision or stop), `STALE`.

## M1 acceptance (AT)

Last Kali run: 0.2.0, commit `65f4929`, 14 Dec 2026 ([results.md](M1/results.md)).
Current build: 0.10.0 (`3ae35d4`). Every row is STALE for 0.10.0 until the Kali job
([kali/KALI_JOB.md](kali/KALI_JOB.md)) runs.

| ID | Test | Status | Evidence |
|---|---|---|---|
| AT-01 | Install | PARTIAL (0.2.0: install, lintian, menu); STALE | [M1/at-01-install.md](M1/at-01-install.md) |
| AT-02 | CA creation | NEEDS-OPERATOR | — |
| AT-03 | Dedicated-profile trust | PARTIAL (baseline only); STALE | [M1/cert-stores-before.txt](M1/cert-stores-before.txt) |
| AT-04 | HTTPS capture H1 + H2 | NEEDS-OPERATOR | — |
| AT-05 | Byte fidelity | NEEDS-OPERATOR | fixtures only: [M1/server-hashes.txt](M1/server-hashes.txt) |
| AT-06 | Intercept | NEEDS-OPERATOR | — |
| AT-07 | Search and filter | NEEDS-OPERATOR | — |
| AT-08 | Repeater | NEEDS-OPERATOR | — |
| AT-09 | Scope enforcement | NEEDS-OPERATOR | — |
| AT-10 | Projects | PARTIAL (modes 0700/0600 on 0.1.0 data); STALE | [M1/results.md](M1/results.md) |
| AT-11 | Listener and egress | NEEDS-OPERATOR | — |
| AT-12 | Trust removal | NEEDS-OPERATOR | — |
| AT-13 | Stability | NEEDS-OPERATOR | — |
| AT-14 | No dead ends | PARTIAL (no-stub check only); STALE | [M1/at-14-no-stub.txt](M1/at-14-no-stub.txt) |

## Replacement acceptance (R)

Thresholds are the research's proposals, to be calibrated in the first baseline run (WP A3).

| ID | Test | Work packages | Status | Evidence |
|---|---|---|---|---|
| R-01 | Install, upgrade and purge on a fresh VM | A1 | NOT RUN | — |
| R-02 | Capture fidelity H1/H2/WebSockets vs TLS-keylogged capture | A1, B1 | NOT RUN (WebSocket messages recorded since B1, replayed and intercepted since B1b; needs the Kali capture comparison) | — |
| R-03 | Egress isolation (`test-netns.sh` over every tool) | A1, B4, C4, D1 | NOT RUN | — |
| R-04 | Session survival (60 min, 5-min expiry, CSRF rotation) | B2 | NOT RUN (B2 implemented and unit/integration tested; operator acceptance pending) | — |
| R-05 | Race conditions | B3 | BLOCKED (safety stop) | — |
| R-06 | Scanner accuracy (OWASP Benchmark) | A3, C2, C5 | NOT RUN | — |
| R-07 | Detection breadth (WAVSEP + Aegis lab) | A3, C2, C5 | NOT RUN | — |
| R-08 | Crawl coverage (Juice Shop, logged in) | C3 | NOT RUN (needs a Burp licence for the baseline) | — |
| R-09 | Authenticated scanning | B2, C3 | NOT RUN (B2 implemented; C3 browser automation planned) | — |
| R-10 | Out-of-band detection with restart | C4, C5 | NOT RUN (C4 not built) | — |
| R-11 | Interoperability (HAR, Burp XML, DefectDojo, upstream) | B4, B5 | NOT RUN | — |
| R-12 | Extension safety and power | D1, D2 | NOT RUN (D1 not built) | — |
| R-13 | Performance at scale | C1, E1 | NOT RUN | — |
| R-14 | Crash safety (`kill -9`) | B6, C1 | NOT RUN | — |
| R-15 | Field trial (3 testers × 2 engagements) | all | NOT RUN | — |

## Build evidence per work package (cloud)

Not acceptance. Recorded so a reviewer can see what the build session itself checked.

| WP | Build | What passed in the cloud | Record |
|---|---|---|---|
| — | 0.10.0 `3ae35d4` | fmt, clippy `-D warnings`, `cargo test --workspace`, static checks, deny, audit, gitleaks, lintian 0 errors | release notes in `debian/changelog` |
| A2 | 0.10.0+ (branch `claude/project-thread-765j5h`) | fmt, clippy `-D warnings`, `cargo test --workspace` (436 passed, 0 failed; includes `live.rs` active-scan tests that assert refused-by-scope counts), vitest 137 passed, typecheck, lint, vite build, boundaries, skills, no-stub, licensing, guards, forgery, shellcheck, deny, audit, notices | commit message of the A2 commit |
| B5 | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 449 passed, 0 failed; 11 interop unit tests (HAR parse, Burp items round trip byte for byte, Burp-written items, gzip-decoded HAR export, issues XML well-formed), 2 integration tests (import marks scope per origin, Burp XML round trip between projects, DTD entity refused, unknown formats refused), 6 UI tests; full gate list as A2 | commit message of the B5 commit |
| B2 | 0.10.0+ (branch `b2-session-handling`) | On Kali (excluding `aegis-desktop` pending system `-dev` apt packages): `cargo fmt --check`, `cargo clippy --workspace --exclude aegis-desktop --all-targets -- -D warnings`, `cargo test --workspace --exclude aegis-desktop` (454 passed, 0 failed, 5 ignored: 4 netns + 1 secret-service), `test-netns.sh` (4/4 passed), `test-forgery.sh`, `check-boundaries.py` (15 crates), `check-skills.py`, `third-party-notices.py --check`, `gitleaks`, `cargo deny`, `cargo audit`, `npm audit`, `vitest` (15 files, 147 passed including 4 `SessionView` tests), `typecheck`, `eslint`, `vite build` | `b2-session-handling` commit |
| B1 | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 486 passed, 0 failed; vitest 456 passed. WebSocket frame reader: 12 unit tests incl. a property test on arbitrary bytes, fragments, masking, permessage-deflate with and without context takeover; proxy end-to-end test (masked frame forwarded byte for byte, both directions recorded, connection summary); store paging, cut at 1 MiB, cascade delete; UI panel tests | commit message of the B1 commit |
| E1–E3 (design proposals) | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 488 passed, 0 failed; vitest 465 passed. Intercept starts the proxy from its empty state (start and refusal tests); native window colour follows the theme through a two-value `window_theme` command, with a test that the colours match `tokens.css` and the first paint; palette lists up to 5 history matches after a 150 ms pause and drops older answers (palette test, and an App test that picks a match and opens it in History) | commit message of the E1–E3 commit |
| B1b replay | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 495 passed, 0 failed; vitest 470 passed. Frame encoder round trip (masked and unmasked, all three length forms); proxy replay tests against a loopback WebSocket server: handshake bytes as written, every client frame masked, ping answered, echo and both directions recorded under the replay's exchange, refused upgrade (403) recorded and reported, out-of-scope and non-WebSocket requests refused with no connection, a scope change ends an open replay; engine test through Repeater history (send, Base64 refusal, close, per-project ownership, at most 4 open); UI tests (open, use a recorded message, Ctrl+Enter send, live list, close, refused handshake, server close noticed, closed on leaving) | commit message of the B1b replay commit |
| B1b interception | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 501 passed, 0 failed; vitest 477 passed. Frame splitter: byte-by-byte edges, oversized frame handed back, fragments and compressed frames never held, non-frame bytes and wrong masking handed back at once (the B1 pass-through test caught a stall here before the fix); proxy end to end: compression offer removed, control frame passed at once, message edited to the server and recorded as sent, server message held and forwarded, non-UTF-8 edit refused, drop never reaches the server, switching off releases the held message, summary counts 1 edited and 1 dropped; engine: setting saved apart from HTTP interception and survives reopening (schema 12); UI: WS rows and heading, no Content-Length box, toggle | commit message of the B1b interception commit |
| C4 client | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 505 passed, 0 failed; vitest 482 passed. Engine test against a loopback poll API: off by default, nothing handed out while off; poll address in scope refused (rule 3); payload domain refused for a public suffix, an in-scope host, an IP and a bare label, and when hosts under it are in scope (rule 4); turning on needs the secret, kept in the keyring (rule 7); payload host recorded with its purpose; poll matches a planted token, keeps a stray one unmatched, asks only for newer ids; wrong secret reported; once the poll host enters scope the next poll is refused with no connection made. Store test: settings, payloads, dedupe per server, detail cut on a character boundary, paging. UI tests: save with secret (field cleared after), refusal shown, payload and poll, refused secret. **Independent review (ADR-0038) not yet done.** | commit message of the C4 commit |
| C4 part 2 (scanner) | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 507 passed at that commit. Engine test `an_active_scan_plants_collaborator_payloads_and_a_callback_becomes_a_finding`: with the client off a scan plants nothing; on, each insertion point gets an SSRF URL and an `nslookup` command-injection payload with distinct tokens, recorded with exchange, probe and point; an HTTP callback on the SSRF token becomes a High, Certain `ssrf-oob` finding on the right host, exchange and parameter, and no command-injection finding is raised without its callback. ScannerView shows how many payloads were planted. **Not for release until the fresh ADR-0038 review.** | commit message of the C4 part 2 commit |
| C4 review fixes | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 516 passed, 0 failed; vitest 497 passed (with the design pass f52fba7); clippy, fmt, deny, audit, boundary, skills, no-stub, licensing, guard and forgery checks clean. Regression tests for the review's reproduced cases, each shown to fail with its fix removed where practical: R1 `a_poll_host_named_by_any_include_rule_is_refused_whatever_its_port_scheme_or_path` (port, scheme and path limited rules; refused on save and before a poll, no connection); R2 `a_poll_name_resolving_into_an_in_scope_range_is_refused_before_it_is_dialled` (fails with the connect-time check removed); R3 `a_payload_domain_under_a_port_limited_subdomains_rule_is_refused`; R4 `a_flood_of_large_callbacks_does_not_stop_a_real_one_being_stored` (40 callbacks of 8 KiB and a real one; fails with paging limited to one page). Also `callbacks_lost_to_a_restart_or_a_full_server_are_reported` (F-3), `two_projects_on_one_callback_server_keep_only_their_own_callbacks` (F-4), `deleting_a_project_removes_its_callback_secret_from_the_keyring` (F-7), scope test `naming_checks_ignore_scheme_port_and_path_limits`, server test `pages_stay_under_the_size_a_client_reads_and_say_what_was_dropped`, store test `only_this_projects_callbacks_are_kept_and_matched`, UI tests for warnings, ignored count, forget secret, keyring and load errors, and hidden characters shown as escapes in callbacks and WebSocket messages. **A fresh independent review is still required before release.** | `docs/evidence/reviews/ADR-0038-collaborator-review.md` (review of 30d835b); ADR-0038 amendment |
| C4 re-review fixes | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 534 passed, 0 failed; vitest 502 passed; clippy, fmt, deny, audit, boundary, skills, no-stub, licensing, guard and forgery checks clean. RR-1: `aegis-oob` server test `pages_measured_as_json_stay_under_the_cap_with_escape_heavy_callbacks` (547,103 bytes before the fix) and real-listener test `escape_heavy_callbacks_page_under_what_a_client_reads` (fails with the old sizing). RR-2: server test `the_secret_is_never_sent_and_every_answer_is_checked` (old header refused, nonce single-use and bound to the target, page MAC), HMAC against RFC 4231 case 2 on both sides, engine test `the_poll_secret_never_crosses_the_connection_even_to_the_wrong_program` (an in-scope lab app on the poll port gets one nonce request; the real server never sees the secret). RR-3: `a_poll_name_resolving_off_this_machine_is_refused_before_it_is_dialled` (fails with the loopback branch removed). RR-4: command payload holds the host only as a shell joins it; DNS-only SSRF Tentative, HTTP Certain and not lowered by a later lookup; joined-name lookup Firm. RR-5: evidence escapes in the engine and on the Scanner screen; wider hidden set. RR-6: `a_full_project_skips_no_callbacks_and_clearing_makes_room` (fails when the cursor moves past a refused callback); Clear callbacks with confirmation in the UI. RR-7: `callbacks_dropped_before_the_first_poll_are_reported`; cap counted once per page. **The reviewer's check of these fixes is still required before release.** | `docs/evidence/reviews/ADR-0038-collaborator-rereview.md` (re-review of 18588d2); ADR-0038 second amendment |
| C4 release follow-ups | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 538 passed, 0 failed; vitest 508 passed (with the design pass 6df73cb); clippy, fmt, deny, audit, boundary, skills, no-stub, licensing, guard and forgery checks clean. Reviewer's check `docs/evidence/reviews/ADR-0038-collaborator-check.md` cleared C4 for release. Follow-ups: RustCrypto `hmac` 0.13 with `sha2` 0.11 and constant-time `verify_slice`, RFC 4231 cases 2 and 6; `a_wrong_server_proof_or_a_wrongly_signed_page_is_refused` (fails with either client check removed); secrets of 32+ characters in the client and in `aegis-oob`, which makes and prints one when none is given (config test `a_short_secret_is_refused`); store test `a_callback_and_its_finding_are_kept_together`; first-poll drop warning only when a drop could be this project's. Also: WebSocket replay now records messages in wire order under load (the test failed once in a full parallel run). | ADR-0038 third amendment |
| Package 0.11.0 | 0.11.0 (branch `claude/project-thread-765j5h`, design 1dc8f6c) | `scripts/build-deb.sh` release build: `Aegis_0.11.0_amd64.deb`, 14,684,788 bytes, sha256 `9c8880cc41513da37b02311b1fb7f8b53532a97c634fd68a633f4b161230c0be`. `dpkg-deb -I`: version 0.11.0, section net, depends from dpkg-shlibdeps plus libnss3-tools. Contents: aegis-desktop, aegis-mcp, aegis-oob, desktop entry, icons, copyright, NOTICE, BRAND.md, THIRD_PARTY_NOTICES.md, changelog.gz (0.11.0). lintian: no errors; warnings: no man pages for the three binaries, first description line too long. Strings scan of the binaries and the UI bundle: no placeholder or sample data of ours (only library internals). Same tree: `cargo test --workspace` 538 passed, vitest 510 passed, clippy, fmt, deny, audit and repo checks clean. **Not installed or opened in a real window yet.** | `/mnt/project-files/aegis/Aegis_0.11.0_amd64.deb` |
| B6 archives | 0.10.0+ (branch `claude/project-thread-765j5h`) | `cargo test --workspace` 525 passed, 0 failed; vitest 500 passed. Archive stream: round trip at frame boundaries (0, 1, one frame less one, one frame, one more, two frames); wrong passphrase, foreign file, newer version, flipped bit, cut after a full frame, cut by one byte, one byte appended and a changed header all refused; absurd key cost refused before any work. Store: snapshot of an open project imports as a new project with a new id, its scope and OOB settings, and a free name; an added trigger, view or table, a newer schema version and a second project row are refused with nothing left behind; a non-database file refused; staging files from a crash removed on open. Engine: export refuses a short passphrase, writes an owner-only file whose content is not readable, leaves no partial file; wrong passphrase and a damaged file import nothing; a good archive imports as "acme (2)" with its scope. UI: passphrase length and confirmation checked before the dialog, passphrase cleared after saving, import result and refusal shown, archived projects not offered. Not checked in a real window yet. | ADR-0041 |
