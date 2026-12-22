<!-- SPDX-FileCopyrightText: 2026 The Aegis Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Aegis 0.12.1: validation (draft)

22 December 2026, version 0.12.1 in the code. The full gate has run on the final code (below). The package is built (below);
the owner's Kali run comes next, and its column stays empty until it has run.
"Cloud" means the integrator's cloud workspace; "Kali" means the owner's machine.

## Reviews

| Work | Commits merged | Review record | Result |
|---|---|---|---|
| Interface batch 1 (U-1 to U-4, U-8, U-9, U-26, E-11, UR-1) | `492b6fc` | `0.12.1-interface-batch1-review.md` (`056be2b`) | Passed |
| Interface batches 2 and 3, review fixes IN-1 and MD-1 | `7df9b28`, `6e4125d`, `96391b9` | `0.12.1-interface-batch2-review.md` (`94d1d05`) | Passed |
| Interface: logging of commands that never started, chat-not-kept note | `b4bd0a6` | `0.12.1-interface-batch2-review.md` (`6120a60`) | Passed |
| Trust batches 1 and 2 (F2, T-1 to T-13, UR-2, G-1) | `756801b` (with `25fde5d`) | `0.12.1-trust-batch1-review.md` (`1aaddbd`), `0.12.1-trust-batch2-review.md` (`836768a`) | Passed |
| Trust batch 3 (T-14 to T-21, T7-1, T8-1, T12-1) | `2271f77` | `0.12.1-trust-batch2-review.md` (`66cf267`) | Passed, LOG-1 Low |
| Trust LOG-1 fix | `d93bfea` | `0.12.1-trust-batch2-review.md` (`5c7015d`) | Passed |
| Trust EB2-2 (Aelo says an answer stopped early) | `c94c5ab` | `0.12.1-engine-batch2-review.md` (`99f3b7c`) | Passed |
| Engine batch 1 (E-1 to E-3, E-5, E-15, E-19, E-21, F1, F3, F5) with RX-1 to RX-3 | `31016a0`, `aff40cd`, `a6a0ae1`, `448717c` | `0.12.1-engine-batch1-review.md` (`ab33ede`) | Passed |
| Engine batch 2 (Medium and Low engine bugs) with EB2-1 | `77449a3`, `511921f` | `0.12.1-engine-batch2-review.md` (`f36f122`) | Passed |
| Engine batch 3 (E-28, E-29, RX-4, RX-5, migration 23) | `e09e43d` | `0.12.1-engine-batch3-review.md` (`e7188b8`) | Passed |
| Interface: Mark as fixed, log rate (with engine batch 3) | `97e17dd`, `f14b43e` | `0.12.1-interface-batch2-review.md` (`99d30c7`) | Passed |
| From the 0.12.0 queue: Scan this host progress and origin, sandbox check, `--version` | `f912927`, `8c9be69`, `58591a3`, `3ac0954`, `c20b54d`, `27cc4af`, `1ab819e` | `scanner-0.12.0-review.md` and `ADR-0043-agenthost-review.md` (`acd85fe`), `prerelease-0.12.0-check.md` (`0b4e004`) | Passed |

## Light checks after each merge

Each merge since `6873d6a` ran fmt, clippy, the tests of the crates it changed, the UI checks and
gitleaks before its push. Those are not the full gate.

| Date | Merge | Tip | Rust tests of changed crates | UI tests |
|---|---|---|---|---|
| 22 Dec 2026 | Interface `492b6fc`, trust `756801b`, engineering standard | `4605735` | 460 passed, 0 failed | 669 passed |
| 22 Dec 2026 | Interface `96391b9` | `e4e1d37` | 335 passed, 0 failed | 709 passed |
| 22 Dec 2026 | Trust `2271f77` | `cfc0fda` | 487 passed before, all after the merge fix | 710 passed |
| 22 Dec 2026 | Engine to `448717c` | `500fcad` | 512 passed, 0 failed | 711 passed |
| 22 Dec 2026 | Trust `d93bfea` | `9b40c99` | 261 passed, 0 failed | 711 passed |
| 22 Dec 2026 | Engine to `511921f` | `633ffb8` | 758 passed, 0 failed | 712 passed |
| 22 Dec 2026 | Interface `b4bd0a6` | `b2412e5` | 33 passed, 0 failed (desktop crate) | 718 passed |
| 22 Dec 2026 | Trust `c94c5ab` | `6b5d289` | 231 passed, 0 failed (aegis-core) | 718 passed |
| 22 Dec 2026 | Interface `f14b43e` (with engine batch 3 and Mark as fixed) | `e66225e` | 578 passed, 0 failed, 2 ignored | 722 passed |

## Migrations

| Date | Check | Result |
|---|---|---|
| 22 Dec 2026 | A project made by 0.12.0's store code (`130c6f2`) with a CONNECT row, a row left open and a whole row, opened by the merged code at `448717c` | Moved to schema 22; the CONNECT row lost its doubled host and is found at `https://127.0.0.1:8000`; the open row says no response was recorded; the whole row unchanged |
| 22 Dec 2026 | The same file taken down with `down/project_0022.sql` and `down/project_0021.sql` | Schema 20, identical to the 0.12.0 file; integrity check ok; reopened by 0.12.0's code with all three rows |
| 22 Dec 2026 | A project made by 0.12.0's store code (`130c6f2`) with three scan issues: one open (High), one "Not found in last scan" (High), one dismissed with two occurrences (Medium); opened by the merged code at `f14b43e` | Moved to schema 23; all three issues kept with their states and occurrences, no fixed mark and no retest note; Mark as fixed then set on the open one |
| 22 Dec 2026 | The same file taken down with `down/project_0023.sql`, `0022` and `0021` | Schema 20 and every `scan_issue` row and value identical to the 0.12.0 file; 4 occurrences kept; integrity check ok; reopened by 0.12.0's code, which lists the same three issues in the same states (the issue marked as fixed is open again, as the down migration says) |

## Full gate

Runs on the final code, after the engine's last test-only commit. Known to be
sensitive to a busy machine: the keyboard test in `Projects.test.tsx` (5 second limit) and the
E-18 cut-off scan test until its fix is in. A failure is reported and run again alone, never
skipped or loosened.

| Date | Tip | Rust | UI | Checks | Notes |
|---|---|---|---|---|---|
| 22 Dec 2026 | `5dc8ffa` (release prep `985c2be` with engine `936ce3d`), version 0.12.1, after `cargo clean` in this checkout's own target folder | 921 passed, 0 failed, 7 ignored | 723 passed in 45 files | 21 of 22 exit 0 | fmt, clippy `-D warnings`, the whole workspace's tests, typecheck, lint, vitest, UI build, `npm audit --audit-level=high`, `cargo deny`, `cargo audit`, check-boundaries, check-skills, check-no-stub, third-party notices, check-licensing, test-guards, test-forgery, shellcheck, gitleaks over history and over the exported tree: all exit 0. Nothing failed, so nothing was rerun. `test-netns.sh` cannot run here (exit 2: "RTNETLINK answers: Operation not supported", no network namespaces in this workspace). 12 minutes from a clean build |

## Package

| Date | Build | Check | Result |
|---|---|---|---|
| 22 Dec 2026 | 0.12.1 from `d3acd0b` (pushed, clean tree), `scripts/build-deb.sh` after `cargo clean` in this checkout's own target folder; `Aegis_0.12.1_amd64.deb`, 16,109,534 bytes, sha256 `2511d65dec6a16d70ba641358549712a91d4d8f6a7444397b33c92a738d8b13e` (the copy in the project folder read back with the same hash) | lintian; `dpkg -I`; `dpkg -c`; versions; licences; install over 0.12.0 | lintian clean. Version 0.12.1; Depends include `libc6 (>= 2.39)`, `libnss3-tools`, `bubblewrap` and `passt`; Recommends `firefox-esr, chromium`. Same file list and modes as the 0.12.0 package. `aegis-desktop`, `aegis-mcp` and `aegis-oob --version` each print 0.12.1; the packaged changelog opens with 0.12.1. `copyright` is Apache-2.0, and `NOTICE` and `THIRD_PARTY_NOTICES.md` match the repository's. On this workspace (Ubuntu 24.04, `passt` installed from its archive for this), the 0.12.0 package installed, then 0.12.1 unpacked over it with `dpkg -i`, set up without a warning, and `dpkg -V aegis` found nothing changed; removed afterwards. Not opened in a window here. Unsigned |

## The owner's checks on Kali

The owner's 0.12.0 run is in `docs/evidence/kali/owner-test-0.12.0.md` (NO-GO on G7, G8, G15).
For 0.12.1 the failed IDs to repeat are G7, G8, G15, N2, N4 and P3-ws-intercept, with UR-1, UR-2
and OBS-3, and the tests left untested (N3, P3-setup, P3-organizer, P3-sessions).

| ID | 0.12.0 on Kali | Fix in 0.12.1 | 0.12.1 on Kali |
|---|---|---|---|
| G7 | Failed: CONNECT rows exported with a doubled host | F3 (`31016a0`, migration 21) | |
| G8, P3-ws-intercept | Failed: plain `ws://` not recorded or held | F1, E-3 (`31016a0`) | |
| G15 | Failed: Claude Code cannot start in Aelo | F2 (`39ee962`) | |
| N2 | Failed: Follow redirect sent nothing | F4, U-1 (`492b6fc`) | |
| N4 | Failed: a fixed issue stayed Open and High | F5 (`31016a0`, `aff40cd`, `a6a0ae1`, `448717c`) | |
| UR-1 | Blank window after scrolling Aelo | `492b6fc` | |
| UR-2 | Aelo stopped after 8 steps with cards waiting | `df32e51` | |
| OBS-3 | Preview box one line tall | `7df9b28` | |
