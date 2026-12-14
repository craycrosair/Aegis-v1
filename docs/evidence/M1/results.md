<!-- SPDX-FileCopyrightText: 2026 craycrosair -->
<!-- SPDX-License-Identifier: LicenseRef-Proprietary -->
# M1 acceptance results

Commit `65f4929`, branch `claude/project-thread-h96jg3`, 14 Dec 2026, on the
owner's working Kali machine and **not** the Step 0 VM ([environment.md](environment.md)).

**Nothing below is marked passed unless its output was seen.** A clause that
needs the app driven through its window is NEEDS-OPERATOR, because the build has
no scriptable control surface ([G-1](known-gaps.md)). The steps for that run are
in [operator-run.md](operator-run.md).

| ID | Status | Evidence |
|---|---|---|
| AT-01 Install | **PARTIAL** | **Passed:** `lintian` exits 0 with no errors on the built package ([packaging.md](packaging.md)). Install, menu entry, remove and purge need the owner's sudo and a recorded run. Weakened here: 0.1.0 was already installed ([G-5](known-gaps.md)) |
| AT-02 CA creation | **NEEDS-OPERATOR** | No CA exists yet at `~/.local/share/aegis/ca`; `scripts/m1-acceptance.sh ca` is ready to assert modes and the plaintext-key search once it does |
| AT-03 Dedicated-profile trust | **PARTIAL** | Baseline of all 5 certificate stores recorded, the owner's own `47g769c9.default-esr/cert9.db` included (`cert-stores-before.txt`). The browser launch and the after-comparison need the owner's run |
| AT-04 HTTPS capture H1 + H2 | **NEEDS-OPERATOR** | Targets verified: `aegis-h2.test` negotiates HTTP/2.0 and `aegis-h1.test` HTTP/1.1, both logged with `$server_protocol`. Aegis-side capture needs the UI |
| AT-05 Byte fidelity | **NEEDS-OPERATOR** | Fixtures verified end to end: 5 MB `big.bin`, a 2,178,901-byte JSON POST whose SHA-256 matched at the recorder, gzip and brotli bodies with hashes in `server-hashes.txt` |
| AT-06 Intercept | **NEEDS-OPERATOR** | Recorder stores exact bytes of each request, so an edited request is checkable; holding and editing need the UI |
| AT-07 Search and filter | **NEEDS-OPERATOR** | Needs 10,000 exchanges loaded through the proxy |
| AT-08 Repeater | **NEEDS-OPERATOR** | Raw listener verified to keep duplicate `Content-Length` headers and CRLFs byte for byte |
| AT-09 Scope enforcement | **NEEDS-OPERATOR** | Needs Repeater and a driven browser |
| AT-10 Projects | **PARTIAL** | **Passed:** project directories 0700 and files 0600, checked against the real 0.1.0 project data. Restore-after-reopen and two-projects-never-mix need the owner's run |
| AT-11 Listener and egress | **NEEDS-OPERATOR** | `scripts/m1-acceptance.sh listener` is ready; the app was not running during this pass |
| AT-12 Trust removal | **NEEDS-OPERATOR** | Needs the Aegis browser profiles to exist first |
| AT-13 Stability | **NEEDS-OPERATOR** | 30-minute driven session |
| AT-14 No dead ends | **PARTIAL** | **Passed:** `check-no-stub: passed`, exit 0 (`at-14-no-stub.txt`). The visible-control walk needs the owner's run |

`scripts/m1-acceptance.sh offline`: **2 passed, 0 failed, 6 need the operator.**

## Gate requirements beyond the AT list

| Requirement | Status |
|---|---|
| SEC-2 suite | **PASSED** — `cargo test -p aegis-scope --test adversarial`: 46 passed, 0 failed |
| SEC-1 regression | **PASSED** — `revocation_after_the_last_read_stops_the_request ... ok`, no longer `#[ignore]`d |
| `scripts/check.sh` green in CI | **NOT RUN** — not run on this machine, and CI has not run on this commit |
| Mutation run on scope and egress | **NOT RUN** |

## Test fixtures used

All local, none reaching the internet. Built and verified during this pass.

| Fixture | Where | Verified |
|---|---|---|
| nginx, HTTP/2 vhost | `aegis-h2.test` → `192.168.1.34:8443` | negotiates HTTP/2.0 |
| nginx, HTTP/1.1-only vhost | `aegis-h1.test` → `192.168.1.34:8443` | negotiates HTTP/1.1 when h2 is offered |
| Recording upstream | `127.0.0.1:8099`, proxied at `/upload` | 2,178,901-byte POST, SHA-256 matched source |
| Raw TCP listener | `127.0.0.1:8097` | duplicate `Content-Length` kept byte for byte |
| OWASP Juice Shop | not started | needs the owner's sudo for docker |

nginx runs unprivileged from a dedicated prefix, bound to `192.168.1.34:8443`
only; the system nginx service and config were not touched. The test target's CA
is given to Aegis through `SSL_CERT_FILE`, never added to the system store
(`rustls-native-certs` 0.8.5 honours that variable), so AT-03's comparison stays
meaningful. No browser profile of the owner's was read or written.
