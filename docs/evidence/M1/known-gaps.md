<!-- SPDX-FileCopyrightText: 2026 craycrosair -->
<!-- SPDX-License-Identifier: LicenseRef-Proprietary -->
# Gaps found while running M1 acceptance

New gaps found on 14 Dec 2026. None is in `docs/security/KNOWN_GAPS.md` yet.

## G-1: no headless control surface (blocks AT-04 to AT-10 and AT-13)

The execution plan has `scripts/m1-acceptance.sh` run AT-02 to AT-13 headless
against the installed package. Nothing in the build can do that:

| Surface | What it exposes |
|---|---|
| MCP (`aegis-mcp`) | `aegis_status` only |
| Agent socket | `Request::Status` is the entire protocol (`crates/aegis-ipc/src/lib.rs:30`) |
| `aegis-desktop` | No argument handling in `main.rs`; GUI only |
| Tauri commands | All 29 exist — `project_create`, `scope_add_rule`, `proxy_start`, `intercept_decide`, `repeater_send`, `history_query`, `browser_open`, `browser_remove_trust` — but only the webview can call them |
| `apps/desktop/e2e/` | Serves the built frontend with a **mocked** Tauri IPC (`harness.mjs:4`). The plan forbids mocks |

Driving the real webview needs `tauri-driver` with `WebKitWebDriver`.
`webkit2gtk-driver` has **no candidate** in Kali's repositories
(`apt-cache policy` reports `Candidate: (none)`), so there is no WebDriver path
on the target platform at all.

Consequence: AT-04, AT-05, AT-06, AT-07, AT-08, AT-09, AT-10 and AT-13 cannot be
automated, and the UI clauses of AT-01, AT-02, AT-03, AT-11, AT-12 and AT-14
cannot either. They are reported as NEEDS-OPERATOR, never as passed.

**Proposed as a work package for the next milestone:** a scriptable control
surface — extending the agent socket beyond `Status` is the smallest change, and
the planned agent features will need it regardless. Decision needed from the
owner; no product code was changed for M1.

**Update (0.3.0, agent contract v1):** the agent socket and `aegis-mcp` now read
the one project the operator shares (scope, history, exchanges, scope checks)
and queue request proposals that the operator approves in the window
([MCP integration](../../MCP_INTEGRATION.md), "Built so far"). Operator actions
(creating projects, changing scope, starting the proxy, approving) stay
window-only by design, so this does not make AT-04 to AT-10 and AT-13
scriptable; they stay NEEDS-OPERATOR.

## G-2: the bundler downloads an unpinned binary

Tauri 2.13's deb bundler fetches `libgsttauriasset-x86_64.so` from
`github.com/tauri-apps/tauri-gstreamer-plugin` at bundle time and ships it in the
package. It is pinned by neither version digest nor checksum, and the build fails
without network access. The plan pins geckodriver by version **and** checksum for
exactly this reason; this dependency should be treated the same way.

Observed SHA-256: `7e94585bd146e20022df4fee574f10967840bae9ded3b5099a13b182cdb0d2f8`
(identical to the copy Aegis 0.1.0 shipped).

## G-3: `incomplete-mail-address` cannot be reported by lintian here (resolved)

lintian 2.144.0 on this machine aborted while emitting that tag
(`Tried to issue unknown tag incomplete-mail-address in check
fields/mail-address`), so one of the two errors expected from the undecided
maintainer address never surfaced.

**Resolved 14 Dec 2026.** The owner chose `craycrosair@gmail.com`, and with a
complete address the condition no longer arises: the abort and the three
`Argument contains empty address` errors are gone, and `lintian` exits 0. The
underlying lintian defect is still present on this machine and would hide the
same tag again if the field were ever emptied. See
[packaging.md](packaging.md).

## G-4: geckodriver is not pinned

The plan requires geckodriver "pinned by version and checksum". The runs here
used Kali's `geckodriver` 0.33.0 package. It was checked against Firefox ESR
153.5.1 — a WebDriver session was created and deleted cleanly — but it is not the
pinned artefact the plan names.

## G-5: no `apt purge` evidence for AT-01 is possible on a used machine

`~/.local/share/aegis` already holds projects from Aegis 0.1.0 (9 Dec 2026).
AT-01's clause that `apt purge` leaves the user's projects alone can be observed,
but the clause that `apt remove` removes *every packaged file* is weaker than on a
fresh VM, because 0.1.0's files and state were present first. See
[environment.md](environment.md).
