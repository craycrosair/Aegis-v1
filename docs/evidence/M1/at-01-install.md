<!-- SPDX-FileCopyrightText: 2026 craycrosair -->
<!-- SPDX-License-Identifier: LicenseRef-Proprietary -->
# AT-01: install

Run on 14 Dec 2026 against `Aegis_0.2.0_amd64.deb`
(SHA-256 `5fb53aa3d30199bbff197d16210652f8a92f49d02f1e36fb7f1e536ef0323897`).

**Three of four clauses pass. Not a fresh VM.** The owner ran the two `sudo`
commands; this session cannot (no password, no askpass). Aegis 0.1.0 was
removed first, at the owner's decision, then 0.2.0 installed on the owner's
working Kali machine — not the Step 0 VM the plan requires
([environment.md](environment.md), [G-5](known-gaps.md)).

## Clause by clause

| Clause | Result | Evidence |
|---|---|---|
| `apt install ./aegis_<v>_amd64.deb` exits 0 | **PASS** | `dpkg-query`: `aegis 0.2.0 install ok installed`. Dependencies resolved, `libnss3-tools 2:3.134-1` pulled in and `certutil` on `PATH` |
| `lintian` reports no errors | **PASS** | `lintian --no-cfg` exits 0; three warnings remain ([packaging.md](packaging.md), [lintian.txt](lintian.txt)) |
| Aegis appears in the applications menu and starts | **PASS** | `/usr/share/applications/Aegis.desktop` with `Name=Aegis`, `Exec=aegis-desktop`, `Categories=Development`; `desktop-file-validate` clean; 28 icon files under `icons/hicolor`. The app started and showed its window (see the note below) |
| `apt remove` removes every packaged file | **PARTIAL** | Every one of the 40 files Aegis 0.1.0 owned is either owned by 0.2.0 or gone: no orphans. The clause for 0.2.0 itself is untested, because removing it would undo the install the owner asked for |
| `apt purge` leaves the user's projects alone | **NOT RUN** | Needs a separate purge. The data it must preserve is `~/.local/share/aegis`, 276 KiB, including the project created on 8 Dec 2026; it survived the 0.1.0 remove and the 0.2.0 install unchanged |

The 0.1.0 file list used for the orphan check is in
[at-01-files-0.1.0.txt](at-01-files-0.1.0.txt).

## Installed artefacts

| Path | Mode | Size |
|---|---|---|
| `/usr/bin/aegis-desktop` | 755 | 21,872,136 bytes |
| `/usr/bin/aegis-mcp` | 755 | 3,227,472 bytes |

All 45 entries that `dpkg -L aegis` lists are present on disk.

`aegis-mcp` answered `aegis_status` in **1 ms** with
`{"code":"app_not_running"}` while the app was closed — correct, and inside
AC-05's two-second bound. `/run/user/1000/aegis` is 0700 and
`agent.sock` 0600, matching AC-07.

## Note: the window was opened by accident

While verifying, this session ran `aegis-desktop --version`. Neither shipped
binary parses arguments — `main.rs` has no argument handling, which is part of
why the headless tests are blocked ([G-1](known-gaps.md)) — so instead of
printing a version it **started the real GUI on the owner's desktop**. It was
stopped with `pkill` about two minutes later. `aegis-mcp --version` likewise
opened an MCP session on stdin and logged `MCP session could not start`; that is
the wrong invocation, not a defect.

That launch is the only reason the "starts" clause above can be marked PASS from
this session: a window did appear. It was not a deliberate test and no screenshot
was taken, so the owner's recorded run should still cover it.

`pkill` sends `SIGTERM`, not the window close the app cleans up after, so a
**stale `agent.sock` was left** in `/run/user/1000/aegis`. Verified stale:
`ss -lxp` shows nothing listening and no `aegis-desktop` process is running. It
was left in place rather than deleted. Whether the next start reclaims it was not
tested; the socket code takes a lock and is expected to, but that is an
expectation, not an observation.
