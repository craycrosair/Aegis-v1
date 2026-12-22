# 0.12.0 pre-release security check

Target: `31d1f4a980b68b0fa0b36b5894019900d3777159` on `claude/project-thread-765j5h`
(the integration tip on 21 Dec 2026, 12:50 UTC). Read-only, by the independent reviewer.
The agent host (`aegis-agenthost`, Trust branch up to `4143db5` and `7c346e2`), the
N-6 redaction fix `b0729db` and Scanner migration 18 (`c2a7b66`) are **not** in this
tip; they get the same check when they land.

## Verdict

**Not ready to release from this tip.** Two items block it; everything else checked is in
order.

| # | Item | Kind |
|---|---|---|
| B-1 | Archive import is still offered (`project_import_archive` in the capability list and the UI) while KNOWN_GAPS SEC-10 (reviewer A-1, Medium) is open. Either the Proxy and traffic agent's fix (migration 0019) lands and passes review, or the command and its button are taken out of 0.12.0 | Release blocker |
| B-2 | Every version string still says 0.11.0: `Cargo.toml` workspace, `tauri.conf.json`, `apps/desktop/package.json`, `packaging/debian/changelog`. A .deb built now would be named and installed as 0.11.0 | Release blocker (integrator) |
| K-1 | A stored model API key follows a changed base URL (below) | Low |
| K-2 | Stale release records (below) | Docs |

## 1. Tauri capabilities and CSP

- `build.rs` declares 126 commands; `generate_handler!` registers the same 126;
  `capabilities/main.json` grants exactly those 126 to the `main` window and nothing else:
  no `core:*` and no plugin permissions. Checked by script; no command is unregistered,
  undeclared or ungranted.
- `withGlobalTauri: false`, `freezePrototype: true`. Release CSP:
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  font-src 'self'; connect-src ipc: http://ipc.localhost; object-src 'none';
  frame-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.
  No `unsafe-inline` or `unsafe-eval` in release; `devCsp` loosens only for the dev server.
  `index.html` has no inline script.
- The page has no HTML sink: no `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`,
  `insertAdjacentHTML`, `eval`, `new Function`, `document.write`, `srcdoc`, iframes,
  `window.open`, `location` writes or external `href` in `apps/desktop/src` (tests
  excluded). Recorded traffic is rendered as React text. There is no navigation handler,
  but nothing in the page navigates, and a remote origin gets no IPC (no `remote`
  capability). Info: an ESLint `no-restricted-syntax` rule against these sinks would keep
  it that way.
- Tauri 2.13.0, `features = []`: no devtools feature in release.
- The process is marked non-dumpable before any thread starts (holds the unlocked CA key).

## 2. Commands reachable from the page

All 126 are reachable by any script in the page; the page is the trust boundary, held by the
CSP and the absence of HTML sinks above. Grouped by what they can reach outside the project
database:

- **Files:** `history_export_save`, `history_import_pick`, `project_export_archive`,
  `project_import_archive`, `scan_report_save`. Every path comes from the GTK chooser in
  Rust; no command takes a path from the page (checked: no `PathBuf` or path argument in
  `commands.rs` signatures). Writes are 0600 and atomic; reads are bounded and, since
  `11880ef`, regular files only (A-2, re-checked below). `history_import` and
  `history_export` take and return text only.
- **Processes:** `browser_open` starts Chromium or Firefox; a URL must start with
  `http://` or `https://`, so it cannot become a browser option; the proxy must be on
  loopback. `browser_remove_trust` edits only Aegis's own profiles.
- **Network to targets:** proxy, Repeater, Intruder, scanner, crawler, Sequencer, access
  checks, session macros and WebSocket replay all send through the scope-checked egress
  (SEC-1, earlier reviews); not re-proven here.
- **Network outside scope by design:** Collaborator polls (ADR-0038, reviewed), AI model
  calls and model discovery (cloud only when `ai_set_cloud_allowed`; plain http only to
  this machine or a private address).
- **Secrets:** CA create, unlock, lock, delete; upstream proxy passwords and model keys go
  to the OS keyring and never come back to the page.
- **Agents:** `agent_share` / `agent_shared` choose the project the local agent socket
  serves. The socket is `$XDG_RUNTIME_DIR/aegis/` 0700 owned by the user, the socket 0600,
  and every connection's `SO_PEERCRED` UID is checked.

### K-1 (Low): a stored model key follows a changed base URL

`ai_model_save` (`crates/aegis-core/src/ai.rs` around line 1247) keeps `has_key` from the
existing model unless `clear_key` is set, and stores the new `base_url` beside it. Editing a
saved cloud model's base URL without retyping the key therefore sends the stored API key to
the new address on the next chat. `ai_models_discover` does the same in one call: with an
`id` and no typed key it fetches the stored key for that id and sends it to whatever
`base_url` the call carries. This is the class of upstream finding U-2, which `4b4085d`
fixed for upstream proxies. Fix in the same way: refuse "keep the key" when the base URL's
scheme, host or port (or the provider kind) changes, in both functions, and have the model
form ask for the key again. Exposure needs the operator to type or paste a wrong address,
so Low; not a release blocker.

## 3. The .deb

No 0.12.0 package exists yet, and the desktop cannot be built on the review machine
without the WebKitGTK development files. Checked instead: `scripts/build-deb.sh` and
`tauri.conf.json` at this tip, the Trust branch's `build-deb.sh`, and the 0.11.0 package
built by the same pipeline (`Aegis_0.11.0_amd64.deb`, sha256 `9c8880cc…`).

- **Depends** come from `dpkg-shlibdeps` on `aegis-desktop` and `aegis-mcp`, plus
  `libnss3-tools`; Recommends `firefox-esr, chromium`. At this tip `bubblewrap` and
  `passt` are **not** in Depends, which is right while the agent host is not merged. On
  the Trust branch they are added (`build-deb.sh` line 50); check again after that merge
  that both appear in the built control file.
- `aegis-oob` is not passed to `dpkg-shlibdeps`, and neither is
  `usr/lib/Aegis/gstreamer-1.0/libgsttauriasset.so` (needs `libgstreamer1.0-0`,
  `libgstbase`). Both are covered today: `aegis-oob` needs the same four libraries as
  `aegis-mcp`, and `libwebkit2gtk-4.1-0` depends on `libgstreamer1.0-0`. Info: add both
  to the `-e` list so it stays true.
- `libc6 (>= 2.39)` (built on Ubuntu 24.04): installs on Kali rolling and Debian 13, not
  on Debian 12. Info: say "Debian 13 or Kali rolling" in the release notes.
- **File modes** in 0.11.0: everything `root:root`; the three binaries 0755; docs, icons,
  `.desktop` file and the GStreamer plugin 0644; no setuid or setgid file, no symlink,
  no conffile. All three binaries are PIE with full RELRO (`BIND_NOW`) and a
  non-executable stack; no RPATH or RUNPATH.
- **Maintainer scripts:** none (control archive holds only `control` and `md5sums`).
  Nothing is needed: Aegis never touches the system trust store (the CA goes into its own
  browser profiles with `certutil`) and installs no service. User data in the home folder
  stays on purge, as usual.
- **AppArmor:** no profile shipped. Debian and Kali do not restrict unprivileged user
  namespaces, so the agent sandbox needs none there. Where a distribution restricts them,
  `bwrap` fails and, per ADR-0043, the agent host refuses to start the agent: it fails
  closed. Recommendation: ship no profile in 0.12.0 and state the supported bases.
- The `.desktop` entry runs `aegis-desktop` with no field codes.

## 4. Dependencies

At `31d1f4a`, with cargo-deny 0.22.3 and cargo-audit 0.23.0 (advisory database fetched
21 Dec 2026, 1,667 advisories):

- `cargo deny --locked check`: **advisories ok, bans ok, licenses ok, sources ok**.
  `deny.toml` ignores no advisory; unknown registries and git sources are denied.
- `cargo audit`: exit 0, no vulnerability and no warning across 543 crates.
- `npm audit` in `apps/desktop` (all and production only): 0 vulnerabilities.
- `check-no-stub.py` and `check-licensing.sh`: passed.

## 5. "Releasable" claims against review records

| Claim (where) | Record | Holds? |
|---|---|---|
| Redaction releasable (VALIDATION, CHANGELOG, IMPLEMENTATION_PLAN F-01, KNOWN_GAPS SEC-6) | `ADR-0042-redaction-rereview.md`, re-check `fdc80df` | Yes. Stale: "N-6 open" is fixed in `b0729db` and passed (`eaa92d2`), but `b0729db` is not merged, so SEC-8 stays open at this tip |
| Collaborator releasable (VALIDATION, CHANGELOG, F-05) | `ADR-0038-collaborator-port-check.md` (`03c77de`, addendum `d7cc27a`) | Yes |
| Scanner "Not found in last scan" releasable; SEC-7 fixed | `scanner-0.12.0-review.md` (`5626ae1`, re-check `b6f712e`) | Yes |
| Upstream proxy releasable, "U-1 and U-2 both fixed in `4b4085d`" (VALIDATION) | `ADR-0044-upstream-review.md` (`e5fcf7c`) passed with U-1, U-2 open; no record of the fix | **Now yes**: checked here. `4b4085d` audits proxy save, delete and rule changes with failures, and refuses to keep a stored password when host, port or kind changes; a rename keeps it; tests for both. Info: the refusal message has about 26 spaces in the middle of "is not kept" (`upstream.rs` line 271) |
| A-2 fixed in `11880ef` (VALIDATION) | `misc-0.12.0-review.md` raised it; no record of the fix | **Now yes**: checked here. `stat` first, then open, then check the opened file again; named pipes and devices are refused without waiting; test included |
| A-3 answered in `a6d0013` | Info finding | Not a security claim; not re-checked |
| Passive checks and progress: "not releasable until the reviewer re-checks" (VALIDATION, CHANGELOG, KNOWN_GAPS SEC-9) | `scanner-progress-passive-review.md`, re-check `f437a91` | Stale the safe way: the re-check passed, so these can read **releasable**; SEC-9 can read fixed and re-checked |
| Agent host "Failed" (VALIDATION) | `ADR-0043-agenthost-review.md`, re-review `c29254f` | Stale the safe way: the re-review passed (V-1 Low open, fix `7c346e2` not yet reviewed). Update only when the Trust branch is merged. "`window_zoom` to review with its re-check" is done (`misc-0.12.0-review.md`) |
| Archive import "not releasable" (VALIDATION, KNOWN_GAPS SEC-10) | `misc-0.12.0-review.md` | Yes, and it is still shipped: B-1 |
| KNOWN_GAPS `RUSTSEC-2026-0543` (chrono warning) | — | Stale: `chrono` is no longer in `Cargo.lock` and cargo-audit reports nothing; the row can close |

No document claims "releasable" or "passed" for something without a review record, apart
from the two fixes above, which this check now covers. The merged copies of
`ADR-0042-redaction-rereview.md`, `ADR-0043-agenthost-review.md` and
`scanner-progress-passive-review.md` lack the reviewer's newer sections; the integrator
should take them from `claude/project-thread-c5qzhz` (up to this commit).

## What happens next

1. Proxy and traffic agent: land the A-1 fix (or the integrator removes archive import from
   0.12.0), then review.
2. Integrator: bump every version string to 0.12.0; update the stale rows above.
3. Trust agent: K-1 (same pattern as U-2).
4. After the Trust merge: re-run this check on the built .deb (Depends must list
   `bubblewrap` and `passt`; review V-1 fix `7c346e2`).

## Re-check of K-1 (`b9a650e` on `claude/project-thread-kacl8s`)

Reviewed 21 Dec 2026, read-only. **Fixed; releasable.**

- `same_server` compares the provider kind and the base URL's scheme, host and port, each
  parsed with `Destination::parse` (so a user-info trick such as
  `https://api.example@other.example` names `other.example` and is refused).
- `ai_model_save` refuses to keep a stored key when the server changes, unless a new key
  is typed or the key is removed; `ai_models_discover` refuses to fetch a stored key for a
  different server. Another path on the same server keeps the key, which is the same
  server the key was given to.
- Test `a_stored_key_does_not_follow_a_changed_base_url` covers another host, another
  port and another provider for both calls; it passes here, with the model form's UI
  tests.

## The 0.12.0 package (`Aegis_0.12.0_amd64.deb`)

Checked 22 Dec 2026, read-only. **Safe to install and run; nothing found.**

- **Identity.** sha256 `0f94529fe9b80413ab1c2b120c6e55fe71986a02c4cde6842d9a98d41c3765ed`,
  as given. `md5sums` matches every file. Built from `2b59aba`, which is on
  `claude/project-thread-765j5h` and contains every fix this review series passed for
  0.12.0 (`8240dd8`, `02f4277`, `f7a824a`, `6fdf688`, `79817bd`, `b9a650e`, `c316982`,
  `4b4085d`, `11880ef`, `c9b4afc`, `80d9487`, `b1df85c`) and none of the 0.12.1 queue
  (`f912927`, `8c9be69`, `58591a3`, `3ac0954`). The binary carries `repeater_follow` and
  `scan_oob_state` and not `crawl_progress` or `ai_agent_sandbox_check`, which agrees.
- **Control.** `Version: 0.12.0`. Depends from `dpkg-shlibdeps` plus `libnss3-tools`,
  `bubblewrap` and `passt`; Recommends `firefox-esr, chromium`. `libc6 (>= 2.39)`, so
  Debian 13 and Kali rolling, not Debian 12 (unchanged from 0.11.0). The control archive
  holds only `control` and `md5sums`: no maintainer scripts, no conffiles.
- **Files.** All `root:root`; the three binaries 0755, everything else 0644; no setuid or
  setgid file and no symlink. Contents as in 0.11.0 plus the three manual pages. All three
  binaries are PIE with `BIND_NOW` and a non-executable stack, no RPATH or RUNPATH. The
  `.desktop` entry runs `aegis-desktop` with no field codes.
- **Source at `2b59aba`.** Version 0.12.0 in `Cargo.toml`, `tauri.conf.json` and
  `package.json` (B-2 closed). 133 commands declared, registered and granted, the same set,
  no core or plugin permission. Release CSP as reviewed (no `unsafe-inline`; the dev CSP
  string is embedded by Tauri but is used only by the dev server). Migrations 17 to 20
  with no gap. `cargo deny --locked check`: advisories, bans, licenses and sources ok.
  `cargo audit`: 544 crates, nothing found. Archive import's A-1 fix is in, so B-1 is
  closed.
- Info: `aegis-mcp` and `aegis-oob` do not answer `--version` yet (`aegis-mcp` treats
  it as an MCP session; `aegis-oob` says "unknown argument"). Already on the 0.12.1 list.

## Trust `c20b54d` (for 0.12.1)

Text only (`check.rs`): the AppArmor advice now says that any program can still get a user
namespace by running bubblewrap, so the profile is narrower than lifting the restriction
but not limited to bubblewrap's own use. This closes my Info item on `3ac0954`.
`aegis-agenthost` lib tests 20 pass. **Releasable.**
