# Aegis 0.12.0: validation

What has been checked, how, and with what result. "Cloud" means the automated checks in the
cloud workspace; "Kali" means a run on the owner's Kali machine; "Window" means someone used it
in a real Aegis window.

## Automated gate

The integrator runs the whole gate after every merge into `claude/project-thread-765j5h` and
records the result here.

| Date | Head | Rust tests | UI tests | Other checks | Notes |
|---|---|---|---|---|---|
| 21 Dec 2026 | `4826e68` | 538 passed, 0 failed, 5 ignored | 524 passed | 19 of 20 exit 0 | `test-netns.sh` cannot run in the cloud workspace (no network namespaces); exact commands in `IMPLEMENTATION_PLAN.md` |
| 21 Dec 2026 | merge of scanner `da262c0` and design `addc0a1` on `60b7d4e` | 558 passed, 0 failed, 5 ignored | 548 passed in 34 files | 19 of 20 exit 0 | Same commands; `test-netns.sh` again not runnable here. No merge conflicts |
| 21 Dec 2026 | `96b9d35` (scanner F-05, fast-forward from `4e35ee3`) | 563 passed, 0 failed, 5 ignored | 550 passed in 34 files | 19 of 20 exit 0 | `test-netns.sh` not runnable here |
| 21 Dec 2026 | `b20b63b` (merge of trust and Aelo `bc1543b`; four conflicts resolved) | 609 passed, 0 failed, 5 ignored | 553 passed in 34 files | 19 of 20 exit 0 | Includes `cargo deny`, `cargo audit`, guards and forgery, which the branch had not run. Gitleaks here is 8.28.0; CI pins 8.30.1 (see the secret-scan note below) |
| 21 Dec 2026 | `86e5e30` (scanner `2538ede`, design `224cfc7`, ADR-0043, proxy `759c5c6`, reviewer records) | 634 passed, 0 failed, 5 ignored | 558 passed in 35 files | 19 of 20 exit 0 | gitleaks 8.28.0 here; `test-netns.sh` not runnable here |
| 21 Dec 2026 | design `1ecb34f` merged on the Aelo rename `3f05291` (with scanner `fd922e7`, design `fd3060d`, proxy `416dbe5`) | 644 passed, 0 failed, 6 ignored | 565 passed in 35 files | 19 of 20 exit 0 | `test-netns.sh` not runnable here |
| 21 Dec 2026 | `d8643d5` (scanner `e617959`, rest of C2) | 651 passed, 0 failed, 6 ignored | 566 passed in 35 files | 19 of 20 exit 0 | `test-netns.sh` not runnable here |
| 21 Dec 2026 | proxy `18a0985` and scanner `2d49d59` on `d813df2` | 654 passed, 0 failed, 7 ignored | 574 passed in 35 files | 19 of 20 exit 0 | Proxy's `c152231` failed `cargo fmt --check`; fixed by the integrator (`ac3dd11`). `test-netns.sh` not runnable here |
| 21 Dec 2026 | `657adf8` (design `be41651` on `9eb553a`) | 654 passed, 0 failed, 7 ignored | 575 passed in 35 files | 19 of 20 exit 0 | No conflicts; `test-netns.sh` not runnable here |
| 21 Dec 2026 | scanner `772e91f`, `23d7e6e` and proxy `1914f8f` on `250a9c5` | 686 passed, 0 failed, 7 ignored | 580 passed in 35 files | 19 of 20 exit 0 | The merge first failed the bindings drift test: `fb988b5` added seven upstream types without bindings; fixed by the integrator. Down migration 16 leaves a schema byte-identical to 15. `test-netns.sh` not runnable here |
| 21 Dec 2026 | scanner `e2b8c78` and `eb5b259` on `6035d3f` | 691 passed, 0 failed, 7 ignored | 582 passed in 35 files | 19 of 20 exit 0 | `test-netns.sh` not runnable here |
| 21 Dec 2026 | design `a8dfb66`, redaction `5b0cfd1` and `92eeebf` (cherry-picked without agent host), proxy `74fea1f`, scanner `7baf58b` on the last head | 726 passed, 0 failed, 7 ignored | 592 passed in 36 files | 19 of 20 exit 0 | Conflicts in commands, bindings (124 types) and permissions (126) resolved; `test-netns.sh` not runnable here |
| 21 Dec 2026 | proxy `ffd5c1d`, `94f7894` and design `f698193` on `de08663` | 729 passed, 0 failed, 7 ignored | 593 passed in 36 files | 19 of 20 exit 0 | No conflicts; `test-netns.sh` not runnable here |
| 21 Dec 2026 | proxy `523c2cf`, `4b4085d`, `11880ef`; scanner `1b62e26`, `2e9d1e4`; design `efecfd3`, `d41977f` on `a3c99ce` | 740 passed, 0 failed, 7 ignored | 599 passed in 37 files | 19 of 20 exit 0 | One conflict (History empty text); `523c2cf` tripped `check-no-stub` on a comment, reworded (`7e37f64`); `test-netns.sh` not runnable here |
| 21 Dec 2026 | scanner `ca71c76`, trust `4143db5` (agent host) and `b0729db` (N-6) on `31d1f4a` | 777 passed, 0 failed, 7 ignored | 608 passed in 37 files | 19 of 20 exit 0 | Conflicts: HttpView, ScannerView, permissions (129), bindings (126), KNOWN_GAPS. `test-netns.sh` not runnable here |
| 21 Dec 2026 | trust `790e4d4`, design `43d4494`, proxy `c316982` (schema 19), scanner `b1df85c` on `4878ef5` | 786 passed, 0 failed, 7 ignored | 628 passed in 40 files | 19 of 20 exit 0 | Schema 18 merged before 19; down migrations 19 to 16 checked byte for byte; scanner down-migration tests now run 19 before 18. `test-netns.sh` not runnable here |
| 21 Dec 2026 | version 0.12.0 (`9c78912`), scanner `80d9487`, trust `79817bd` | 784 passed, 0 failed, 7 ignored | 630 passed in 40 files | 19 of 20 exit 0 | 130 commands registered, granted and allowed; 129 bindings. `test-netns.sh` not runnable here |
| 21 Dec 2026 | scanner `c9b4afc` on `724f145` | 785 passed, 0 failed, 7 ignored | 636 passed in 40 files | 19 of 20 exit 0 | One conflict in ScannerView (crawl notices kept above design's finished-scan panel). `test-netns.sh` not runnable here |
| 21 Dec 2026 | trust `8240dd8`, scanner `02f4277` on `1380e55` | 788 passed, 0 failed, 7 ignored | 638 passed in 40 files | 19 of 20 exit 0 | No conflicts. `test-netns.sh` not runnable here |
| 21 Dec 2026 | freeze: proxy `f7a824a` (Repeater Follow redirect, schema 20), design `475d4c4` on `6971c8d` | 802 passed, 0 failed, 7 ignored | 640 passed in 40 files | 19 of 20 exit 0 | Conflicts in schema version, scanner down-migration tests (kept stepping from the current schema), bindings (134) and KNOWN_GAPS; 133 commands registered, granted and allowed. `test-netns.sh` not runnable here |
| 22 Dec 2026 | 0.12.1 first batch: scanner `f912927`, `8c9be69`; trust `58591a3`, `3ac0954`, `c20b54d`; `--version` for `aegis-mcp` and `aegis-oob`, on `130c6f2` | 810 passed, 0 failed, 7 ignored | 645 passed in 40 files | 19 of 20 exit 0 | Conflicts in bindings (137) and permissions (135) resolved; a first clippy failure (printing in `aegis-mcp`) fixed. `test-netns.sh` not runnable here. Version still 0.12.0 |

Secret scan note, 21 Dec 2026: gitleaks 8.30.1, the version CI pins, was reported to flag made-up
test credentials in `crates/aegis-proxy/src/passive.rs`. The tests now build those values at run
time (`794c185`). On `794c185` gitleaks 8.30.1 exits 0 for history and for the tree (run by the
coordinator), so `.gitleaksignore` keeps only its one verified entry for `bb855ed`.

## Package checks

| Date | Build | Check | Result |
|---|---|---|---|
| 20 Dec 2026 | 0.11.0 from `8856ba7` | lintian | No errors; warnings: no manual pages for the three programs, first description line too long |
| 21 Dec 2026 | Local test build of `4826e68` plus the packaging change (version still 0.11.0, not kept or distributed) | lintian | Clean: no errors or warnings. The package carries `aegis-desktop.1.gz`, `aegis-mcp.1.gz` and `aegis-oob.1.gz` and a description of six wrapped lines |
| 21 Dec 2026 | 0.12.0 from `2b59aba`, `Aegis_0.12.0_amd64.deb`, 15,518,054 bytes, sha256 `0f94529fe9b80413ab1c2b120c6e55fe71986a02c4cde6842d9a98d41c3765ed` | lintian; `dpkg -I`; `aegis-desktop --version` | lintian clean. Version 0.12.0; Depends include `libc6 (>= 2.39)`, `libnss3-tools`, `bubblewrap` and `passt`; three programs and their manual pages. `aegis-desktop --version` prints 0.12.0. Unsigned; built after `cargo clean` |

## The owner's checks

The owner tested 0.11.0 on 21 December 2026: Kali Rolling 2026.3, XFCE on X11, VMware without 3D
acceleration (software-rendered WebKitGTK), 1920×982, every target a local service on 127.0.0.1,
package sha256 `9c8880cc…230c0be`. They counted 15 passed, 2 failed, 1 partial and 8 not tested.
Their report is copied as written to the channel's shared folder as
`aegis/docs/owner-test-0.11.0.md`; `IMPLEMENTATION_PLAN.md` section 1 maps it to areas.

### Findings

Their findings are F-01 to F-13 and F-15 in `IMPLEMENTATION_PLAN.md`. Each one is closed here only
when it has a regression test in the cloud and, where it is about the window, a check on Kali.

| Finding | Cloud test | Kali check | Status |
|---|---|---|---|
| F-01 redaction | `aegis-redact` unit and property tests; `aegis-core` `request_bodies_and_response_secrets_never_reach_the_agent`; the reviewer's reproductions as tests (`69d5428`, `5b0cfd1`, `92eeebf`) | Owner repeats the MCP read of `pass=password123` | **Releasable**; passed on Kali 22 Dec 2026 (G4, G5: agents read `{{secret:...}}`, never the value) |
| F-02 file dialogs | Root cause reproduced under Xvfb (rfd's blocking GTK dialog waits on its own GTK thread while the main thread holds GTK: no dialog, no error); fix shows GTK's chooser on the main thread without blocking, shown under Xvfb with the main loop alive. `file_dialog.rs` tests: private 0600 write, replace whole, permission denied, full disk (`/dev/full`), missing folder, import size limit; `TrafficTransfer.test.tsx` pick, cancel, error | Export HAR, Burp XML, scanner HTML/XML/Burp issues, project archive, traffic import and archive import each open a dialog; cancel says nothing; a read-only folder and a full disk give a sentence and a log line | Passed on Kali 22 Dec 2026 (G7: five exports, Cancel silent, read-only folder gives a sentence). G7 failed on CONNECT rows exported with a broken address (Kali F3, 0.12.1) |
| F-03 Chromium loopback | `aegis-browser` `chromium_sends_loopback_targets_through_the_proxy` (`--proxy-bypass-list=<-loopback>`, IPv6 proxy form), `firefox_sends_loopback_targets_through_the_proxy` (`network.proxy.allow_hijacking_localhost`); `aegis-proxy` `a_lab_addressed_by_its_loopback_ip_is_recorded`. HTTPS and WebSocket on loopback upstreams: existing proxy tests | Chromium and Firefox from Aegis load `http://127.0.0.1:8000`, an HTTPS loopback page and a WebSocket; each appears in History | Partly passed on Kali 22 Dec 2026 (G8, G9: http and https loopback pages recorded, no certificate warning); plain `ws://` through CONNECT is neither recorded nor held (G8 failed, bug E-3, 0.12.1) |
| F-04 resize | `renderer.rs` tests (`76085af`); `design/layout.test.ts` (`936cf71`, `c4917b7`); real window under Xvfb at the six sizes (`UI_UX_REVIEW.md`) | Owner narrows to about 1024x600 and widens again on the VMware machine | Passed on Kali 22 Dec 2026 (G11, VirtualBox with VMware SVGA II, 1024x600 to 1920x982) |
| F-05 Collaborator ports and schemes | `adversarial.rs` (`poll_checks_are_port_aware_and_agree_across_address_forms`, `prop_poll_check_covers_everything_the_scope_admits`), `oob.rs` unit tests, `live.rs` (`a_lab_on_loopback_and_aegis_oob_on_another_loopback_port_work_together`, R1 amended), aegis-oob `the_poll_address_takes_the_forms_aegis_takes`, `CollaboratorView.test.tsx` (`96b9d35`) | Steps in "Owner checks for F-05 and F-10" below | Passed on Kali 22 Dec 2026 (G14: DNS, HTTP and HTTPS callbacks; a target port refused) |
| F-06 scope wording | `Scope.test.tsx` (`bc1543b`) | Owner reads the start screen | Fixed in the cloud; not checked on Kali (not a 0.12.0 test ID) |
| F-07 History path | `columnLayout.test.tsx` (`c563530`); Path seen at all six sizes in a real window (`UI_UX_REVIEW.md`) | Owner opens History at 1100x720 | Passed on Kali 22 Dec 2026 (G11, 1100x720) |
| F-08 payload editors | `MessageEditor.test.tsx`, `primaryAction.test.tsx` (`8b508c7`); Intruder and Sequencer seen in a real window | Owner types payloads with Enter and a multi-line Positions request | Passed on Kali 22 Dec 2026 (G12) |
| F-09 hold time | Migration `project_0015` (`exchange.hold_ms`, additive); `aegis-proxy` `time_held_in_intercept_is_recorded_apart_from_the_total` (HTTP/1.1 request and response hold); `aegis-store` `hold_time_is_stored_apart_from_the_total`; `timing.test.ts` (162 s total with 160.5 s held shows 1,500 ms) | Hold a request about 2 minutes: History's ms column shows the server's time and Flags says "held 2 min …" | Passed on Kali 22 Dec 2026 (G10: held 2 min, ms column 5) |
| F-10 duplicate findings | `scan_issues.rs`, `live.rs` (`da262c0`) | Steps in "Owner checks for F-05 and F-10" below | Passed on Kali 22 Dec 2026 (G13: one issue, same totals on a second scan) |
| F-11 shutdown, command line, logs | `main.rs` `version_and_help_are_answered_without_a_window`; `logging.rs` private log, previous run kept, cap, no symlink, second start does not move the live log; `aegis-net` `bad_certificates_are_rejected_and_nothing_is_sent` (typed `TlsFailure`, no library text shown); under Xvfb: window close, SIGTERM and Ctrl+Q each log an orderly shutdown and remove `agent.sock`; a second start logs "another Aegis is already running" and leaves the first's socket; no GLib, GDK or X11 errors on close (software rendering, no window manager) | `aegis-desktop --version` and `--help` print and exit; close, Ctrl+Q and logout leave no socket in `$XDG_RUNTIME_DIR/aegis`; `~/.local/state/aegis/logs/aegis.log` has the run; a bad certificate reads as a sentence | Passed on Kali 22 Dec 2026 (G2, G3); a bad certificate was not tried there |
| F-12 approvals | `the_window_hears_of_a_new_card_at_once`; `aelo.test.tsx` (`bc1543b`) | Owner proposes from Claude Code with the panel open | Passed on Kali 22 Dec 2026 (G6) |
| F-13 Aelo chat | `a_model_without_tools_still_answers_and_says_so`; `an_unreachable_local_model_gets_a_useful_message`; agent host: `aegis-agenthost` tests, `aegis-core/tests/hosted.rs`, `aelo.test.tsx` | Owner presses Check the sandbox in Aelo's options (every step should pass), chats with their model, then picks Claude Code (or agy) in Aelo's picker, approves one of its tool uses and presses Stop | Failed on Kali 22 Dec 2026 (G15): Claude Code in Aelo cannot start, pasta cannot join the sandbox namespaces ("Operation not permitted"); it fails closed, nothing exposed. A model added through a loopback bridge answered and stayed behind approvals. 0.12.1 |
| F-15 dashboard count | `aegis-store` history page and its count read in one transaction (`history_cursors_survive_a_round_trip_through_the_ui` checks `total`); Dashboard takes rows and count from that one read (`Projects.test.tsx`), History shows the same total (`timing.test.ts`) | With traffic flowing, Dashboard and History show the same number | Passed on Kali 22 Dec 2026 (P3-counts: 31 and 31) |
| B4 upstream proxy (ADR-0044) | `aegis-net` `tests/upstream.rs` (HTTP CONNECT, HTTPS and SOCKS5 fixtures on loopback: the checked address only, TLS to the target still verified, a rule never widens scope, own listener refused, clear-text password refused off this machine, scope change ends the tunnel, unresolvable names never handed on) and unit tests (typed answers, bounded parsing); `aegis-store` `tests/upstream.rs` (migration 17 and its down migration); `aegis-core` `repeater_goes_through_the_projects_upstream_proxy` (password from the keyring and absent from the project database, history records the upstream, a rule change applies to the next send); `UpstreamSection.test.tsx`; `test-guards.sh` route-building guard | With an SSH SOCKS port (`ssh -D 1080`) to a lab machine: add it under Settings > Upstream proxies with an "every host" rule, send from Repeater, and see "via <name>" in History's Flags | Built in the cloud, review passed; not tested on Kali (N3: no SOCKS port on 1080) |

### 0.12.0 on Kali (22 Dec 2026)

The owner ran the 0.12.0 package (sha256 `0f94529f…765ed`, matches) on Kali Rolling 2026.3, XFCE on
X11, VirtualBox with VMware SVGA II, upgraded from 0.11.0. Their report is copied as written to
`docs/evidence/kali/owner-test-0.12.0.md`. **Decision: NO-GO**, because gate tests G7, G8 and G15
failed. No blocker: no crash, no data lost, nothing out of scope or without approval, no secret
shown to an agent. Counts: 22 passed, 6 failed, 1 partial, 4 not tested.

| ID | Kali result | Where it goes |
|---|---|---|
| G1 to G6, G9 to G14, G16 | Passed | Upgrade, version and help, shutdown, redaction, MCP, approvals, CA, intercept, sizes, tools, scanner, Collaborator, shortcuts |
| G7 | Failed | Exports and imports passed; CONNECT rows export as `https://host:porthost:port` and import with the wrong host (Kali F3) |
| G8, P3-ws-intercept | Failed | Plain `ws://` inside CONNECT is neither recorded nor held; `wss://` works (Kali F1, bug E-3) |
| G15 | Failed | Claude Code in Aelo: pasta cannot join the sandbox's namespaces; fails closed (Kali F2) |
| N1, N5, N6 | Passed | Scan this host, password in the URL, archive import turned off |
| N2 | Failed | Follow redirect: the window sends no `exchangeId`, so nothing is sent (Kali F4, bug U-1) |
| N3 | Not tested | No SOCKS port on 1080 |
| N4 | Failed | A fixed issue stays Open and High; the rescan's encoded occurrence keeps it open (Kali F5) |
| P3: port 8080, decoder, logger, themes, zoom 200 %, counts | Passed | |
| P3: keyboard | Partial | Focus ring and shortcuts work; a whole task by keyboard not tried |
| P3: setup, organizer, sessions | Not tested | |

Outside the test IDs the owner also saw UR-1 (High: scrolling past the end of a long Aelo chat
blanks the window), UR-2 (Aelo stops after 8 steps while approvals wait), a one-line preview box,
raw Markdown in Aelo, the proxy off after switching projects (U-14), and a loopback bridge to a
cloud model counted as local. All are in the 0.12.1 plan (`IMPLEMENTATION_PLAN.md` section 7).

### Owner checks for F-05 and F-10

Steps for the owner on Kali with the 0.12.0 package, against a lab they own on this machine. The
lab below listens on `127.0.0.1:8000` and puts the `q` parameter of `/search` into its page without
encoding, like the 0.11.0 run; use your own lab and port and change the numbers to match. Nothing
here reaches another machine: `oob.lab.test` is a reserved name that does not resolve on the
internet, and every callback is sent by hand from this machine.

**F-05: Collaborator poll address (ports and schemes)**

1. Start the callback server on unprivileged ports and keep the terminal open:
   `aegis-oob --domain oob.lab.test --answer-ip 127.0.0.1 --dns-port 5353 --http-port 8081 --https-port 8443 --poll-addr 127.0.0.1:8666`.
   It prints `aegis-oob: poll address for Aegis: http://127.0.0.1:8666` and a secret.
2. In Aegis, make a project whose scope includes host `127.0.0.1`, port `8000`, with private
   addresses allowed. Give the rule a port: a rule for every port of 127.0.0.1 covers the poll
   port too, and the poll is then refused on purpose.
3. Open Collaborator. Paste `127.0.0.1:8666` as the poll address: no error shows while typing.
   Enter `oob.lab.test` as the payload domain and the printed secret, tick "Use a callback server",
   and Save. Expected: "Saved. The client is on." This is the case 0.11.0 refused.
4. Change the poll address to `http://127.0.0.1:8666` and Save: also accepted. Then try
   `127.0.0.1:8000` (the lab's port) and `localhost:8000`: each is refused on save with a sentence
   saying the scope covers that port. Put `127.0.0.1:8666` back and Save.
5. Click New payload and copy its host (`<token>.oob.lab.test`). From a terminal:
   `dig @127.0.0.1 -p 5353 <host>`, then `curl -H "Host: <host>" http://127.0.0.1:8081/`, then
   `curl -k --resolve <host>:8443:127.0.0.1 https://<host>:8443/`.
6. Click Poll now. Expected: one DNS, one HTTP and one HTTPS callback, each naming that payload
   host; the status line says when it polled and how many were new.
7. Stop `aegis-oob` (Ctrl+C) and click Poll now. Expected: an error saying the server could not be
   reached, and the status line now reads "Last good poll at …". Start it again with the same
   command and secret, and Poll now: the error goes and a warning says the server started again.

**F-10: one finding per issue and place**

1. In a project with the lab in scope, browse through the Aegis proxy to `/search?q=one`,
   `/search?q=two`, `/search?q=three`, `/search?q=four` and `/search?q=five`.
2. Scanner: click Scan history, then Active scan GET history (depth Normal).
3. Expected: one "Input reflected" issue at `/search · parameter q`, Seen 5 times, where 0.11.0 had
   five; one "No framing protection" issue at every page, where 0.11.0 had eleven. Select the
   reflected issue: Occurrences lists five exchanges, and clicking one shows that exchange.
4. Run Active scan GET history again. Expected: the same issues, the same Seen counts, nothing
   new in the list.
5. Open the project you tested 0.11.0 with. Expected: its old findings are there, grouped the same
   way, with nothing lost.

### Paths that must keep working

These passed in the owner's 0.11.0 run. 0.12.0 must not remove, mock or worsen them. The 0.12.0
column is filled from the owner's next hand test; until then the cloud gate is the only check.

| Path (owner's words, shortened) | 0.11.0 on Kali | 0.12.0 on Kali |
|---|---|---|
| One-form project with a scope rule for 127.0.0.1:8000 and private networks allowed | Passed | |
| Proxy starts on 127.0.0.1:8080 when a project opens | Passed | |
| CA created, locked and unlocked; key encrypted, held in the keyring | Passed | |
| HTTPS to an in-scope local service intercepted; out-of-scope TLS passed through unread | Passed | |
| History captures traffic (119 exchanges) | Passed | |
| Dashboard counts and severity summaries | Passed, with F-15 | |
| Request and response intercept: hold, edit, forward | Passed, with F-09 | |
| Repeater sends a request | Passed | |
| Intruder with three payloads and URL encoding | Passed, with F-08 | |
| Sequencer analyses a planted weak token | Passed | |
| Comparer takes items and shows the diff | Passed | |
| Passive and active scan of the local lab, reflected XSS found | Passed, with F-10 | |
| Collaborator DNS, HTTP and HTTPS callbacks tied to the payload | Passed, with F-05 | |
| Ctrl+L, Ctrl+K, Ctrl+1 to Ctrl+9 | Passed | |
| Claude Code over MCP: reads, masked headers, out-of-scope refusal, approve and reject, request sent, Repeater tab opened | Passed, with F-01 | |

### Hosted agents: recordings the owner can add (ADR-0043)

The conformance tests replay real session starts recorded from Gemini CLI 0.74.1 and Claude's ACP
adapter 0.118.1. Antigravity (`agy`) and Codex (`codex-acp`) could not be installed where those were
recorded, so Aelo's agent picker labels them **not yet verified with Aegis** until a recording
exists. On a machine where the agent is installed (it need not be signed in):

1. In the Aegis source folder, run the recorder with the agent's ACP command:
   `scripts/record-acp.sh antigravity agy acp` (or `scripts/record-acp.sh codex-acp codex-acp`).
   It starts the agent with an empty home folder, sends the same handshake Aegis sends, and
   writes `crates/aegis-agenthost/tests/transcripts/<name>.jsonl`.
2. Read the file. It must hold no path, name or token of yours; vendor model and command lists
   are left out by the script.
3. In `crates/aegis-agenthost/src/catalog.rs`, set that agent's `transcript` to the file's name,
   and add a replay test beside `recorded_gemini_cli_needs_signing_in` in
   `crates/aegis-agenthost/tests/conformance.rs`. The picker then drops the label.

| Agent | Recording | Status |
|---|---|---|
| Claude Code (`claude-agent-acp`) | `transcripts/claude-agent-acp.jsonl` | Replayed; it starts in "auto" mode, which Aegis switches to asking first |
| Gemini CLI (`gemini --acp`) | `transcripts/gemini-cli.jsonl` | Replayed; unsigned, it answers "sign in" |
| Antigravity (`agy acp`) | none yet | Not yet verified with Aegis |
| Codex (`codex-acp`) | none yet | Not yet verified with Aegis |

### Not tested in 0.11.0

Step-by-step setup; the port-in-use error; Site map; Decoder, Logger and Organizer; session
handling, macros and cookie jar; theme controls; WebSocket intercept (blocked by F-03); import and
export formats beyond the failed dialogs; other window sizes and accelerated graphics.

Cloud coverage added for the proxy and traffic paths among these (the owner's hand check on Kali
is still the only window check):

| Path | Cloud test |
|---|---|
| Port already in use | `aegis-core` `a_proxy_port_already_taken_is_named_and_another_one_works`: plain sentence, proxy stays off, another port works |
| Site map from real captures | `aegis-core` `the_site_map_is_built_from_captured_traffic`: entries per method and path, query count, newest status |
| Logger | `aegis-core` `history_counts_proxied_traffic_and_logger_counts_every_tool`: History lists proxied traffic, Logger every source, totals match each view |
| Session handling, macros, cookie jar | existing `aegis-core` `session_*` and `refresh_before_send_*` tests and `aegis-store` `session.rs` |
| WebSocket intercept | existing `aegis-proxy` `ws_replay.rs` hold, edit and drop in both directions; loopback reach now fixed by F-03 |
| Import and export formats | `aegis-core` `har_and_burp_xml_round_trips_keep_every_exchange` (HAR then Burp XML, byte for byte) and `har_import_records_history_marks_scope_and_exports_again` |

### Scanner and Collaborator checks beyond the findings

Work the 0.12.0 plan gave the Scanner and Collaborator agent besides F-05 and F-10. Cloud tests
only; none of it has been seen in a real window yet.

| Check | Cloud test | Status |
|---|---|---|
| An issue keeps its identity and its occurrences across rescans and a reopen | `scan_issues.rs` `rescans_keep_identity_and_the_strongest_sighting`; `live.rs` `one_vulnerable_parameter_is_one_issue_across_query_strings_and_rescans` | Passes |
| The 0.11.0 findings survive the upgrade; the way back to schema 13 loses none | `scan_issues.rs` `findings_from_0_11_are_imported_once_and_grouped`, `down_migration_to_13_loses_no_finding` | Passes |
| Active scan stop sends nothing more | `live.rs` `stopping_an_active_scan_sends_nothing_more_and_says_it_stopped` | Passes |
| Active scan pause holds every probe until resumed, and a paused scan stops at once (new in 0.12.0: Pause and Resume beside Stop) | `live.rs` `a_paused_active_scan_sends_nothing_until_resumed_and_can_be_stopped`; `ScannerView.test.tsx` | Passes |
| Evidence from a target cannot reorder or hide text in the Scanner, the HTML and XML reports or the Burp issues export (control, bidi and zero-width characters shown as escapes) | `report.rs` `hidden_characters_in_evidence_are_shown_not_obeyed`; `interop.rs` `burp_issues_xml_has_burps_shape`; `ScannerView.test.tsx` | Passes |
| A database error or system file the page already showed is not reported as caused by the probe | `active.rs` `an_error_or_file_the_page_already_showed_is_not_blamed_on_the_probe` | Passes |
| Sequencer does not rate tokens from a small sample, corrects for small samples before calling tokens predictable, and states its estimate as an upper bound | `sequencer.rs` tests | Passes |
| C2 insertion points: parameters, JSON values, cookies, headers and path segments chosen per scan; payloads encoded for each place; `Host` and framing headers never touched; the scope read again for each request before its probes | `active.rs` `c2_points_cover_headers_cookies_json_and_path_but_never_routing`, `c2_payloads_keep_each_part_of_the_request_well_formed`; `live.rs` `active_scan_probes_the_insertion_points_chosen`, `active_scan_probes_a_selected_post_but_not_a_broad_scan`; `ScannerView.test.tsx` | Passes |
| C2 bodies and tiers: multipart form fields (file parts skipped, a boundary inside a value cannot end the part), XML element text and attributes (escaped; document types, declarations, bad nesting and deep nesting give no points), JSON numbers sent as strings; light, normal and thorough tiers | `active.rs` `c2_json_numbers_become_strings_holding_the_payload`, `c2_multipart_fields_are_points_and_files_are_not`, `c2_xml_text_and_attributes_are_points`, `c2_xml_with_declarations_or_bad_nesting_gives_no_points`, `scan_tiers_choose_how_many_payloads_each_point_gets`, `a_windows_traversal_probe_looks_for_win_ini_not_passwd`; `live.rs` `active_scan_reaches_xml_multipart_and_json_numbers_at_each_tier`; `ScannerView.test.tsx` depth test | Passes |
| Issue identity across rescans: a rescan keeps each issue's id and occurrence; a newly broken input is a new issue, never merged into an old one; the same name in another kind of input, or a path differing in case, percent-encoding or a trailing slash, is another issue; query strings, fragments and the absolute form are one place; an issue keeps its id after its exchanges are deleted. A fixed input's issue stays listed and is not sighted again; see the next rows for how a clean re-test is shown | `scan_issues.rs` `changed_places_never_merge_and_equal_places_always_do`, `an_issue_keeps_its_id_when_its_exchanges_go_and_it_is_seen_again`, `rescans_keep_identity_and_the_strongest_sighting`; `live.rs` `rescans_keep_each_issue_and_never_merge_a_changed_input_into_it`, `one_vulnerable_parameter_is_one_issue_across_query_strings_and_rescans` | Passes |
| Scanner and Collaborator states say what is true: findings or settings that could not be read say so with Try again (never "Loading…" or "Reading settings…" forever, never "No callbacks yet" when they were not read); a failed refresh keeps the last list and says so; a finished scan that found nothing says so; a stopping scan says it is stopping; a timed poll never stacks behind one still waiting; after a failed poll the time shown is the last good poll; a failed payload is reported under Payloads | `ScannerView.test.tsx` "ScannerView states" and pause tests; `CollaboratorView.test.tsx` settings, callbacks, payload, last-good-poll and stacked-poll tests | Passes |
| "Not found in last scan" (migration 16, additive, with a down migration): set only when an active scan sent every probe of a check to an issue's exact place, each was answered, and none raised it; never by a passive scan or an out-of-band check; an unanswered probe leaves the issue unmarked; the next sighting clears it. The tester can dismiss and reopen an issue; a sighting does not undo a dismissal. The issue and its sightings are always kept; reports say both states with their times; nothing is called fixed | `scan_issues.rs` `a_clean_retest_marks_not_found_and_a_new_sighting_clears_it`, `dismissing_and_reopening_keep_the_issue`, `down_migration_to_15_keeps_every_issue`; `live.rs` `rescans_keep_each_issue_and_never_merge_a_changed_input_into_it`, `an_unanswered_probe_leaves_an_issue_unmarked`; `report.rs` `a_report_says_when_an_issue_was_not_found_or_dismissed`; `ScannerView.test.tsx` "ScannerView issue state" | **Releasable**: reviewer S-1 to S-4 fixed (`7baf58b`) and re-checked (`scanner-0.12.0-review.md`, `b6f712e`) |
| The Burp issues export leaves dismissed issues out unless "Include dismissed issues" is ticked (shown only when an issue is dismissed); a "not found in last scan" issue stays in, its state and time the first line of its issue detail; the HTML and XML reports always list dismissed issues, marked | `live.rs` `the_burp_export_leaves_dismissed_issues_out_and_states_not_found`; `ScannerView.test.tsx` "ScannerView Burp export" | Passes |
| A running active scan shows its progress as the engine counts it: request n of N and its method and URL (shown as text), probes sent, answered, refused and failed, findings so far, paused. No time estimate. The window asks every 500 ms while a scan runs and stops asking when it ends, so a fast scan never floods it; progress is gone once the scan ends | `live.rs` `a_paused_active_scan_sends_nothing_until_resumed_and_can_be_stopped` (progress while paused, nothing sent, none after the end); `ScannerView.test.tsx` "ScannerView progress" | Passes |
| Passive checks added or widened, each reading only recorded traffic: password in the URL (Medium, firm; names the parameter, never copies the value; not for words or flags such as reset, true or 1); private IP address in an address-bearing response header (Low, firm) or in page text outside code and example blocks (Info, tentative), skipped when the site is itself on a private or local address and for version strings, names and out-of-range numbers; authenticated response without Cache-Control no-store or private (Low, tentative; only when the request carried an Authorization header or a session-named cookie, and only for 2xx/3xx HTML or JSON); mixed content now includes stylesheets; a directory listing is one finding, not two. Session tokens in the URL and password fields over plain HTTP were already checked | `passive.rs` `a_password_in_the_url_is_high_and_names_the_parameter`, `private_addresses_are_found_in_headers_and_bodies_but_not_in_examples`, `only_responses_that_look_authenticated_are_checked_for_caching`, `a_stylesheet_over_http_is_mixed_content`, `a_directory_listing_is_one_finding` | Passes |
| Scanner review fixes (`scanner-0.12.0-review.md`): S-1 a probe counts towards "Not found in last scan" only when its answer is in the recorded answer's status class and is not a block, rate limit or server error (401, 403, 407, 429, 5xx) the recorded answer did not have; the scan log says why a probe did not count. S-2 a chunked body offers no insertion points. S-3 a multipart part with `filename*` is an upload; a quoted field name may hold `;`. S-4 XML namespace declarations are not points | `live.rs` `a_block_rate_limit_or_outage_is_not_a_clean_retest` (403, 429, 503); `scan.rs` `only_an_answer_like_the_recorded_one_is_a_retest`; `active.rs` `a_chunked_body_offers_no_points`, `multipart_file_names_in_any_form_and_quoted_names_are_read_right`, `xml_namespace_declarations_are_not_points` | Passes |
| Passive and progress review fixes (`scanner-progress-passive-review.md`): P-1 the HTML, XML and Burp reports, the Burp export's request and the issue detail's sightings show secret-named query values and credential-shaped values as `[hidden]` (the recorded exchange keeps them); P-2 anti-forgery cookies (csrftoken, XSRF-TOKEN, _csrf) are not session cookies; P-3 password in the URL is Medium and skips words and flags; P-4 no private-address match after a letter or written as a range (10.0.0.0/8); P-5 every way out of an active scan, an error included, clears its progress, pause switch and cancel handle | `live.rs` `reports_hide_a_password_from_a_recorded_url`; `scan.rs` `secret_query_values_are_hidden_from_shown_targets`, `a_scan_that_ends_any_way_leaves_no_running_state`; `passive.rs` `a_password_in_the_url_is_medium_and_names_the_parameter`, `only_responses_that_look_authenticated_are_checked_for_caching`, `private_addresses_are_found_in_headers_and_bodies_but_not_in_examples` | Passes |
| Each finding kind has a name, a background, the usual remediation and a CWE where the mapping is clear; the HTML and XML reports print them, and the Burp export puts them in its background fields and vulnerabilityClassifications, with what was seen in issueDetail and remediationDetail; a test fails if a check raises a kind with no entry | `issue_types.rs` `every_kind_a_check_raises_is_described`, `kinds_are_unique_and_every_entry_is_filled`; `report.rs` `a_report_describes_the_kind_of_issue_with_its_cwe`; `interop.rs` `burp_issues_xml_has_burps_shape` | Passes |
| An active finding keeps the exchange of the probe that showed it (migration 18, additive, with a down migration): the probe's request carries the payload and its response the reflection; a rescan keeps the newer probe and the older one stays in history; deleting the probe's exchange clears the id and the detail says "The probe's exchange was deleted from history" (no dangling id); the issue detail shows the probe's response first with the evidence marked, then the recorded request; going down to 17 keeps every issue and leaves schema 17 exactly | `scan_issues.rs` `the_probe_exchange_is_kept_and_its_deletion_is_said`, `down_migration_to_17_keeps_every_issue`, `down_migration_18_leaves_exactly_schema_17`; `live.rs` `an_active_finding_keeps_the_probe_that_showed_it`; `ScannerView.test.tsx` "ScannerView probe evidence" | Passes |
| The Scanner's issue detail shows "About this kind of issue" from the engine's catalogue (name, background, usual fix, CWE as text, never a link); a kind with no entry shows nothing, and a failed read says the description could not be read | `ScannerView.test.tsx` "ScannerView issue catalogue"; the catalogue itself: `issue_types.rs` `every_kind_a_check_raises_is_described` | Passes |
| The Scanner's setup says whether out-of-band checks are on, from the same engine check the active scan makes (`scan_oob_state`): off with the engine's reason when Collaborator is off or its settings fail the checks, on with the payload domain when it would plant; re-read every 5 s while the view is mounted. With Collaborator off a scan plants nothing; on, each place gets a blind SSRF and a blind command injection payload, and a callback polled after the scan has ended becomes a finding on the right host, exchange and parameter | `live.rs` `an_active_scan_plants_collaborator_payloads_and_a_callback_becomes_a_finding`; `ScannerView.test.tsx` "ScannerView out-of-band checks" | Passes |
| Collaborator polls while the project is open and the client is on, whichever tool is shown (ADR-0038 rule 5): at once when the project opens, then every 10 s; never with no project open or the client off (settings only are read, locally); closing the project stops it and drops an answer that arrives after; a settings edit drops what was waiting and polls again under the new settings; turning it off stops polling; after failures it waits 20 s, 40 s and so on up to 5 minutes, and a poll that works goes back to 10 s; a poll never starts while another waits. A poll that brings callbacks makes the Scanner read its findings again. The status bar says when the last poll worked, or that it failed and when the next try is | `collaboratorPoller.test.tsx` (all); `ScannerView.test.tsx` "ScannerView Collaborator refresh"; `Projects.test.tsx` "polls Collaborator for the open project whichever tool is shown…"; `CollaboratorView.test.tsx`; the engine's poll checks are unchanged (`live.rs` Collaborator tests) | Passes in the cloud; **under independent review** |
| Scan this host: offered only for an in-scope host at the top of the site map; the crawl starts at the host's root, or at the in-scope endpoint nearest the root (GET first) when the scope admits only part of the host (reviewer info item, `scanner-0.12.0-review.md`), and keeps to that host (the scope gate checks each request); the crawl report lists the exchanges it recorded, in order; the active scan then audits exactly those, at the places and depth chosen, and finds a weakness only a crawl reaches; stopping the crawl sends no active scan; the page limit (1 to 300) and link depth (0 to 10) are checked before anything is sent | `live.rs` `scanning_a_host_crawls_it_then_audits_what_the_crawl_found`, `crawl_follows_links_and_records_new_pages_through_the_scope_gate`; `ScannerView.test.tsx` "ScannerView scan this host"; `tools.test.tsx` "offers to scan an in-scope host, and only a host", "starts a host scan at the root, or at the in-scope page nearest it", "scans one origin at a time, with the scheme and port of the entry it starts from" (reviewer Info items: the crawl takes scheme, host and port from its start entry; a host seen on http and https is two origins in the site map, each with its own Scan this host) | Passes |
| A running crawl's progress is the engine's own count (pages fetched of the limit, links waiting, failed or refused fetches, the URL being fetched, shown as text); no estimate; the window asks every 500 ms while the crawl runs and stops when it ends; a crawl stopped mid-fetch ends at once; every way out of a crawl, an error included, clears its progress and cancel handle, and a crawl a newer one replaced leaves the newer one's alone | `live.rs` `a_crawl_shows_its_progress_and_stops_when_asked`; `crawl.rs` `a_crawl_that_ends_any_way_leaves_only_a_newer_crawls_state`; `ScannerView.test.tsx` "ScannerView crawl progress" | Passes |

## Independent reviews

| Subject | Reviewer | Status |
|---|---|---|
| Redaction boundary and approval binding (F-01, ADR-0042, `aegis-redact`) | Independent reviewer, read-only: review on `794c185` (`ADR-0042-redaction-review.md`), re-review on `5b0cfd1` and re-check on `92eeebf` (`ADR-0042-redaction-rereview.md`) | **Releasable** 21 Dec 2026. N-6 fixed (`b0729db`, with background learning in `3b6ad28` and reads that wait for it in `79817bd`) and re-checked (`eaa92d2`, `5be96a8`). |
| Collaborator address model (F-05): port-aware poll scope check | Reviewer session that wrote the earlier ADR-0038 reviews, read-only: `docs/evidence/reviews/ADR-0038-collaborator-port-check.md` (`03c77de` on `96b9d35`, addendum `d7cc27a` on `2538ede`) | **Passed** 21 Dec 2026, residual fixes passed too. Collaborator is releasable. Info: a lab in scope only by an ordinary name can still get one nonce request on its own port |
| Upstream proxy (B4, ADR-0044) and the per-host rate for every tool send (`fb988b5`, `1914f8f`, `c896725`, `74fea1f`, `ffd5c1d`) | Independent reviewer: `ADR-0044-upstream-review.md` (`e5fcf7c`) | **Passed** with two Low (U-1, U-2), both fixed in `4b4085d` and checked in the pre-release check (`prerelease-0.12.0-check.md`, `496413d`). **Releasable.** Related, from the general pass: A-1 Medium (an imported archive applies its upstreams at once) makes archive import not releasable until fixed (KNOWN_GAPS SEC-10) |
| Agent host (`aegis-agenthost`, ADR-0043: Aelo runs the operator's own agents in a bubblewrap sandbox with its own network namespace through `pasta`) | Independent reviewer: review and re-review (`ADR-0043-agenthost-review.md`, `c29254f`) | **Releasable** 21 Dec 2026: H-1, H-2, M-1, M-2, L-1, L-2 and I-1 fixed and confirmed. V-1, W-1 and W-2 fixed: sign-in files are private copies and nothing is written back (`7c346e2`, `79817bd`), re-checked (`5be96a8`). The package depends on `bubblewrap` and `passt` |
| New passive checks and live scan progress (`eb5b259`, `e2b8c78`) | Independent reviewer: `scanner-progress-passive-review.md` | **Releasable**: P-1 to P-5 fixed (`2e9d1e4`) and re-checked with migration 18 (`f437a91`) |
| General security pass over unreviewed 0.12.0 work at `de08663` (file dialogs, exports and imports, editor, window commands including `window_zoom`, archive import) | Independent reviewer: `misc-0.12.0-review.md` (`91b8ee9`, A-1 re-check `4fa703b`) | **Releasable.** A-1 (Medium, an imported archive put its upstreams, scope and match rules into effect at once) fixed in `c316982` and re-checked (KNOWN_GAPS SEC-10); A-2 Low fixed (`11880ef`, checked in `496413d`); A-3 Info answered (`a6d0013`) |
| Scan setup shows whether Collaborator payloads are planted (`ad5d763`) | Independent reviewer (`scanner-0.12.0-review.md`, `5ac403c`) | **Releasable** |
| Collaborator polled while the project is open, findings refreshed (`b1df85c`) | Independent reviewer (`ADR-0038-collaborator-port-check.md`, `9f5f4e6`) | **Releasable**. A locked keyring may ask to unlock on a poll, at most every 5 minutes after a failure (`OWNER_TEST.md`) |
| "Scan this host" from the Target site map: crawl the host within scope, then audit exactly what the crawl fetched (`c9b4afc`); down-migration tests stepped from the current schema (`80d9487`) | Independent reviewer (`scanner-0.12.0-review.md`, `0e548d0`) | **Releasable**. Two Info items: a folder-only scope fetched nothing (SEC-14, fixed in `02f4277`, re-checked `6027d32`); scheme and port come from the host's first endpoint (SEC-15, open, Info) |
| First Aelo read waits for priming when several arrive at once (`8240dd8`) | Independent reviewer (`ADR-0042-redaction-rereview.md`, `6027d32`) | **Releasable** |
| Repeater Follow redirect, migration 20, Set-Cookie Expires and no cookies on an https to http hop (`3a9727b`, `5dc9036`, `6fdf688`, `f7a824a`) | Independent reviewer (`repeater-redirect-review.md`, `3188df0`, `6027d32`, `e7ff28a`) | **Releasable**: R-1 Low (a recorded cookie went on an https to http redirect) fixed in `f7a824a` and re-checked; no open finding |
| Pre-release security check at `31d1f4a` | Independent reviewer: `prerelease-0.12.0-check.md` (`496413d`) | B-1 (archive import shipped while A-1 open) closed by `c316982` and its re-check; B-2 (version strings) closed by the 0.12.0 version commit; K-1 fixed (`b9a650e`) and re-checked (`5be96a8`, KNOWN_GAPS SEC-13); stale rows updated. To repeat on the built .deb |
