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

## Package checks

| Date | Build | Check | Result |
|---|---|---|---|
| 20 Dec 2026 | 0.11.0 from `8856ba7` | lintian | No errors; warnings: no manual pages for the three programs, first description line too long |
| 21 Dec 2026 | Local test build of `4826e68` plus the packaging change (version still 0.11.0, not kept or distributed) | lintian | Clean: no errors or warnings. The package carries `aegis-desktop.1.gz`, `aegis-mcp.1.gz` and `aegis-oob.1.gz` and a description of six wrapped lines |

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
| F-01 redaction | | | Open |
| F-02 file dialogs | Root cause reproduced under Xvfb (rfd's blocking GTK dialog waits on its own GTK thread while the main thread holds GTK: no dialog, no error); fix shows GTK's chooser on the main thread without blocking, shown under Xvfb with the main loop alive. `file_dialog.rs` tests: private 0600 write, replace whole, permission denied, full disk (`/dev/full`), missing folder, import size limit; `TrafficTransfer.test.tsx` pick, cancel, error | Export HAR, Burp XML, scanner HTML/XML/Burp issues, project archive, traffic import and archive import each open a dialog; cancel says nothing; a read-only folder and a full disk give a sentence and a log line | Fixed in cloud, Kali check pending |
| F-03 Chromium loopback | `aegis-browser` `chromium_sends_loopback_targets_through_the_proxy` (`--proxy-bypass-list=<-loopback>`, IPv6 proxy form), `firefox_sends_loopback_targets_through_the_proxy` (`network.proxy.allow_hijacking_localhost`); `aegis-proxy` `a_lab_addressed_by_its_loopback_ip_is_recorded`. HTTPS and WebSocket on loopback upstreams: existing proxy tests | Chromium and Firefox from Aegis load `http://127.0.0.1:8000`, an HTTPS loopback page and a WebSocket; each appears in History | Fixed in cloud, Kali check pending (no Chromium in the cloud) |
| F-04 resize | | | Open |
| F-05 Collaborator ports and schemes | `adversarial.rs`, `live.rs`, `CollaboratorView.test.tsx` (`96b9d35`) | | Fixed in the cloud; independent re-check and Kali pending |
| F-06 scope wording | | | Open |
| F-07 History path | `columnLayout.test.tsx` (`c563530`) | | Fixed in the cloud, Kali pending |
| F-08 payload editors | `MessageEditor.test.tsx` (`8b508c7`) | | Fixed in the cloud, Kali pending |
| F-09 hold time | Migration `project_0015` (`exchange.hold_ms`, additive); `aegis-proxy` `time_held_in_intercept_is_recorded_apart_from_the_total` (HTTP/1.1 request and response hold); `aegis-store` `hold_time_is_stored_apart_from_the_total`; `timing.test.ts` (162 s total with 160.5 s held shows 1,500 ms) | Hold a request about 2 minutes: History's ms column shows the server's time and Flags says "held 2 min …" | Fixed in cloud, Kali check pending; HTTP/2 hold measured the same way, no separate test |
| F-10 duplicate findings | `scan_issues.rs`, `live.rs` (`da262c0`) | | Fixed in the cloud, Kali pending |
| F-11 shutdown, command line, logs | `main.rs` `version_and_help_are_answered_without_a_window`; `logging.rs` private log, previous run kept, cap, no symlink, second start does not move the live log; `aegis-net` `bad_certificates_are_rejected_and_nothing_is_sent` (typed `TlsFailure`, no library text shown); under Xvfb: window close, SIGTERM and Ctrl+Q each log an orderly shutdown and remove `agent.sock`; a second start logs "another Aegis is already running" and leaves the first's socket; no GLib, GDK or X11 errors on close (software rendering, no window manager) | `aegis-desktop --version` and `--help` print and exit; close, Ctrl+Q and logout leave no socket in `$XDG_RUNTIME_DIR/aegis`; `~/.local/state/aegis/logs/aegis.log` has the run; a bad certificate reads as a sentence | Fixed in cloud, Kali check pending (VMware SVGA, XFCE) |
| F-12 approvals | | | Open |
| F-13 Kiro chat | | | Open |
| F-15 dashboard count | `aegis-store` history page and its count read in one transaction (`history_cursors_survive_a_round_trip_through_the_ui` checks `total`); Dashboard takes rows and count from that one read (`Projects.test.tsx`), History shows the same total (`timing.test.ts`) | With traffic flowing, Dashboard and History show the same number | Fixed in cloud, Kali check pending |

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

## Independent reviews

| Subject | Reviewer | Status |
|---|---|---|
| Redaction boundary (F-01) | To be started when it lands | Not started |
| Collaborator address model (F-05): port-aware poll scope check | Reviewer thread "Collaborator client security review", sent `96b9d35` on 21 Dec 2026. Collaborator is not for release until it passes | In progress |
