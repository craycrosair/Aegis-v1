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
| F-02 file dialogs | | | Open |
| F-03 Chromium loopback | | | Open |
| F-04 resize | | | Open |
| F-05 Collaborator ports and schemes | `adversarial.rs` (`poll_checks_are_port_aware_and_agree_across_address_forms`, `prop_poll_check_covers_everything_the_scope_admits`), `oob.rs` unit tests, `live.rs` (`a_lab_on_loopback_and_aegis_oob_on_another_loopback_port_work_together`, R1 amended), aegis-oob `the_poll_address_takes_the_forms_aegis_takes`, `CollaboratorView.test.tsx` (`96b9d35`) | | Fixed in the cloud; independent check passed (`ADR-0038-collaborator-port-check.md`), its two residuals fixed (ADR-0038 fifth amendment); Kali pending |
| F-06 scope wording | | | Open |
| F-07 History path | `columnLayout.test.tsx` (`c563530`) | | Fixed in the cloud, Kali pending |
| F-08 payload editors | `MessageEditor.test.tsx` (`8b508c7`) | | Fixed in the cloud, Kali pending |
| F-09 hold time | | | Open |
| F-10 duplicate findings | `scan_issues.rs`, `live.rs` (`da262c0`) | | Fixed in the cloud, Kali pending |
| F-11 shutdown, command line, logs | | | Open |
| F-12 approvals | | | Open |
| F-13 Kiro chat | | | Open |
| F-15 dashboard count | | | Open |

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

## Independent reviews

| Subject | Reviewer | Status |
|---|---|---|
| Redaction boundary (F-01) | To be started when it lands | Not started |
| Collaborator address model (F-05): port-aware poll scope check | Independent check of `96b9d35` (`docs/evidence/reviews/ADR-0038-collaborator-port-check.md`); its Low residuals P-1 and P-2 fixed in the ADR-0038 fifth amendment | Passed |
