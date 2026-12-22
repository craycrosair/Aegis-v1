# Aegis 0.12.1: engine fixes

Fixes to the proxy, scanner, crawler, Intruder, Sequencer, store and callback server, from the
bug hunt of 22 December 2026 (IDs `E-n`) and the owner's Kali test of 0.12.0 (IDs `Fn`). Every
fix has a test that failed before it. "Integration-tested" below means against real loopback
servers through the real engine; nothing here has been checked on Kali or in a real browser yet.

## Batch 1

| ID | What was wrong | What it does now | Test |
|---|---|---|---|
| E-15, U-2 | A run started while another of the same tool was ending could not be stopped | Each run removes only its own entry (`runs.rs`). `active_runs` tells the window which of Scanner, Crawler, Intruder and Sequencer is running | `stop_reaches_the_attack_that_replaced_another`, `runs.rs` unit tests |
| E-1 | Every active-scan probe of a request recorded over HTTP/2 failed | Probes go out over the version the request was recorded over | `an_active_scan_probes_a_request_recorded_over_http2` |
| E-21 | Probes of a chunked request were not valid requests | The base request is rebuilt with a Content-Length | `probes_of_a_chunked_request_are_whole_requests` |
| E-2 | When an HTTP/2 server closed its connection, held messages and arrived responses were lost, and the history row stayed open | Running streams finish; a request forwarded after the close opens its own connection, decided under the current scope; a request the server says it did not process is sent once more. Every way out completes the history row, for HTTP/1.1 too, with what was known of the answer | `aegis-proxy/tests/connections.rs` |
| E-3, F1 | `ws://` from a real browser (CONNECT, then a plain upgrade) was neither recorded nor held | An in-scope tunnel that begins with an HTTP request is served like any other in-scope HTTP, so its WebSocket messages are recorded and can be held | `a_browsers_plain_websocket_is_recorded`, `a_browsers_plain_websocket_message_is_held_and_edited` |
| F3 | A CONNECT row had its host twice in every address | A CONNECT row has no path. HAR and Burp XML keep it whole both ways, and the Site map leaves it out | `a_connect_row_survives_har_and_burp_xml` |
| F5 | A fixed issue stayed Open and High after a rescan | A value that comes back held at the same place is kept as an occurrence and no longer counts as the issue being seen again, so the rescan marks it "Not found in last scan" | `a_fixed_reflection_is_not_found_in_the_next_scan` |
| E-5 | A reflection was High only when all of `"'<>` came back, and "encoded" otherwise | Each reflection is judged for where it stands (text, attribute, comment, script) and by the characters that matter there; the finding names the ones that came back | `reflect.rs` unit tests |
| E-19 | Template and command injection were missed beside non-Latin text | The text beside the marker is cut at whole characters | `evaluated_input_is_found_beside_any_script` |
| RX-1 (review of batch 1) | A value in a script outside any string, or in an attribute without quotes, was graded Info when `"'<>` were encoded, and a rescan could then close an issue that still ran | Script outside a string always counts as breaking out. The probe also sends a space, which decides an attribute without quotes, and a backslash, which decides a string whose quote comes back escaped. Places that run their value (`onclick`, `srcdoc`, the start of a link, a template string) are at least Medium, Tentative. A rescan closes an issue only when every request that reaches it was answered as before, was read whole, and shows every reflection held where it stands | `reflect.rs` unit tests, `a_reflection_that_may_still_run_keeps_its_issue_open`, `an_issue_closes_only_when_every_request_that_reaches_it_is_clean` |
| RX-2 (review of RX-1) | A rescan that got a sign-in page, an error page or a page without the value, sent with status 200, closed the issue | An answer closes an issue only when it shows that the probe reached what it tests: for reflected input, the value came back held; for template, command and header injection, the value came back as sent. A value that comes back only inside the tested address, as in a sign-in link that leads back to it, shows nothing. For open redirect, the answer goes where the recorded one went. Issues of the other two checks, SQL errors and path traversal, are never closed by a scan (RX-3): nothing in an answer proves that they are gone, however like the recorded page it is. A sign-in page, another title, another kind of content or another redirect counts for none of them. An issue left open for this says why, in the window and in the HTML, XML and Burp reports | `retest.rs` unit tests, `a_rescan_that_shows_nothing_closes_nothing`, `an_issue_closes_only_on_what_the_requests_that_showed_it_answered` |

### Behaviour that changes

- **Scope and `ws://`.** A scope rule for one scheme covers a CONNECT tunnel only when the tunnel
  carries that scheme. With a rule for `http` alone, `ws://` is recorded and HTTPS to the same
  host passes by unread; before, the whole tunnel passed by. A tunnel the scope names only for
  the other scheme is still never read or recorded.
- **The reflection probe** ends with a short marker (`zqx`), so a page's own quote after a value
  whose characters were removed is not mistaken for one that came back. Before that marker it now
  sends `"'<>`, a space and a backslash.
- **An Info reflection finding** is Firm when the answer shows the value held where it stands, and
  Tentative when the answer does not show it either way.
- **A rescan closes fewer issues.** Where the site now refuses or drops the value, the issue stays
  open with the reason, for the tester to check by hand. SQL error and path traversal issues always
  do. Batch 3 lets the tester mark such an issue as fixed.
- **Stopping the proxy** waits up to 2 seconds for open exchanges to write their history row.

### Migration

`project_0021` changes no table. It repairs rows that 0.12.0 and earlier wrote: the path of
CONNECT rows, and rows left open by E-2, which now say that no response was recorded.
`migrations/down/project_0021.sql` takes a project back to schema 20.

`project_0022` adds `scan_issue.retest_note`, the reason of RX-2.
`migrations/down/project_0022.sql` removes it.

### Tests' own dependencies

`aegis-core` gains `bytes`, `h2`, `http`, `rustls` and `tokio-rustls` for its tests only, to run
an HTTPS server that speaks HTTP/2. `scripts/check-boundaries.py` allows them there and nowhere
else (`TEST_EXTERNAL`), and `scripts/test-guards.sh` proves that it refuses them in the engine.

## Batch 2

The medium bugs. E-22 to E-27 are low ones in the same code, fixed with them.

| ID | What was wrong | What it does now | Test |
|---|---|---|---|
| E-9 | Repeater threw away a response that ended early or never ended | What arrived is shown and kept in history, with why it stopped beside it. Intruder shows both too, access testing reads it as Failed, and the scanner looks for findings in it and does not count it as a re-test | `repeater_shows_a_response_that_ends_early_or_never`, `tools.test.tsx` |
| E-6 | The cookie jar overwrote the cookie a scan or an attack was testing | That cookie goes out as the tool wrote it; the jar still sends the others | `the_cookie_jar_does_not_replace_a_cookie_under_test` |
| E-12 | A path excluded from the scope was recorded, held and changed when it came over HTTPS | Each request is decided with its own path. An excluded one passes by: not recorded, held or changed, over HTTP/1.1 and HTTP/2, WebSocket upgrades included | `an_excluded_path_is_excluded_inside_https_too` |
| E-13 | Access testing said "Same" when one user was sent to the page and the other to the login | Two redirects are the same only when they lead to the same place | `access.rs` unit tests |
| E-14 | An upstream rule removed while the keyring was asking for its password stayed in force | Routes read before a change of settings are not kept after it | `an_upstream_rule_removed_during_a_keyring_prompt_stays_removed` |
| E-10 | Any response rule stalled live streams | A rule for the head changes the head and passes the body on as it comes. Server-sent events, `multipart/x-mixed-replace` and gRPC are never held back, and history says so when Intercept was on | `a_live_stream_reaches_the_page_whatever_is_switched_on`, `a_head_rule_leaves_the_body_as_sent` |
| E-20 | Repeater and the proxy refused an address with a backslash, raw UTF-8 or more than 8 KiB | It is sent as written. The scope decides on a percent-encoded copy, in which a backslash in the path is ambiguous: excluded where a rule names a path | `unusual_addresses_are_sent_as_written`, `an_address_is_sent_as_typed`, `a_request_target_is_decided_on_as_it_is_written` |
| E-4 | Bodies compressed with Zstandard could not be read, searched or scanned | In-scope requests no longer offer Zstandard, so servers answer in a coding Aegis reads | `servers_are_offered_only_codings_aegis_can_read` |
| E-18 | Closing Aegis during a scan or a crawl lost what it had found | Each finding is saved when it is raised | `a_scan_that_is_cut_off_keeps_what_it_found` |
| E-7, E-8 | The crawler went to the wrong page for `?page=2`, and stopped at a redirect | Both are followed where a browser would go; a redirect only on the same host, decided by the scope like any page | `the_crawler_follows_links_as_a_browser_does` |
| E-16 | `aegis-oob` ended when it ran out of files, and lost its log | It waits and goes on. A request head and a TLS handshake have 5 seconds in all, and at most 512 callback connections are open at once, polling apart | `the_server_outlives_running_out_of_files`, `a_connection_that_dawdles_is_closed` |
| E-17 | A callback with a label in front of the payload host was ignored | The token is the label next to the domain; the whole name stays in the callback. Aegis reads it from an older `aegis-oob` too | `a_callback_with_labels_in_front_keeps_its_token`, `the_out_of_band_client_keeps_its_rules_hands_out_payloads_and_matches_callbacks` |
| E-22 | A link could add header lines to the crawler's request | Line breaks and tabs are dropped, and spaces and control characters percent-encoded, as browsers do | `the_crawler_follows_links_as_a_browser_does` |
| E-23 | A crawl that left one page out said it was complete | It says that it stopped at the cap | `a_crawl_that_stops_at_its_cap_says_so` |
| E-24 | HEAD, 204 and 304 answers got `Content-Length: 0` under a response rule | Their length is left as sent | `a_head_answer_keeps_its_length_under_a_rule` |
| E-25 | `Expect: 100-continue` was never answered | The proxy answers it and reads the body | `an_upload_that_waits_to_be_asked_for_is_asked_for` |
| E-26 | Two-way HTTP/2 calls (gRPC) hung | An upload that pauses (50 ms for gRPC, 3 seconds for others) is passed on as it comes, and the answer with it | `an_http2_call_goes_both_ways` |
| E-27 | Waiting for the rate limit counted as a timeout | The clock starts after the wait | `waiting_for_the_rate_limit_is_not_a_timeout` |
| EB2-1 (review of batch 2) | With the change for E-26, a gRPC request that paused for 50 ms went out without being held in Intercept, and without its match and replace rules | A request that the operator or a rule that applies wants whole is never passed on in part. It is read to its end, then held or changed. A gRPC call that stays silent for 3 seconds without ending its request is refused, with the reason in history, and nothing of it is sent. What is switched on when the wait ends decides, for every upload, so switching Intercept on during it counts. With neither on, two-way calls pass as E-26 has it | `a_grpc_request_is_held_like_any_other`, `a_grpc_request_is_changed_by_the_rules_that_apply`, `a_two_way_call_that_cannot_be_held_is_refused`, `an_upload_is_held_when_intercept_is_switched_on_while_it_waits` |

### Behaviour that changes

- **`RepeaterResult.error` and `RepeaterHop.error`** can now stand beside a response, and mean that
  it is not whole. The Repeater screen says so above it.
- **`Accept-Encoding`** loses `zstd`, `dcz` and `dcb` on in-scope requests that pass through the
  proxy. Repeater sends what is typed.
- **A two-way or paused HTTP/2 upload** is stored only as far as it had come when it was passed on,
  marked as cut short. With Intercept on, or a request rule that applies, uploads are read whole,
  as before, and a two-way gRPC call is refused.

## Batch 3

The last low bugs, two findings of the review of batch 1, and two requests.

| ID | What was wrong | What it does now | Test |
|---|---|---|---|
| E-28 | `Set-Cookie` with `Domain=localhost` was dropped, so a local lab's login could be missing from the jar | A host that is itself a public suffix may name itself. The cookie is kept for that host alone, as browsers do | `a_cookie_for_localhost_is_kept_for_localhost` |
| E-29 | Passive checks read only the first version banner and the first Content-Security-Policy | Each header that names a version is its own issue, with every value of it. Framing protection counts in any of the policies sent | `every_version_banner_is_reported`, `framing_protection_is_found_in_any_policy` |
| RX-4 | An open redirect recorded on a page that sends nobody anywhere could never close | It closes when the page names the probe's address in its text, and in no link, form, script, refresh or header that could still go there. Otherwise the issue says that the last scan cannot show it | `an_open_redirect_recorded_on_a_plain_page_can_close`, `a_redirect_that_became_a_page_is_gone_when_the_page_names_the_address` |
| RX-5 | An issue no scan can close could only be dismissed, and a dismissed issue stays dismissed when a later scan finds it again | The tester can mark an issue as fixed. It opens again, and counts as open, when it is seen as bad as it was in an answer got since; old traffic that a passive scan reads again does not open it. Dismiss is unchanged and stays for "not a real issue" | `an_issue_marked_as_fixed_opens_when_a_scan_finds_it_again`, `old_traffic_does_not_open_an_issue_marked_as_fixed`, `an_issue_marked_as_fixed_opens_when_it_is_seen_again` |
| Intercept | A decision named a held message by its number alone. The numbers start again with the proxy, so a restart could put another message under it | The decision carries since when the message was held, and is refused when that is not the message held now | `a_decision_reaches_only_the_message_it_was_made_on`, `aegis-core/tests/live.rs` |
| Intercept | An upload over 32 MiB passes Intercept and match and replace unheld and unchanged, and history said only that it was forwarded | It still passes, since refusing it would break large uploads. History now says first that it was not held, or not changed, and why | `history_says_when_a_large_upload_was_not_held` |
| Owner test | `aegis-oob` listened on every address of the machine | `--bind <IP>` keeps the DNS, HTTP and HTTPS ports to one address, IPv4 or IPv6. Without it they listen on every IPv4 address, as before | `the_callback_ports_keep_to_the_address_they_are_given`, `the_callback_ports_can_be_kept_to_one_address` |

### For the window

- **`scan_issue_mark_fixed(id, issue_id)`** marks an issue as fixed and returns nothing; `not_found`
  when there is no such issue. In `api.ts` it is `scanIssueMarkFixed(id, issueId)`. It takes back a
  dismissal, as dismissing takes back this. `scan_issue_dismiss` with `dismissed: false` reopens
  either.
- **`ScanIssue.fixed_at`** is when that was, or null. An issue is open when `fixed_at`,
  `retest_clean_at` and `dismissed_at` are all null.
- **`ScanIssue.retest_unproven`** is true on an open issue that the last scan re-tested and did not
  see, when no answer to its check proves that it is gone: SQL errors, path traversal, and an open
  redirect whose page says nothing. `retest_note` is null then, and keeps saying why an issue was
  not re-tested at all.
- **`intercept_decide`** takes `heldAt`, the held message's `held_at`.

### Reports

A fixed issue is listed in every report, marked "Marked as fixed by the tester"
(`<marked_as_fixed at="..."/>` in XML). An issue with `retest_unproven` says "The last scan can't
show whether this is gone. Check it by hand, then mark it as fixed."
(`<last_scan_cannot_show>` in XML).

### Migration

`project_0023` adds `scan_issue.fixed_at` and `scan_issue.retest_unproven`. The marks that were
there could not say this truthfully: `retest_clean_at` is what a scan saw, and `dismissed_at` must
outlast a new sighting. `migrations/down/project_0023.sql` removes both.
