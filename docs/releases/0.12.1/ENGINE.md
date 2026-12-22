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
  open with the reason, for the tester to check by hand and dismiss. SQL error and path traversal
  issues always do.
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
