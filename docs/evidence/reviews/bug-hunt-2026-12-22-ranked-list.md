<!-- SPDX-FileCopyrightText: 2026 The Aegis Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copied as written from the project's shared folder, 22 Dec 2026. Evidence only. -->
# Aegis 0.12.0: all bugs found on 22 December 2026

**79 separate bugs: 0 Critical, 8 High, 41 Medium, 30 Low.** The three reports list 81. Two were found twice and are counted once here: E-11 is part of U-4, and E-15 is part of U-2.

All but two were reproduced. U-30 and U-31 come from reading the code. Nothing has been fixed yet. Details, steps and suggested fixes are in `engine.md` (E), `trust.md` (T) and `interface.md` (U).

## High, in suggested fix order

| Order | ID | Bug |
|---|---|---|
| 1 | U-2 | A running active scan or Intruder attack can become impossible to stop |
| 2 | T-1 | With agents running in two projects, one reads the other's project, and sharing is left on afterwards |
| 3 | U-1 | Repeater's Follow redirect button never works |
| 4 | U-3 | Intruder marks the wrong characters in multi-line bodies |
| 5 | U-4 | Repeater loses edits in three ways |
| 6 | E-1 | The active scanner fails on every request recorded over HTTP/2 |
| 7 | E-2 | When an HTTP/2 server closes its connection, held messages and responses are lost |
| 8 | E-3 | `ws://` WebSockets from a real browser are neither recorded nor held |

## Medium

| ID | Bug |
|---|---|
| E-4 | zstd-compressed responses cannot be read, searched or scanned |
| E-5 | Cross-site scripting is graded Info and called "encoded" when only some characters are encoded |
| E-6 | The cookie jar overwrites cookie payloads, and a real issue is marked "Not found in last scan" |
| E-7 | The crawler resolves `?page=2` links to the wrong page |
| E-8 | The crawler stops at a redirect |
| E-9 | Repeater throws away a partial or never-ending response |
| E-10 | Any response match-and-replace rule stalls live streams |
| E-12 | An excluded path is not excluded over HTTPS |
| E-13 | Access testing says "Same" when one user is sent to the page and the other to the login |
| E-14 | A removed upstream rule can stay in force |
| E-16 | `aegis-oob` exits when it runs out of connections, losing every callback |
| E-17 | Collaborator ignores callbacks with a label in front of the payload host |
| E-18 | Closing Aegis during an active scan loses every finding so far |
| E-19 | Template and command injection are missed beside non-Latin text |
| E-20 | Requests with `\`, raw UTF-8 or a URL over 8 KiB cannot be sent |
| T-2 | Secrets are skipped when more than 500 exchanges arrive between two agent reads |
| T-3 | JSON secrets stay readable when the response is not labelled as JSON |
| T-4 | A secret first seen with JSON or HTML escapes is not hidden when it comes back plain |
| T-5 | A hidden value is filled in with the wrong escaping |
| T-6 | Agents cannot work in a project whose scope is limited to a path |
| T-7 | Requests proposed by an agent lose their line endings in the body |
| T-8 | A request being sent can be reported as "expired; nothing was sent" |
| T-9 | Archiving or deleting a project leaves its agent running, shared, and its files on disk |
| T-10 | An agent program kept loose in a folder exposes that whole folder to it |
| T-11 | Outside agents are cut off after 5 seconds instead of hearing "still preparing" |
| T-12 | Agent searches freeze the proxy and the rest of the engine |
| T-13 | A small API description can use gigabytes of memory |
| U-5 | Organizer does not show what was just sent to it |
| U-6 | History goes blank after a search with no match |
| U-7 | Intruder takes a binary body as escaped text, without a warning |
| U-8 | Ctrl+Enter in Repeater sends again while a send is running |
| U-9 | The first send of a new Repeater tab can create copies or lose the response |
| U-10 | Intercept forgets an edit when another tool is opened |
| U-11 | A Ctrl+K history search keeps coming back, in other projects too |
| U-12 | A scope rule approved in Aelo does not show in the window |
| U-13 | The cookie jar does not show captured cookies |
| U-14 | The proxy stays off after switching projects and back |
| U-15 | A refused target on the start form leaves a half-made project |
| U-16 | Errors in History disappear within two seconds |
| U-17 | With large text, Repeater's request and response are off the screen |
| U-18 | Saving an upstream proxy discards unsaved rules |

## Low

| ID | Bug |
|---|---|
| E-21 | Scanning a chunked request sends malformed probes |
| E-22 | A page's link can add header lines to the crawler's request |
| E-23 | "Stopped at the page cap" is missed when one page was left |
| E-24 | HEAD answers get `Content-Length: 0` under a response rule |
| E-25 | `Expect: 100-continue` is never answered |
| E-26 | Two-way HTTP/2 streams (gRPC) hang |
| E-27 | Waiting for the rate limit counts as a timeout |
| E-28 | `Set-Cookie` with `Domain=localhost` is dropped |
| E-29 | Passive checks read only the first banner and the first CSP header |
| T-14 | A base URL such as `http://éxample.com` crashes the import |
| T-15 | "Allow cloud models: off" does not apply to your own agents |
| T-16 | Aegis waits 60 seconds, then ends the agent, if it changes mode while talking |
| T-17 | Agents installed with pnpm do not start |
| T-18 | A crash leaves a copy of the agent's sign-in on disk |
| T-19 | Smaller masking gaps |
| T-20 | A proposed request over 64 KB gives a misleading error |
| T-21 | Some large imported pages cannot be found by text search |
| U-19 | The Dashboard counts dismissed findings |
| U-20 | Decoder drops the panes below during an edit |
| U-21 | "Check a URL" keeps an old verdict after the rules change |
| U-22 | Aelo's card names HTTP history, but the request is only in Logger |
| U-23 | Settings shows an old history count and "Not available yet" lines |
| U-24 | "Include what is open in…" shows raw names and often sends nothing |
| U-25 | Esc in Aelo's panel loses a half-written message |
| U-26 | Clearing Repeater's port still sends, to a port that is not shown |
| U-27 | Ctrl+K on the start screen pops up later |
| U-28 | Some wording says out-of-scope hosts are never contacted |
| U-29 | Small display faults: missing ports, a cut heading, raw error codes |
| U-30 | Ctrl+Enter in WebSocket replay sends again while sending |
| U-31 | Unsaved Match and replace rules and History notes are lost on leaving |

## Found by the Kali test so far (still running)

| Found | Severity | Bug |
|---|---|---|
| UR-1 | High | Scrolling past the end of a long Aelo chat blanks the whole window |
| UR-2 | Medium | Aelo stops after 8 steps while approvals are still waiting |
| OBS-3 | Medium | The "Preview the selected exchange" box is one line tall |
| | Not rated | Aelo answers show raw Markdown; an approval card can appear above its message |

## Not checked by the three reviews

Kali itself, real browsers, a real keyring, and the real Claude Code, Gemini CLI, Codex and Antigravity.
