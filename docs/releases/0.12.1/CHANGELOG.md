<!-- SPDX-FileCopyrightText: 2026 The Aegis Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Aegis 0.12.1: changelog (draft)

Kept by the integrator as work is merged into `claude/project-thread-765j5h`. Draft of
22 December 2026: the version is 0.12.1 in the code and every reviewed batch is merged, with the
engine's last, test-only commit (`936ce3d`). Test counts come from the full gate in
`VALIDATION.md`; the package is recorded there once it is built.

0.12.1 fixes what the owner's Kali run of 0.12.0 found (`docs/evidence/kali/owner-test-0.12.0.md`,
IDs F1 to F5, UR-1, UR-2, OBS-3) and the 79 bugs of the 22 December bug hunt
(`docs/evidence/reviews/bug-hunt-2026-12-22-ranked-list.md`, IDs E, T and U). Every fix has a test
that fails without it, and every batch passed independent review (`docs/evidence/reviews/0.12.1-*`).
Nothing here has been checked on Kali or in a real browser yet.

## Supported systems

Unchanged from 0.12.0: glibc 2.39 or later (Kali rolling, Debian 13), with `bubblewrap` and
`passt` for the agent sandbox.

## What the owner's Kali run found

- **Plain `ws://` from a browser** is recorded and can be held. Browsers open it through a
  CONNECT tunnel, which Aegis passed unread; an in-scope tunnel that begins with an HTTP request
  is now served like other HTTP (F1, E-3; `31016a0`).
- **Claude Code starts in Aelo** for a normal user on Kali. Bubblewrap put the agent in a second
  user namespace that pasta could not join; an outer sandbox now owns the network while pasta sets
  it up (F2; `39ee962`).
- **CONNECT rows** no longer show their host twice in History, the Site map, HAR and Burp XML.
  Migration 21 repairs rows that 0.12.0 wrote (F3; `31016a0`).
- **Repeater's Follow redirect** sends the next request (F4, U-1; `492b6fc`). A test now compares
  every argument name the window sends with the engine's commands.
- **A fixed issue closes on a rescan** only when the answers show the value held where it was
  reflected. Where an answer cannot show that (a sign-in page, an error page, a page without the
  value), the issue stays open and says why. SQL error and path traversal issues are closed only by
  the tester (F5, E-5, RX-1 to RX-3; migration 22; `31016a0`, `aff40cd`, `a6a0ae1`, `448717c`).
- **Aelo's panel** keeps its scrolling inside the panel, so the window no longer goes blank, and
  actions that wait for approval are pinned under the conversation in the order they came (UR-1;
  `492b6fc`). Aelo waits for its cards without using up its steps (UR-2; `df32e51`). Answers are
  formatted, and nothing in an answer becomes markup, a link or a load (`7df9b28`, `6e4125d`).
- **The preview box** has its height back (OBS-3; `7df9b28`).

## Engine (proxy, scanner, crawler, tools, callback server)

- The active scanner probes over the HTTP version a request was recorded over, and rebuilds a
  chunked request whole (E-1, E-21). A run that replaced another can still be stopped, and the
  window can ask which tools are running (E-15, U-2).
- An HTTP/2 server that closes its connection no longer takes held messages, arrived answers or
  the history row with it (E-2). With request interception on, or a match-and-replace rule that
  applies, an HTTP/2 upload is read to its end before any of it is sent, so a gRPC call is never
  sent unheld or without its rules (EB2-1; `511921f`).
- A path excluded from the scope is excluded over HTTPS too, WebSocket upgrades included (E-12);
  an upstream rule removed during a keyring prompt stays removed (E-14).
- The crawler follows redirects on the same host and resolves `?page=2` links on the right page
  (E-7, E-8). Findings of a scan or crawl are saved as they are raised, so closing Aegis keeps them
  (E-18).
- In-scope requests no longer offer Zstandard, so servers answer in a coding Aegis can read,
  search and scan (E-4); Repeater keeps a partial or never-ending
  answer and says it is not whole (E-9); response rules no longer stall live streams (E-10);
  `aegis-oob` survives running out of files and closes slow connections (E-16). The rest of the
  Medium and Low engine bugs are listed with their tests in `ENGINE.md`. (`77449a3`)

## Aelo, agents and redaction

- A hosted agent reads only the project it was started in, and starting or stopping one changes
  no sharing (T-1, SEC-16). Archiving a project ends its agent; deleting it removes the agent's
  folders and chat (T-9). Hosted agents have a socket of their own (G-1). (`3615f88`, `756801b`)
- Redaction reads JSON whatever its Content-Type, looks for values captured with JSON or HTML
  escapes also decoded, and learns every exchange when more than 500 arrive between two reads
  (T-2 to T-5, T-19). (`3615f88`, `df32e51`, `2271f77`)
- What an approval card shows is what is sent, Content-Length included (T7-1). A request that went
  out is reported as sent, also when its Repeater tab could not be saved (T8-1). An approved card
  reads "Sending" until its answer is in (T-8). An answer that broke off says so on the card and to
  the model (EB2-2; `c94c5ab`).
- "Allow cloud models" covers hosted agents and every model that is not on this machine; turning it
  off ends a running agent (T-15). Agents installed with pnpm start (T-17); files a crash left are
  removed at the next start (T-18). The home folder is never bound into a sandbox. (`2271f77`)
- Scope for proposals and imports is decided on the request's path (T-6); proposed bodies keep
  their line endings (T-7); tool calls no longer freeze the engine (T-12). (`756801b`)

## Interface

- Repeater keeps edits across tools, projects and sends, sends once per Ctrl+Enter, and gives a new
  tab one place (U-4, U-8, U-9, U-26, E-11). Intruder marks the selected characters in bodies with
  CRLF line ends (U-3). A running scan, attack or collection keeps its Stop when another request is
  sent to the tool or another project is opened (U-2). (`492b6fc`)
- The proxy starts again when you come back to a project, unless you stopped it (U-14). A refused
  target on the start form makes no project (U-15). Organizer and the cookie jar show what was just
  sent to them (U-5, U-13); an Intercept edit survives opening other tools (U-10, IN-1). (`7df9b28`,
  `6e4125d`)
- Ports show in every view that names a host, errors end in words, the Dashboard leaves out
  dismissed findings, and Settings counts history now (U-19 to U-31). (`96391b9`)

## Scanner: Mark as fixed

- **Mark as fixed** on an open issue records that you checked it yourself; the issue says this is
  your word, not a scan's result. Reopen takes it back. A later finding of the same issue opens it
  again, reads "Open again" with both times, and the Scanner and Dashboard say so. Scanner's counts
  and the Dashboard use one rule for what is open: not marked as fixed, not gone in the last scan,
  not dismissed; "Not found in last scan" has a count of its own. (`e09e43d`, `f14b43e`,
  migration 23)
- An open redirect recorded on a page without a redirect can close on a rescan (RX-4). After a
  restart, "Open again" is shown only as an open issue, because the window remembers it while Aegis
  is open. (`e09e43d`, `f14b43e`)

## Engine, last batch

- A cookie for a host such as `localhost` may name itself in `Domain` (E-28). Passive checks read
  every version banner and every Content-Security-Policy header sent (E-29).
- An Intercept decision names since when its message was held, and is refused for another message
  with the same number. History says when an upload over 32 MiB was not held. (`e09e43d`)
- `aegis-oob --bind` keeps the callback ports to one address. (`e09e43d`)
- Two failures that take turns are each noted in the log once in 30 seconds. (`97e17dd`)

## Command line and logs

- `aegis-mcp --version` and `aegis-oob --version` print their version and exit; `aegis-mcp`
  answers `--help` and refuses other arguments. (`27cc4af`, `1ab819e`)
- Failed commands, agent starts and sandbox checks are written to `aegis.log` by name and kind,
  never with traffic, secrets or file paths. An error raised before a command starts is logged
  through `page_error` by command name and one of four kinds. (`2271f77`, `d93bfea`, `b4bd0a6`)

## Merged from the 0.12.1 queue of 0.12.0

- Scan this host shows its crawl as it goes, and takes its scheme and port from its start entry
  (SEC-15). (`f912927`, `8c9be69`, Scanner)
- A sandbox check in Aelo's "Your agents", with AppArmor advice that says what the bwrap profile
  allows. (`58591a3`, `3ac0954`, `c20b54d`, Trust)

## Project files

Schema 20 to 23 (migrations 21, 22 and 23), each with a down migration. An upgrade from 0.12.0
and the way back were checked on files made by 0.12.0's code, one with history rows and one with
scan issues that were open, not found in the last scan and dismissed (`VALIDATION.md`).

## Still open

- Aelo's chat is kept only while Aegis is open.
- A program on this machine can pass on what a local model is sent; Aegis cannot tell (SEC-22).
- Fixes for F1 and F2 are not yet confirmed on the owner's Kali machine.

## Next release (after 0.12.1)

Merged into `claude/project-thread-765j5h` after the 0.12.1 package was built from `d3acd0b`.
None of this is in `Aegis_0.12.1_amd64.deb`; the version stays 0.12.1 until the next release is
cut.

- **Approval cards show their route.** A request that Aelo or an agent proposes, once approved,
  follows the project's upstream proxies as Repeater does (ADR-0044, decision 6). Its card now
  says "direct", or the upstream's name, kind and address, never its user name or password; for
  plain HTTP it says that the proxy can read and change the request, hidden values included. The
  approval is bound to that route: a settings change that would send the waiting request another
  way ends its card, and the route is checked again right before connecting, so nothing goes out
  another way. Reviewed (`approval-route-review.md`). (`07790ee`, Trust and Aelo)
- **ADR-0045, sending without asking (proposed).** A proposal for a review sheet that shows every
  waiting request whole before they are approved together, and for an opt-in mode. Its status is
  Proposed and nothing is built from it; it changes ADR-0006, ADR-0027 and the threat model, which
  only the owner can accept (`ADR-0045-review.md`). (`91d5d03`, `62235cd`, `2d89775`)
- Two engine tests check Stop and slow request heads strictly again (R-1, R-2; test-only,
  `0679390`).
- **What's new opens at its start.** On a window about 720 px high it used to open scrolled to its
  end. The arrow keys and Page Down now read on, and Tab goes to Got it. (`fcda69c`, Interface)
- **Hidden characters in names show as codes.** A name, note or address that came from outside
  Aegis shows hidden characters as codes in every place the window shows it, not only in Repeater
  and on approval cards: projects, rules, proxies, models, agents, history, the site map, notices,
  menus and errors. Real spelling stays as written, such as joiners inside Indic words, emoji made
  of several characters and the flags of England, Scotland and Wales. A project with such a
  character in its name can be deleted by typing the name as it is shown. A test reads the window's
  source and lists any place that shows a name without this. (`fcda69c`, `5f494be`, `5d467b5`,
  Interface)
- **Scan history leaves out the active scanner's own probes.** A probe repeats a recorded request
  with values of its own, so one request with a password in its URL counted as 13 sightings, and a
  probe could reopen an issue marked as fixed. Scan history now reads every source of traffic but
  the scanner. An issue that only a probe's answer shows, such as a stack trace on an error page,
  is reported once by the active scan that sent it, with that answer as its evidence. An issue that
  exists only because the page repeats the probe's own value is left out; an `Origin` sent back
  with credentials is still reported. Sightings that projects already hold stay (KNOWN_GAPS). The
  Burp issues export carries the probe and its answer, and the Burp, HTML and XML reports name that
  exchange beside the recorded one. A database error that an SQL payload brings up is reported as
  the SQL issue only. (`d336885`, `d47b2c2`, Engine)
