# Aegis 0.12.0: changelog

Kept by the integrator as work is merged into `claude/project-thread-765j5h`. Each entry names
the commit it came from. Nothing here has been opened in a real window until `VALIDATION.md`
says so.

## Supported systems

The 0.12.0 package is built on Ubuntu 24.04 and needs glibc 2.39 or later (`libc6 (>= 2.39)`):
it installs on Kali rolling and Debian 13, not on Debian 12. It depends on `bubblewrap` and
`passt` for the agent sandbox.

## Since 0.11.0 (`8856ba7`)

### Name

- The assistant and mascot is now **Aelo**, formerly Kiro, because AWS ships an AI agent called
  Kiro. The art, the panel and Ctrl+L are unchanged; the panel keeps the width saved under the
  old name. Historical ADRs and reviews keep their wording with a note. (Integrator)

### Interface

- Keyboard use on every remaining screen: Start, Set up, Dashboard, Scope, Access, Session,
  Decoder, Comparer (step through changes with N and P), Projects and Agents. The tool bar can
  be reordered and tools hidden. Session handling's sample extractor and example placeholders
  are gone. (`4826e68`, Design)
- Workbench shell: page and workspace layout with splitters that keep their position, and
  `tokens.css` kept as a W3C design-tokens file. (`c377a2e`, `d4791b7`, Design)
- History and Logger columns by priority: Method, Host, Path and Status always show and Path
  can no longer be hidden; the other columns give way when the table is narrow. A column chooser
  on the header row shows, hides, moves and sizes columns, and the layout is kept per table.
  Fixes F-07. (`c563530`, Design)
- One message editor for Repeater, Intercept, Intruder and Sequencer: at least ten lines, Raw,
  Pretty and Hex views, find, wrap, and Enter as a new line (Ctrl+Enter runs the tool). Intruder
  positions and Sequencer's base request are no longer two lines high, and Enter adds a payload
  line. Fixes F-08. (`8b508c7`, Design)

- Brand colours graphite, cyan and amber, without glow; panes fill the window; the window's
  layout class comes from its measured width. (`ca0a7df`, `936cf71`, Design)
- Text size from 90% to 200% (Ctrl+plus, Ctrl+minus, Ctrl+0) through a new `window_zoom` command
  clamped to that range; sizes are measured in script so WebKitGTK zoom and resizes lay out
  correctly. (`c4917b7`, `fd3060d`, Design)

- Scanner's insertion-point and depth controls and Repeater's New tab fixed; the work area is
  measured from the content area, not the window. Screenshots in `UI_UX_REVIEW.md` retaken with
  Aelo. Forced colours are recorded as not verified. (`be41651`, Design)

- Empty, loading and error states read true on every tab. (`f698193`, Design)
- Scanner shows a live progress card, issue state tags and a compact list beside an open finding.
  (`81c1058`, Design)
- The message editor and viewer can show non-printing characters (bidi, zero-width, control)
  as codes, so a spoofed request can be spotted (review A-3). (`a6d0013`, Design)

### Scanner

- One issue per root cause: an issue is the check, the origin, the path without its query
  string (left out for site-wide header and cookie weaknesses) and the parameter, cookie or
  header. Every sighting is kept as an occurrence with its own exchange and evidence, up to 1000
  per issue. Reports and the Burp issues export print one issue with its occurrences. Fixes
  F-10. (`da262c0`, Scanner and Collaborator)
- Sequencer gives a verdict only from 200 tokens and corrects for small samples; an active scan
  can be paused and resumed; errors a target already returned before the scan are no longer
  blamed on it. (`dee928f`, Scanner and Collaborator)
- Insertion points (first part of C2): an active scan chooses where payloads go among query and
  body parameters, JSON values by path, cookies, headers and path segments; each payload is
  encoded for its place; `Host` and framing headers are never touched; the scope is read again for
  each request. (`fd922e7`, Scanner and Collaborator)
- Rest of C2: multipart form fields, XML element text and attribute values and JSON numbers are
  insertion points too (XML on by default with parameters and JSON); an XML body with a document
  type or that does not nest is left alone. Active scans take a depth: light, normal or thorough.
  (Scanner and Collaborator)
- Scanner issues can show "Not found in last scan", set only when an active scan re-tested that
  exact place with that check, had every probe answered and saw nothing; a passive scan or a
  callback check never sets it, and the next sighting clears it. The tester can dismiss and reopen
  an issue; its sightings are kept either way. Reports state both. Project schema 16 (additive;
  `migrations/down/project_0016.sql` goes back to 15, checked byte for byte against schema 15). The Burp issues export leaves dismissed
  issues out unless "Include dismissed issues" is ticked, and starts a not-found issue's detail
  with its state and time. (`772e91f`, `23d7e6e`, Scanner and Collaborator) **Not releasable yet:** the
  independent reviewer found that a firewall block page, 429 or 503 could count as clean (S-1);
  fixed in `7baf58b` with S-2 to S-4, and the re-check passed: **releasable**.
- A running active scan shows its progress: which request of how many, probes sent, answered,
  refused and failed, and findings so far, all counted by the engine; no time estimate. The window
  asks twice a second while a scan runs. (Scanner and Collaborator)
- Passive checks: a password in the URL; a private IP address in a response header or in page
  text outside code and examples; an authenticated response that may be cached; stylesheets
  loaded over HTTP on an HTTPS page. A directory listing no longer counts twice. (Scanner and
  Collaborator)
- An active finding keeps the probe that showed it: the Scanner's issue detail shows that probe's
  response first, with the evidence marked, above the recorded request. A rescan keeps the newer
  probe; the older one stays in history. If the probe is deleted from history, the detail says so
  instead of pointing at nothing. Project schema 18 (additive; `migrations/down/project_0018.sql`
  goes back to 17, checked against schema 17 table by table). (Scanner and Collaborator)
- The Scanner's issue detail says what each kind of finding is: its name, background, usual fix
  and CWE number, from the same catalogue the reports use. The CWE is shown as text, not as a
  link out of the app. (Scanner and Collaborator)
- The Scanner's setup says whether an active scan will place Collaborator payloads (blind SSRF and
  blind command injection), by the same check the scan makes, and why not when it will not. It
  reads this again every few seconds, so a change in the Collaborator tab shows. (Scanner and
  Collaborator)
- Collaborator polls the callback server while the project is open and the client is on, whichever
  tool is shown, not only while its own tab is open (ADR-0038 rule 5). Closing the project, turning
  the client off or editing its settings drops what was waiting and polls again only under the new
  settings. After a failed poll it waits longer before the next, doubling up to five minutes; a
  poll that works goes back to every 10 seconds. A poll that brings callbacks makes the Scanner read
  its findings again, so a late callback shows as a finding without a rescan. The status bar shows
  the last poll time and whether the last poll failed. The review passed: **releasable**
  (`b1df85c`). (Scanner and Collaborator)
- Scan this host: select an in-scope host at the top of the Target site map and choose Scan this
  host. The Scanner crawls from the host's root (or, when the scope admits only part of the host,
  from the in-scope page nearest the root that the site map knows), following links on that host only with the scope
  checked for each request, records and passive-checks each page, then runs the active scan on
  exactly the requests the crawl recorded, with the places and depth chosen. The page limit and link
  depth are set first; the crawl can be stopped, and then no active scan runs. (Scanner and
  Collaborator)
- While a host scan crawls, the Scanner shows how far the crawl has got, as the engine counts it:
  pages fetched out of the limit, links waiting, fetches that failed or that the scope refused, and
  the URL being fetched (shown as text). No time estimate. The window asks twice a second while the
  crawl runs and stops asking when it ends; the crawl can be stopped at any point. (Scanner and
  Collaborator)
- Scanner review fixes: a WAF block, rate limit or outage no longer marks an issue "Not found in
  last scan", and the scan log says which answers did not count; chunked request bodies offer no
  insertion points; multipart uploads named with `filename*` are left alone and quoted field names
  holding `;` are read whole; XML namespace declarations are not insertion points. (Scanner and
  Collaborator)
- Reports and the issue detail hide secret query values (passwords, tokens, keys) as `[hidden]`;
  the recorded exchange keeps them. Password in the URL is Medium and skips words such as reset;
  anti-forgery cookies no longer count as a login; version strings and listed address ranges are
  not private-address disclosures; a scan that ends with an error no longer leaves its progress
  showing. Each finding kind now has a background, usual remediation and CWE where clear, in the
  reports and the Burp export. (`1b62e26`, `2e9d1e4`, Scanner and Collaborator) The re-check of
  P-1 to P-5 and migration 18 passed: the new passive checks are **releasable**.
- Project schema 14 adds the issue and occurrence tables; existing findings are imported once.
  The 0.11.0 table is still written, so the down migration returns a project to schema 13 with
  nothing lost. (`da262c0`)

### Proxy, traffic and the desktop

- Import and export dialogs work: GTK's file chooser now runs on the main thread (the old
  dialog library waited on a second GTK thread and showed nothing). Saving fails with a sentence
  and a log line on a read-only folder or a full disk. Fixes F-02. (`53adf1a`, `12b3449`, Proxy
  and traffic)
- Chromium and Firefox started by Aegis send loopback targets through the proxy. Fixes F-03.
  (`95dec8c`)
- Time held in Intercept is recorded apart from the server's time (schema 15, additive, with a
  down migration). Fixes F-09. Dashboard and History read the count in one transaction and show
  the same number. Fixes F-15. (`cc89fc2`, `a39f683`, `759c5c6`)
- `aegis-desktop --version` and `--help` print and exit; Ctrl+Q quits; close, Ctrl+Q and SIGTERM
  shut down in order and remove the agent socket; a log file under
  `~/.local/state/aegis/logs/`; TLS failures read as sentences. Fixes F-11. (`53adf1a`,
  `bf4ea64`)
- A race in WebSocket replay's close is fixed. (`759c5c6`)
- Imported traffic shows in HTTP history, flagged "imported", and the Dashboard counts it.
  (`523c2cf`)
- Upstream proxy changes are audited, and editing an upstream's host or kind asks for its
  password again (review U-1, U-2). Import reads only a regular file, checked without opening it
  (review A-2). (`4b4085d`, `11880ef`)
- Aegis's own connections set TCP_NODELAY: a new intercepted HTTPS connection on loopback went
  from a median 43.9 ms to 2.95 ms. Latency through the proxy (p50, p95, p99) is in
  `PERFORMANCE.md`. (`c152231`)
- A taken proxy port is named in a plain sentence and another port can be chosen; the Dashboard
  counts what History lists. Tests now cover the port-in-use error, the Site map from real
  captures, History against Logger counts, session handling, WebSocket intercept and HAR and
  Burp XML round trips. History gets an index by source (schema 15, amended before release);
  measurements in `PERFORMANCE.md`. (`2c479bd`, `416dbe5`)
- On VMware and VirtualBox, Aegis restarts itself once with WebKitGTK's DMA-BUF renderer off,
  for the dead region after a resize (F-04, cause not confirmed; needs the owner's Kali VM).
  It runs only its own binary, after the command line is read. (`76085af`, `224cfc7`, Design)

- The Scanner and Collaborator views say plainly when there is nothing yet, when something
  failed and when a scan or poll is still running. Tests now pin an issue's identity across
  rescans. (`13be750`, `84cea91`)

- New passive checks, reading recorded traffic only: a password in a URL query (named, never
  echoed), private IP addresses in response headers or page text, and cacheable answers to
  authenticated requests; mixed content now covers stylesheets; a directory listing is reported
  once. (`eb5b259`) The reviewer's P-1 (reports printed the password from a URL) and three Lows
  are fixed and re-checked.
- Repeater Follow redirect: under a redirect response, Follow redirect sends the next request,
  one hop per press, built as a browser would (303, and a POST answered with 301 or 302, become
  GET without the body). Each hop is checked against the scope, paced, recorded with a note
  naming the exchange it came from, and kept in the tab. A project setting follows redirects on
  their own (never, the default; same host; or in scope) up to the redirect limit in Request
  limits; only the operator's own send follows on its own. Leaving the host drops `Cookie`,
  leaving the origin drops `Authorization`, and an https to http hop drops both. Cookies a
  redirect sets go with the next hop only when ticked, and one it expires is removed. An
  imported archive's setting arrives as following by hand only. Migration `project_0020`.
  The independent review passed with no open finding. (`3a9727b`, `6fdf688`, `f7a824a`, Proxy
  and traffic)

### Collaborator

- The poll address is taken in the form `aegis-oob` prints it, and the scope check on it now
  looks at the port, so a poll server on another port of an in-scope host is accepted. ADR-0038
  fourth amendment. Fixes F-05. The independent re-check passed
  (`docs/evidence/reviews/ADR-0038-collaborator-port-check.md`) with two Low residuals, fixed
  in the next entry. (`96b9d35`, Scanner and Collaborator)
- Every loopback address and `localhost` count as one host for the poll check, and the poll
  name is resolved and checked when it is saved (ADR-0038 fifth amendment). The reviewer passed
  these fixes, so **Collaborator is releasable**. (`2538ede`)

### Aelo, agents and approvals

- Aelo can host the operator's own installed agents (Claude Code and Gemini CLI; Codex and
  Antigravity listed as not yet verified) over the Agent Client Protocol, each with its own
  sign-in, in a bubblewrap sandbox with its own network namespace (`pasta`); agents reach Aegis
  only through `aegis-mcp`, redacted, scope-gated and approved. The package now depends on
  `bubblewrap` and `passt`. The independent review found two sandbox escapes; both were fixed and
  the re-review passed: **releasable**. Agents get private copies of their sign-in files and
  nothing is written back (V-1, W-1, W-2, re-checked). Rest of F-13.
  (`dfb3f51`, `180a5fd`, `f5a0544`, `24ee815`, Trust and Aelo)

- One redaction boundary for every model and agent (new crate `aegis-redact`, ADR-0042):
  credential headers, cookies, query values, form, JSON, multipart and XML bodies, URL
  passwords and known token shapes are masked before anything reaches Aelo or an MCP agent;
  binary bodies are withheld. Secrets come back only as references tied to their origin and are
  filled in for that origin when a card is shown. Operator evidence is unchanged. Fixes F-01.
  (`bc1543b`, Trust and Aelo)
- The independent review's findings are fixed: a hidden value is hidden wherever it appears,
  also decoded and in other encodings; more credential shapes; approval cards show hidden and
  direction-changing characters; the search limit applies after hiding; when the vault is full
  every answer is withheld instead of forgetting values; Repeater lists the hidden values a send
  will fill. The re-check passed: **releasable**. One Low remains (a full vault stays full after a
  restart), since fixed: one message adds at most 512 values and a larger one is withheld on its
  own (`b0729db`, re-checked). (`69d5428`, `5b0cfd1`, `92eeebf`)
- The first read for Aelo after a project opens waits while older traffic is learned, also when
  several reads arrive at once, so none goes out before its values are known to be hidden
  (`8240dd8`, re-checked). (Trust and Aelo)
- Approval cards are bound to the exact bytes, target, project and scope; they expire after
  15 minutes or on a scope change, are single use, at most 10 wait per project, and every step
  is audited. (`bc1543b`)
- A stored model API key is not kept when a model's base URL, scheme, port or provider
  changes; the form asks for the key again (pre-release check K-1, re-checked). (`b9a650e`)
- A card proposed while the Aelo panel is open shows at once, and the pending count stays
  visible. Fixes F-12. (`bc1543b`)
- The start screen, Proxy listener, Scope and Agents views now say what the proxy passes
  through, captures, decrypts and sends. Fixes F-06. (`bc1543b`)
- Models without tool calling now answer and say so; an unreachable server, a wrong address or a
  refused key gives a message that says what to do. First part of F-13. (`bc1543b`)

- Collaborator polls while a project is open, not only while its tab is open, and Scanner's
  findings refresh when a callback arrives; scan setup says whether Collaborator payloads will be
  planted. Both reviewed: **releasable**. (`b1df85c`, `ad5d763`)

### Packaging

- Version 0.12.0 in the Cargo workspace, `tauri.conf.json`, `package.json` and the Debian
  changelog (pre-release check B-2). (Integrator)

- `aegis-oob`'s libraries now count towards the package's dependencies too. (Integrator)

- Manual pages for `aegis-desktop`, `aegis-mcp` and `aegis-oob`, and a package description
  wrapped to Debian's line length, which clears the two lintian warnings 0.11.0 had.
  (Integrator)

### Developer notes

- ADR-0044 (upstream proxy, work package B4) is accepted and built: handshakes in `aegis-net`
  (`fb988b5`, `1914f8f`), settings with passwords in the keyring, history and wiring
  (`c896725`, `74fea1f`), and the per-host rate now holds for every request any tool sends
  (`ffd5c1d`). The review passed with two Lows: **releasable**. Separately, importing a project
  archive applies its upstreams, scope and match rules at once (A-1, Medium); that is fixed in `c316982`
  (migration `project_0019`) and re-checked, so archive import is releasable.
  (`a0a2e31`, `18a0985`)

- Migration `project_0014` was edited in place in `e617959` so that `point_kind` accepts `xml`.
  Accepted because schema 14 has never shipped: 0.11.0 is on schema 13. A development project
  database created at schema 14 before `e617959` cannot store an XML point; recreate it.
