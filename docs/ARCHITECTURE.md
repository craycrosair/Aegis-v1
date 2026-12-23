# Aegis architecture

Status: WP-2 implements the `model`, `scope`, `store`, `net`, `ipc`, `mcp`,
`core` and desktop crates. No feature sends traffic yet: `net` is proven by tests
and waits for its first caller. Everything else here is still design. Passages
marked **Proposed (WP-3)** come from [WP3_DESIGN](WP3_DESIGN.md), which is a
proposal: nothing in them is built or authorised, and the owner's decisions listed
there (D1 to D9) are open.

## 1. Process model

```
 ┌──────────── aegis-desktop (one process, the only engine) ─────────────┐
 │  WebView (React/TS)  ──Tauri IPC──►  command layer                    │
 │                                          │                            │
 │  agent IPC server ───────────────►  aegis-core (use cases)            │
 │   (Unix socket)                          │                            │
 │                     policy ◄─────────────┼────────► store (SQLite)    │
 │  proxy listener (127.0.0.1) ─────►  scope ──► net ──► target          │
 └──────────▲────────────────────────────────────────────────────────────┘
            │ $XDG_RUNTIME_DIR/aegis/agent.sock (0600, peer UID checked)
      aegis-mcp (stdio bridge, no network, no database)
            ▲ stdio (MCP)
        Claude Code, Antigravity or any MCP client
```

- The engine runs only inside the desktop app. There is no daemon, so nothing
  tests in the background when the window is closed.
- `aegis-mcp` is a protocol adapter. If the app is not running, tools return
  `app_not_running`.
- Aegis is fully usable with no MCP client attached.
- One process uses a data directory at a time, held by a file lock. Permission
  changes can only withdraw authorisations inside the process that makes them.

## 2. Rust crates

| Crate | Responsibility | May depend on (internal) | First WP |
|---|---|---|---|
| `aegis-model` | Shared types, IDs, errors. No I/O. | none | 1 |
| `aegis-scope` | URL/host canonicalisation, rules, IP classification, decisions. Pure. | model, lease | 1 skeleton, 2 |
| `aegis-lease` | Revocable permission to send: `Authority`, `Lease`, `Grant`. **Only the engine may create it**: a crate can name this one only if its manifest lists it, and the boundary check allows that to `aegis-core` and `aegis-scope` (tests of `aegis-net` as a stand-in). | none | 2 (SEC-1) |
| `aegis-ipc` | Agent socket wire types and framing. | model | 1 |
| `aegis-mcp` (bin) | MCP server over stdio (`rmcp`), forwards to the socket. | model, ipc | 1 skeleton, 5 |
| `aegis-core` | Use cases. The only façade used by UI and agent. | all library crates below | 1 skeleton |
| `aegis-store` | SQLite, migrations, search, blobs. | model | 2 |
| `aegis-policy` | Agent access levels, operation state machine, approvals, agent limits. | model | 5 |
| `aegis-redact` | Secret detection, redaction, placeholders. | model | 4 |
| `aegis-net` | **Only crate that opens outbound sockets.** Resolve, pin, TLS, HTTP/1.1 (`hyper`), rate and size limits, cancel. | model, scope | 2 |
| `aegis-http` | Byte-preserving HTTP/1.1 codec, HTTP/2 adapter. | model | 3 |
| `aegis-ca` | CA lifecycle, leaf issuance, key storage. | model | 3 |
| `aegis-proxy` | Listener, CONNECT, tunnels, interception queue. Emits capture events through a trait that `aegis-core` implements; it never depends on `aegis-store`. | model, scope, net, http, ca | 3 |
| `aegis-browser` | Dedicated Firefox ESR and Chromium profiles that use the Aegis proxy and trust the Aegis CA (ADR-0017). Starts programs only from `run.rs`. | model | M1 |
| `aegis-ai` | Aelo's model conversations: request building for the supported wire formats, reply parsing and the tool loop. No I/O: the engine passes a transport (through `aegis-net`) and a toolbox (project reads, actions queued for approval). | model | M2 |
| `aegis-desktop` (`apps/desktop/src-tauri`) | Tauri shell, commands, agent socket server. | core, ipc, model | 1 |

Crates are created in the WP that first needs them. No empty placeholders.

### Boundary rules (checked in CI)

1. `aegis-mcp` has no dependency path to `net`, `store`, `core`, `proxy` or `ca`.
2. Outbound sockets, TCP listeners, name resolution and process spawning are
   banned by Clippy; only `aegis-net/src/dial.rs` (and two named test files) may
   lift the ban. `check-boundaries.py` also holds an allowlist of every crate's
   direct dependencies, so network libraries cannot arrive unnoticed.
3. Authorisation is two typed stages, both with private fields that only
   `aegis-scope` can construct. A rule match yields a `ScopedRequest`.
   `aegis-net` resolves it and passes the addresses, with Aegis's listener
   addresses, to `aegis-scope::authorize_addresses`, which yields the
   `AuthorizedTarget` that connect functions require.
4. `aegis-scope` performs no I/O, so every decision is unit and fuzz testable.
5. `unsafe_code = "forbid"` in workspace lints.

The WP-3 proxy will forward the operator's own browser traffic, including out-of-scope
hosts. That path uses a separate constructor, `AuthorizedTarget::passthrough`,
callable only from `aegis-proxy` (enforced by a CI check). It applies the
reduced address checks in specification §4, and its connections are never
intercepted or recorded.

**Proposed (WP-3)**, each change with a script proving the check fails when the
violation is injected:

- `aegis-proxy` may not connect or resolve names; only `aegis-net` dials. It binds
  listeners, so the Clippy ban gets one named exception: the listener file in
  `aegis-proxy`.
- `passthrough` lives in `aegis-scope` (pure, fuzzed with the other address
  rules). It takes the client's peer address and refuses unless that is loopback,
  and it cannot produce a `ScopedRequest`, so a tunnel can never pass for tool
  traffic.
- The allowlist gains the three new crates and each new third-party dependency
  (`rcgen`, server-side `tokio-rustls`, `h2`, a keyring crate).

## 3. Outbound request pipeline

```
request ─► canonicalise ─► scope match ─► resolve once ─► classify every IP
        ─► rate limiter ─► connect to the pinned IP (SNI = hostname)
        ─► TLS verify ─► send exact bytes ─► record
```

Redirects are not followed by default. When following is enabled, each hop
re-enters the pipeline from the start.

A change to a project's rules or archive state withdraws the authorisation of
every request of that project, from queue to last byte read
([SEC-1](security/SEC-1.md)).

### 3.1 Proxy pipeline (Proposed, WP-3)

Two separate paths, chosen by the scope decision on the CONNECT or absolute-form
target. Neither can be reached from the other.

```
accept (loopback) ─► read first request line (bounded)
 ├─ CONNECT / absolute-form, in scope
 │    ─► ScopedRequest ─► AuthorizedTarget ─► Egress::open (leased GatedStream)
 │    ─► TLS accept with a leaf for the host, or plain HTTP as it is (ws://)
 │    ─► parse inner requests (strict)
 │    ─► check Host == CONNECT origin ─► interception queue ─► record, then send
 ├─ CONNECT, out of scope (or no CA)
 │    ─► AuthorizedTarget::passthrough ─► copy opaque bytes; not intercepted or recorded
 ├─ own listener, wildcard, link-local ─► refused
 └─ origin-form request to the proxy port ─► refused, nothing served
```

- **`Egress::open`** is an addition to `aegis-net`, not a second dialer: resolve
  once, classify, rate-limit, connect to the pinned address, verify TLS, and
  return an async stream whose every poll runs under the lease. `send` stays for
  tool traffic (GET, HEAD, OPTIONS, buffered, redirects inside); the proxy writes
  exact bytes and reads responses with `aegis-http`, and never follows redirects.
  Repeater follows one as a new send of its own (`aegis-core/src/redirect.rs`):
  the next request is built from the exchange as recorded, then checked against
  the scope and paced like any send; on its own only as `repeater_settings`
  allows (never by default, same host, or in scope) and at most
  `project.max_redirects` hops after one send.
- **Tunnels** hold no lease. On each scope revision the proxy closes tunnels whose
  host the new scope would include (decision D4).
- **Upstream proxies** (ADR-0044) are a second hop inside `aegis-net`, not a
  second dialer: after scope decides and every address is checked, the project's
  rules (first match that is on wins, no match is direct) may route the connection through
  an HTTP, HTTPS or SOCKS5 upstream, which is asked for one checked IP literal
  (`dial::connect_upstream`, under the target's lease). TLS to the target is
  still verified against its name inside the tunnel. Routes are built only by
  `Routes::from_settings` in the engine (`aegis-core/src/upstream.rs`) from the
  project database and the keyring; unreadable settings send nothing.
- **Recording** emits the attempt before the send and updates it with the
  response, so a crash leaves an attempt without a response and never the reverse.
  Back-pressure from the recorder slows the proxy; it does not drop records.
- **Strict framing** on this path: conflicting lengths, line folding and bare LF
  are refused, not repaired, and per-connection state is dropped on any parse
  error.

The CA (`aegis-ca`) keeps its key in the Secret Service or, failing that, under a
passphrase, never in plaintext on disk. Leaves are per host, short-lived, held in
memory only. The proxy offers only `http/1.1` through ALPN until HTTP/2 capture
lands. Detail and open points: [WP3_DESIGN](WP3_DESIGN.md) sections 4 to 8.

## 4. Frontend / backend interface

Transport is Tauri 2 IPC only. The app opens no HTTP or WebSocket API.

- **Commands** are `domain_verb` (`project_open`, `history_query`,
  `operation_approve`). Each is a thin call into `aegis-core`.
- **Types** are defined in Rust and exported with `ts-rs` to
  `apps/desktop/src/bindings/`. CI fails if they drift.
- **Errors** are one shape: `{ code: string, message: string, detail?: object }`.
  Messages never contain secrets.
  A command that fails is logged by its name and error code. One that could not
  start (a wrong argument, an unknown name) is reported by the page through
  `page_error`, which takes a kind from a fixed set and logs a name only if it is
  a declared command, so no text from the page reaches the log.
- **Events** (`history://appended`, `intercept://queued`, `operation://changed`)
  carry IDs and small summaries, batched at most every 100 ms. The UI then pulls.
- **Lists** are keyset-paginated. **Bodies** are fetched by byte range as raw
  binary responses, never inline in list results.
- Commands that decide approvals exist only on this interface. The agent socket
  protocol has no message that can express an approval.

Current commands: `app_info`, `agent_bridge_status`, `project_{list,
last_opened, create, open, rename, set_archived, delete, set_settings, verify}`,
`scope_{add_rule, remove_rule, check}`. Every project command names its project;
the backend holds no "current project". `scope_check` is pure and resolves
nothing. Events arrive with capture in WP-3.

Proposed (WP-3): `proxy_{start, stop}`, `intercept_*` and `ca_*` commands, all
thin calls into `aegis-core`. The proxy has no control API of its own, and there
is no private-key export command.

### Frontend

React 19 + TypeScript 6.0 + Vite. Captured data is rendered as text only: no
`dangerouslySetInnerHTML`, no iframe preview of responses, strict CSP. State and
component libraries are chosen in WP-1 and kept few.

## 5. Data model

Storage layout under `$XDG_DATA_HOME/aegis` (directories 0700, files 0600):

```
app.db                     project registry, audit log
projects/<uuid>/project.db one self-contained database per project
```

The schema is the migrations in `crates/aegis-store/migrations/`, versioned with
`user_version`; a database newer than the program is refused.

| Table | Database | Holds |
|---|---|---|
| `project` | app | identity, name, archived flag, last opened |
| `audit_log` | app | append-only: time, actor, action, project, operation, approval reference, outcome. No request content. Outlives deleted projects. |
| `project` | project | own id (must match the folder), scope revision, request limits |
| `scope_rule` | project | at most 500 rules |
| `exchange`, `body` | project | history; bodies deduplicated by SHA-256, at most 2 GiB per project (ADR-0014). `exchange.tool` (migration `project_0007`) names Intruder, the scanner or Sequencer for requests those tools sent; their `source` is `repeater` (sent by Aegis, not proxied). `exchange.hold_ms` (migration `project_0015`) is the time held in Intercept for the operator; `duration_ms` stays the total, so the server's time is the difference. `exchange.upstream` (migration `project_0017`) names the upstream proxy that carried it. |
| `exchange_url_fts` | project | trigram index over URLs ([P4](evidence/wp2/P4.md)) |
| `exchange_text_fts` | project | contentless trigram index over the URL, headers and the first 1 MiB of each decoded text body (M1, migration `project_0002`); the request is indexed at the exchange id and the response at its negative |
| `exchange.comment`, `exchange.highlight`, `exchange_tag` | project | the operator's notes on an exchange (migration `project_0003`): a comment of at most 4,000 characters, one of eight highlight colours, and at most 20 lower-case tags of at most 40 characters; tags are removed with their exchange |
| `environment`, `environment_variable` | project | Repeater environments (migration `project_0004`): at most 50, one active; each holds at most 200 variables, named like `api.key`, with values up to 64 KiB and a secret flag that masks the value in the editor. Repeater writes `{{name}}` from the active environment into the host and request as it sends; the tab keeps the marker, history keeps what was sent, an unknown marker or any other text between braces is sent as written and named in the result. Aelo's approved sends are sent exactly as approved, without variables. |
| `access_role`, `access_role_header` | project | Access-testing roles (migration `project_0005`): at most 20 per project, each a unique name of at most 64 characters and at most 20 headers (a token name of at most 128 bytes, a value of at most 16 KiB without line breaks; an empty value removes the header on replay). Headers are removed with their role. |
| `match_rule` | project | Proxy match-and-replace rules (migration `project_0006`): at most 100, in order, each on or off, aimed at the request or response head or body, matched literally or as a regular expression (pattern at most 4 KiB, replacement at most 16 KiB, comment at most 200 characters). Saved as a whole list. The proxy applies them before Intercept; history keeps the message as it was before the rules and notes that rules changed it. |
| `scan_finding` | project | Passive scan findings (migration `project_0008`): one row per kind of issue at a host and path (re-scanning updates in place), each with a severity (info/low/medium/high), a confidence (tentative/firm/certain), title, detail, remediation, evidence and the exchange it came from (`ON DELETE SET NULL`). |
| `scan_issue`, `scan_occurrence` | project | Scan findings by logical issue (migration `project_0014`): one `scan_issue` per check, origin, path without query string (none for origin-wide checks) and input, each sighting a `scan_occurrence` with its exchange, target and evidence; `scan_finding` is still written for the way back to schema 13. Scan history reads every source of traffic but the active scanner; an active scan runs the passive checks on its probes' answers itself and keeps only what the recorded answer did not show and the probe's own value does not explain. The Burp issues export and the HTML and XML reports name the probe whose answer holds the evidence, and the Burp export carries it. `scan_issue.retest_clean_at` and `dismissed_at` (migration `project_0016`): "not found in last scan", set only by an active scan whose answers showed that the issue at that exact place is gone (`retest.rs`), and the tester's dismissal. `retest_note` (migration `project_0022`): why the last active scan of an open issue's place did not show that. `retest_unproven` and `fixed_at` (migration `project_0023`): that no answer to the issue's check can show it, and when the tester marked the issue as fixed, which a sighting from after that clears. `evidence_exchange_id` and `evidence_gone` on both tables (migration `project_0018`): the exchange of the probe that showed an active finding, kept in history and replaced by a newer probe on a rescan; deleting that exchange clears the id and sets the gone flag (trigger `scan_evidence_deleted`), so no id is left pointing at nothing. |
| `intercept_settings`, `repeater_tab`, `repeater_settings` | project | Intercept on or off for requests and responses; saved Repeater tabs; when Repeater follows redirects on its own and whether cookies they set go with the next hop (migration `project_0020`) |

Each project has one write and one read-only connection. Deleting a project
moves its folder aside, removes the row, then removes the files; an interrupted
deletion is settled at the next start. `app.db` is quick-checked at startup;
projects are checked on demand ("Verify database").

Later work packages add operations, approvals, findings, TLS exceptions and the
redacted agent index. The migrations in `crates/aegis-store/migrations/` are the
schema that is applied.
