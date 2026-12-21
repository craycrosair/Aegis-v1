# ADR-0044 upstream proxy: independent review of the engine part

- Reviewed: `claude/project-thread-m3x86k` at `1914f8f`: `7c4f6e4` (ADR accepted),
  `fb988b5` (upstream proxies in `aegis-net`, `aegis-model/src/upstream.rs`, the
  proxy's tunnel path) and `1914f8f` (test fixtures moved).
- **Out of scope:** the settings screen, storage (migration `project_0017`), keyring
  handling and the wiring that builds `Routes` from a project's settings. They are not
  pushed yet; until they are, every project is `Routes::direct()`. They need their own
  review before release.
- Reviewer: independent review thread, from the artifacts only. Date: 2026-12-21.

## Verdict

**The engine part passes, with four Low findings.** Scope is never widened, Aegis
still resolves and checks every target address, the upstream is only ever told a
checked IP literal, Aegis refuses to chain to itself, the clear-text password rule is
enforced before anything is sent, and the CONNECT and SOCKS5 parsers are bounded and
fail closed on every malformed answer I tried.

Not mergeable on its own yet: at `1914f8f` the workspace test gate fails (L-4), which is
expected to be fixed by the settings commit. Upstream proxies as a feature are not
releasable until the settings and wiring part has been reviewed.

| # | Severity | Finding |
|---|----------|---------|
| L-1 | Low | Target names are still resolved by the operator's own resolver, so DNS for every target leaves from the operator's network even when traffic goes through a SOCKS jump host. Correct by decision 1, but neither the ADR's consequences nor (as planned) the settings screen say so. |
| L-2 | Low | Some typed errors read poorly or differ from the ADR: SOCKS reply 0x01 shows as "it answered 1 to the tunnel request"; method 0xFF after Aegis offered a password shows as "does not support the connection"; method 0x02 when no password was offered shows as "not a proxy's answer"; reply 0x05 is "could not reach the target" where the ADR says "refused the target". |
| L-3 | Low | ADR-0044 Consequences promise an `Upstream` type built only by `aegis-net` and a `check-boundaries.py` test that no other crate builds one. Neither is there: `Routes::new` and `UpstreamRoute`'s fields are public, so any crate can build a route, including one with the clear-text tick set. |
| L-4 | Low | `cargo test --workspace` fails at `1914f8f`: `aegis-model/tests/bindings.rs` "a derived type is not drift-checked" (122 derived, 115 checked), from the seven new `TS` types without bindings. |

## The points asked about

**Scope is never widened.** In `open_now` and `send`, the destination is admitted and
resolved under the lease, every address is classified and checked
(`authorize_addresses`, including the excluded ranges and Aegis's own listeners), and
only then is a route picked; `reach` and `through_upstream` are given
`target.addresses()`, the checked set. A rule can only choose how an already
authorised connection travels. Covered by `a_rule_never_widens_scope`. Out-of-scope
browser tunnels keep going through `AuthorizedTarget::passthrough` first, and
`connect_tunnel` now refuses anything that is not a passthrough.

**Aegis-side resolution.** The CONNECT line and `Host` carry `SocketAddr::to_string()`
of a checked address (`203.0.113.7:443`, `[2001:db8::7]:443`); SOCKS5 sends address type
1 or 4, never 3 (domain). If Aegis cannot resolve the target, the error is the typed
`TargetNotResolved` and the name is never handed to the upstream
(`a_name_aegis_cannot_resolve_is_never_handed_to_the_upstream`). TLS to the target is
still made over the tunnel with SNI and verification against the target's name
(`https_through_socks5_is_still_verified_against_the_target_name`). Rule matching uses
the same normalised host as scope (IDNA, lower case, no trailing dot), so a spelling
difference does not silently send traffic direct.

**The upstream itself.** Resolved under the target's lease, every address checked:
unspecified, multicast, reserved and link-local refused; loopback and private allowed as
the ADR says. The TCP connect checks the peer address it actually reached. The whole
attempt (connect, TLS to an HTTPS upstream, handshake) is under one `CONNECT_TIMEOUT`,
so a slow upstream cannot hold a connection open. A failing upstream never falls back to
a direct connection; for the proxy, unreadable route settings answer 502 and send
nothing.

**Own-listener refusal.** `check` refuses an upstream on the same port as any of
Aegis's listeners when the address matches or the listener is bound to the unspecified
address, after canonicalising IPv4-mapped IPv6. Covered by
`an_upstream_that_is_one_of_aegiss_own_listeners_is_refused`.

**Password rule.** For HTTP and SOCKS5 upstreams with a password, the connection is
refused unless every resolved address of the upstream is loopback or the operator ticked
clear text; an unreadable keyring entry refuses rather than trying without. User names
are validated (no `:` or line breaks, at most 255 bytes), so neither Basic nor RFC 1929
framing can be broken. The pair, the Basic value and the SOCKS message are held in
`Zeroizing` buffers; `ProxyCredentials`' `Debug` prints nothing; no error or log line
contains them (the one new `debug!` names the upstream and the target address only).
An HTTPS upstream is verified against its name or IP with the system roots before the
password is sent inside TLS.

**Handshake parsing.** CONNECT: the answer is read to the blank line up to 8 KiB, the
status line must be `HTTP/1.0` or `HTTP/1.1` with a three-digit code from 100 to 599,
only 2xx opens the tunnel, and bytes after the blank line in the same read are refused.
SOCKS5: every field is read with exact lengths, version and reserved bytes are checked,
the bound address is read fully for types 1, 3 and 4 and anything else is refused.

Extra probes against a scripted upstream, all failing closed or behaving as RFC 9110
asks:

| Upstream answer | Result |
|---|---|
| `HTTP/1.1 200 OK\n\n` (LF only), then close | `closed` |
| `HTTP/1.1 200\r\n\r\n` (no reason phrase) | tunnel open (valid) |
| `HTTP/1.1  200 OK` (double space), `HTTP/1.1 999 X` | `not_a_proxy` |
| `100 Continue` then `200` | `status` (refused) |
| `200` with `Content-Length: 5` | tunnel open (the header is ignored, as RFC 9110 requires for a 2xx CONNECT) |
| header bytes `0x00 0xFF` in a `200` | tunnel open (headers are not interpreted) |
| SOCKS reply with reserved byte 1, address type 9, version 4 | `not_a_proxy` |
| SOCKS bound domain of length 255, cut short | `closed` |
| SOCKS 0x01, 0xFF with a password, 0x02 without one, 0x05 | see L-2 |

Bytes an upstream sends after a valid 2xx in a later read go into the tunnel. For HTTPS
targets the TLS handshake then fails against the target's name; for plain-HTTP targets
the upstream can already read and change the traffic, which the ADR says.

## L-1 to L-4: fix directions

- **L-1:** add to ADR-0044 Consequences, and to the settings screen when it comes, one
  sentence that target names are still looked up from this machine, so the local
  resolver and network see them.
- **L-2:** give SOCKS 0x01 and other unlisted codes a sentence ("it reported a general
  failure, code 0x01"); map 0xFF after a password offer to "it accepts neither no
  password nor a user name and password"; map an unoffered method choice to
  `NeedsCredentials` or a protocol error that says so; align the ADR text with 0x05.
- **L-3:** make `UpstreamRoute`'s fields and `Routes::new` crate-private behind a
  constructor that takes the stored settings, or add the promised boundary test; either
  way, update the Consequences line to match.
- **L-4:** add the seven new types to the bindings drift check (with the settings
  commit), and do not merge `fb988b5`/`1914f8f` alone.

## Tests and method

- Read the ADR, `aegis-net/src/upstream.rs`, the changes to `lib.rs`, `dial.rs`,
  `tls.rs`, `error.rs`, `aegis-proxy/src/tunnel.rs` and `aegis-model/src/upstream.rs`,
  and the integration tests with their fake HTTP, HTTPS and SOCKS5 upstreams.
- `cargo test --no-fail-fast --workspace --exclude aegis-desktop` at `1914f8f`: 649
  passed, 1 failed (L-4). `cargo clippy -D warnings` on `aegis-net`, `aegis-model` and
  `aegis-proxy`: clean. `check-boundaries.py`: passed.
- The probes above were a scratch test in `aegis-net`'s unit tests using the existing
  scripted-upstream helper; not committed, tree restored.

## Settings, wiring and pacing: `c896725`, `74fea1f`, `ffd5c1d` (2026-12-21)

- Reviewed on `claude/project-thread-m3x86k`: `c896725` (store and engine: settings,
  keyring passwords, history "via"), `74fea1f` (Settings > Upstream proxies, four desktop
  commands, fixes for L-1 to L-4) and `ffd5c1d` (the per-host rate for every request Aegis
  sends). `94f7894` (documentation) was read for consistency only.

### Verdict

**Releasable, with two Low findings.** Credentials stay in the keyring and out of the
database, exports, archives, logs and IPC replies; rules still cannot widen scope; nothing
falls back to a direct connection; the new commands are scoped like the others; L-1 to
L-4 are fixed; and the rate limiter now holds for every tool send, re-decides on a scope
change while waiting, and holds no lock across an await.

| # | Severity | Finding |
|---|----------|---------|
| U-1 | Low | Saving, deleting an upstream proxy and replacing the rules are not audited, while scope, match-and-replace, session and Collaborator settings changes are (`audited("scope_add_rule", …)` and the like). A change that redirects all target traffic should leave the same trail. |
| U-2 | Low | Editing an upstream with "keep the password" and a new host or kind keeps the stored password for the new destination. The clear-text rule still applies at dial time, so an HTTP or SOCKS5 upstream off this machine is refused unless ticked, but an HTTPS upstream's password goes to the new host inside TLS without a prompt. Clear the password (or ask) when host or kind changes. |
| U-3 | Info | The rate is kept per host name as written, so the same server reached by name and by IP address gets two budgets. |

### Credentials

- **Storage:** migration 17 has no credential column; `has_credentials` only says the
  keyring holds them. Keyring items use their own purpose (`upstream-proxy-credentials`,
  label "Aegis upstream proxy"), apart from model API keys, keyed by project and proxy id.
  Set removes then stores; Clear and delete remove the item and say so if the keyring
  refuses; deleting a project removes its items. A proxy id reused after a delete starts
  with `has_credentials` false, so a stale item is never read.
- **Archives and imports:** the database is copied, so settings travel and passwords do
  not; an imported project's upstream refuses with "enter it again" (fails closed) rather
  than connecting without it.
- **IPC:** `upstream_settings` and `upstream_proxy_save` return `UpstreamProxy`, which has
  `has_credentials` and no user name or password. The password reaches the engine only in
  `upstream_proxy_save`'s argument.
- **Logs:** `UpstreamCredentialChange`'s `Debug` prints `Set { .. }`; the one new
  `info!` logs project, proxy id and kind; `ProxyCredentials` prints nothing. A keyring
  failure is reported with the keyring's reason, never the secret.
- **History and exports:** an exchange records only the upstream's name (at most 64
  characters).

### Scope, fallback and the commands

- Routes are built only by `Routes::from_settings`, from stored settings, and
  `check-boundaries.py` allows that call only in `aegis-net` and the engine's
  `upstream.rs`; `scripts/test-guards.sh` shows the check failing on a planted call.
  Route fields are private to `aegis-net`. Scope is decided before a route is picked, as
  in the engine part above.
- Settings that cannot be read give `PolicyUnavailable` and nothing is sent; an
  unreadable or locked keyring gives an upstream that refuses (retried after 60 s);
  every settings change drops the cached routes.
- `upstream_settings`, `upstream_proxy_save`, `upstream_proxy_delete` and
  `upstream_rules_set` are registered in `build.rs` and allowed in the main window's
  capability only, like every other command.

### L-1 to L-4

All fixed: the ADR's Consequences and the settings screen say target names are still
looked up from this machine; SOCKS 0x01 reads "a general failure", 0xFF after a password
offer reads "accepts neither no password nor a user name and password", an unoffered
method 0x02 is "asks for a user name and password", 0x05 is its own "the target refused
its connection", and the ADR lists the same mapping; routes are built only as above;
the bindings drift check covers the new types.

### Per-host rate for every tool send (`ffd5c1d`)

- `Egress::open` keeps the browser path unthrottled; `open_paced(…, Pacing::Tool, …)` is
  used by Repeater's send path, which Intruder, the scanner, Sequencer, Crawl, macros,
  access checks and approved Aelo sends go through, and by WebSocket replay; requests made
  with `Egress::send` already waited for the same limiter. The only remaining
  callers of `open` are the proxy's own connection handlers (`h1.rs`, `conn.rs`).
- **Scope change while waiting:** the wait is a `select!` between the limiter and the
  scope's revocation signal; on a change the loop reads the scope again and admits the
  destination again before waiting again, and nothing is reserved by a wait that was
  dropped (a slot is taken only when the wait returns). Covered by
  `a_tool_open_waiting_for_its_turn_is_decided_again_after_a_scope_change`.
- **Deadlock:** the limiter's mutex is taken and released before every sleep, never
  held across an await; the stream slot is taken after the wait, so a slow host holds
  none; the whole open, wait included, is under the project's timeout.
- **Bypass:** a tool cannot choose browser pacing (the pacing is fixed at each call
  site); the rate is bounded to 0.1 to 100 per second by the schema, so the limiter's
  `1 / rate` never divides by zero. Traffic that reaches the proxy listener from outside
  Aegis is browser traffic by definition, which ties to the ADR-0043 finding M-2 (a
  hosted agent on the host's loopback).

Tests: `cargo test --no-fail-fast --workspace --exclude aegis-desktop` at `74fea1f`: 663
passed, 0 failed; at `ffd5c1d`: 666 passed, 0 failed. `check-boundaries.py` and
`scripts/test-guards.sh` pass at `74fea1f`. The desktop crate (GTK) and the UI tests were
not run here.
