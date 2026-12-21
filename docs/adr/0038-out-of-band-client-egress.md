# ADR-0038: Out-of-band client polling and its egress path

Status: **Accepted** (15 December 2026). The owner asked for ADR-0038 to be resolved "using
technical evidence" when the Burp replacement research became the baseline. The decision and
its evidence are in **Decision** below. It was proposed on 14 December 2026 and left open then
because it touches S-01, the SEC-1 invariant.

## Context

ADR-0037 ships `aegis-oob`, a standalone Collaborator-style callback server, as a separate
binary that the app never links or starts. Its point 5 anticipates a **client** side: when a
project holds a callback configuration, "the active scanner plants `<token>.<domain>` hosts
and the engine polls the configured server to correlate hits." Building that client is what
remains for out-of-band detection to be a feature of the app, not just a tool in the package.

The client has two halves:

1. **Injection** — the active scanner inserts `<token>.<domain>` payloads into requests sent
   to the in-scope target. This half needs no new decision: those requests go to the target
   over the existing scope-gated egress (`aegis-net::Egress::send`), exactly like every other
   active-scan probe.
2. **Polling** — the engine reads the callback server's loopback poll API to learn which
   tokens were hit, then correlates each hit back to the request that planted it, raising a
   finding. This half is the problem this ADR exists to decide.

The poll is an **outbound** read to the operator's callback host (loopback by default, or a
tunnel the operator provides). Two project invariants bear on it directly:

- **ADR-0003 / the socket-ban lints:** only `aegis-net` opens an outbound connection or
  resolves a name. Every other crate is denied `TcpStream::connect` and friends; the few
  files that bind or dial carry a crate-local `allow` and an ADR reference (the proxy
  listener, and `aegis-oob`'s own listeners).
- **S-01, the SEC-1 invariant:** "only currently authorised in-scope targets receive
  traffic." Every egress path in `aegis-net` calls `scope.admit(destination)?`; there is no
  exemption for a non-target destination, by design. SEC-1 was accepted by the owner on
  14 December 2026 only after an independent review that this invariant held.

The callback host is **not** an in-scope target. It is operator infrastructure. So the poll
cannot use the target egress unchanged — `scope.admit` would (correctly) refuse it — and it
cannot open its own socket in app code without relaxing the socket ban somewhere.

## Options

### A. A non-scope-gated infrastructure destination in `aegis-net`

Add a path in `aegis-net` that connects to one operator-configured OOB poll endpoint without
calling `scope.admit`. Egress stays centralised in the one crate that is allowed to open
sockets, which is the property ADR-0003 protects.

The cost is the serious one: it introduces the first egress path that is **not** gated by
scope. S-01 today reads "only authorised in-scope targets receive traffic." This option makes
it "…in-scope targets, and one operator-configured OOB endpoint." That is a direct narrowing
of the invariant SEC-1 established, so it needs the owner's decision and an independent review
at the SEC-1 bar — including that the OOB endpoint cannot be steered to a target or a third
party by a crafted configuration or a redirect, and that revoking scope or closing the project
stops the poll.

### B. A new socket-ban exemption in app code

Let `aegis-core` (or a small new crate) open the poll connection under a crate-local `allow`,
the way `aegis-oob`'s server does. This keeps the scope gate untouched, but it creates a
second place in the running app that opens outbound sockets, which is exactly the
centralisation ADR-0003 exists to prevent. It trades the S-01 question for an ADR-0003 one; it
is not obviously cheaper and spreads the audit surface.

### C. Link `aegis-oob` into the app for its client half

Call an `aegis_oob::poll(...)` from `aegis-core`, so all OOB networking lives in the crate
that already owns it. This reads cleanly until it meets ADR-0037 point 1: `aegis-oob` "is not
linked into the app." The crate also binds public DNS/HTTP/HTTPS listeners; linking it into
the desktop process to reuse one client function pulls that surface in with it. Taking this
option means amending ADR-0037, not just extending it.

## Decision

**Option A, realised through the egress path that already exists for operator services.**

### Evidence

1. `aegis-net` already has a non-target path: `Egress::service_call`
   (`crates/aegis-net/src/service.rs`), accepted in ADR-0036 for Kiro's model endpoints. It
   dials only through `dial.rs` (`connect_service`), re-checks the connected peer against the
   checked addresses, refuses unspecified, multicast, reserved and link-local addresses,
   refuses Aegis's own listeners, allows plain `http` only to loopback and private addresses,
   sends exactly one request per connection with `Connection: close`, follows no redirect,
   records no history and caps the response size.
2. The `aegis-oob` poll API (`crates/aegis-oob/src/server.rs`, `poll_reply`) is one
   `GET /interactions?after=<id>` with the shared secret in `x-aegis-secret`, answering JSON.
   That is exactly the shape `service_call` already supports.
3. So option A needs **no new socket site and no new egress code**. ADR-0003's
   centralisation is untouched, and option B's second socket site and option C's
   amendment of ADR-0037 are both avoided.
4. S-01 is about **target** traffic: "only currently authorised in-scope targets receive
   traffic". The poll is not target traffic. The injection half (tokens inside probes)
   still goes only to in-scope targets through `Egress::send` and `scope.admit`.

### Rules the client must keep (each has a test)

1. The poll endpoint comes from the project's OOB settings only, set by the operator in
   the window. Off by default. Nothing a target, a model, an import or an extension says can
   set or change it.
2. The poll uses `Egress::service_call` with `ServiceMethod::Get`, a 5 s deadline and a
   256 KiB response cap. No other method, no body.
3. The poll endpoint's host must **not** be admitted by the project's scope. A configuration
   that would send the OOB secret to a target is refused when it is saved and again before
   each poll.
4. The payload domain is a DNS name the operator controls; it must not be a public suffix and
   must not be admitted by the project's scope (so a planted hostname cannot itself be a
   target).
5. Polling runs only while the project is open and OOB is enabled; closing the project,
   disabling OOB or editing the settings cancels it.
6. Every planted token is stored in the project (`oob_payloads`) with the exchange and probe
   that carried it; every interaction pulled is stored (`oob_interactions`) before it is
   correlated, so interactions survive a restart (research R-10).
7. The OOB secret is kept in the OS keyring with the other secrets (ADR-0007), never in the
   project database or a report.

### Review

The change is reviewed by a second reviewer (a separate review pass that did not write it)
before it ships in a release, at the SEC-1 bar: that the endpoint cannot be steered to a
target or a third party, that scope revocation and project close stop the poll, and that the
secret never reaches a target. The review record goes in `docs/evidence/` beside the build.

## Amendment, 20 December 2026: after the independent review

The independent review (`docs/evidence/reviews/ADR-0038-collaborator-review.md`, on commit
`30d835b`) found four Medium and five Low issues and judged the client not releasable. The
rules above are tightened as follows; each change has a regression test named in the
acceptance tracker.

- **Rule 3 is about what the poll can reach, not how the scope is written** (review F-1).
  The poll address must be on this machine: `localhost`, `127.0.0.0/8` or `::1`. An IP
  literal elsewhere is refused when saved; a name is allowed but every address it resolves
  to must be loopback, checked by `service_call` on the very addresses it then dials (the new
  `ServiceCall::refuse` hook), so a rebinding answer cannot slip between check and connect. A
  remote `aegis-oob` is reached through an SSH tunnel to its loopback poll port, which also
  keeps the secret off any network in clear. The host must not be named by **any** include
  rule, whatever scheme, port or path that rule is limited to (`Scope::names_host`), and no
  dialled address may fall in an include rule's address or range
  (`Scope::included_addresses`, IPv4-mapped and carried IPv4 included). Excludes do not make
  the host safe here.
- **Rule 4 likewise ignores scheme, port and path** (review F-6): the payload domain is
  refused when it, or any name below it, is named by an include rule (`Scope::names_below`).
- **Rule 2 gains paging** (review F-2). The poll asks
  `GET /interactions?after=<id>&limit=200` and the server answers one page
  `{instance, oldest, more, interactions}` that it keeps under 192 KiB (each callback's
  detail cut at 16 KiB), so the 256 KiB cap is never what stops polling. The client reads up
  to ten pages a poll and leaves the rest for the next.
- **Rule 6 gains loss reporting and a per-server position** (review F-3). The server sends a
  random `instance` id per start and the lowest id it still holds. The client keeps a cursor
  per poll address and instance (`oob_cursor`): a new instance says the server started again
  and reads it from the start; a gap between the cursor and `oldest` says how many callbacks
  were dropped unread. Both reach the operator as poll warnings.
- **Rule 6 keeps only this project's callbacks** (review F-4). A callback is stored only when
  its token is a payload this project handed out; the rest are counted (`ignored`) and not
  kept, so one server shared by several projects does not copy one project's callbacks into
  another. A project keeps at most 100 000 callbacks and says so when full (review F-9).
- **Rule 7 is completed** (review F-7): the secret is visible ASCII of 1 to 512 bytes; an
  empty secret removes it from the keyring ("Forget secret"); deleting the project removes it
  too; a locked or missing keyring is reported on the settings screen. The server takes the
  secret only from the `x-aegis-secret` header and compares it in constant time (review
  F-10).
- **Display** (review F-8): callback text and WebSocket message text show control, bidi and
  zero-width characters as visible `\u{…}` escapes.

Residual, recorded in `docs/security/KNOWN_GAPS.md`: a poll already in flight (at most 5 s)
is not cancelled when the scope changes; it was checked against the scope read just before
it was sent. The secret is copied into the request header as an ordinary string, so it is not
zeroed from memory after the call.

The client stays not-for-release until a fresh independent review of these fixes is
recorded.

## Second amendment, 20 December 2026: after the re-review

The re-review (`docs/evidence/reviews/ADR-0038-collaborator-rereview.md`, on `18588d2`) found
one Medium (RR-1) and five Low items. The owner's coordinator asked for all of them to be
fixed rather than recorded as gaps.

- **Pages are measured as sent** (RR-1). `aegis-oob` counts each callback as its serialised
  JSON (control characters are six bytes there, quotes two), so a page is under 192 KiB of
  callbacks and the whole answer stays under the client's 256 KiB whatever the callbacks
  hold. Tested against the real listeners with escape-heavy request heads.
- **The secret never crosses the connection** (RR-2). Polling is a challenge-response,
  replacing the `x-aegis-secret` header: the client sends a fresh 128-bit nonce to
  `/challenge`; the server answers with its own single-use nonce (30 s) and
  `HMAC-SHA256(secret, "aegis-oob/1 server" ‖ client ‖ server)`; the client sends nothing
  more unless that proof is right; the page request carries `x-aegis-auth: <server nonce>
  <HMAC over both nonces and the exact request target>`; and the server signs each page
  (`HMAC(secret, "aegis-oob/1 page" ‖ server nonce ‖ body)`, first line of the answer), which
  the client checks before reading it. A program on the poll port that is not the callback
  server, such as an in-scope lab application, receives one nonce request and nothing
  else, and cannot forge callbacks.
- **Dial-time loopback refusal is tested** (RR-3) with a resolver that answers off this
  machine.
- **Findings do not overstate DNS-only evidence** (RR-4). The command-injection payload
  never writes its host literally (`$(nslookup <half>$(echo <half>).<domain>)`): only a
  shell makes the name, so its lookup stays Firm. A DNS lookup alone for the SSRF payload,
  whose host a filter or log pipeline can resolve, is Tentative; an HTTP(S) request to it is
  Certain. A finding keeps the strongest severity and confidence seen, as `scan_upsert`
  always documented.
- **Hidden characters are escaped in findings** (RR-5): the engine stores callback text in
  a finding's evidence and detail with control, bidi, zero-width, separator, annotation
  and tag characters as `\u{…}`, and every screen that shows callback text does the same.
- **A full project is actionable** (RR-6): Collaborator has Clear callbacks, and the poll
  position does not move past a callback that was not kept, so none is skipped.
- **Notes** (RR-7): drops before a project's first poll are reported; the cap is counted
  once per page in one transaction.

## Third amendment, 20 December 2026: after the reviewer's check

The reviewer's check of the re-review fixes (`docs/evidence/reviews/ADR-0038-collaborator-check.md`)
cleared the client and the scanner's payloads for release. Its follow-ups:

- The MACs use the RustCrypto `hmac` crate (0.13, with `sha2` 0.11), whose
  `verify_slice` compares in constant time; the hand-written copies are gone. RFC 4231
  vectors stay as tests on both sides.
- Tests now fail if either client check is removed: a server with another secret gets one
  nonce request and nothing else, and a page signed with another key is not read.
- The secret is at least 32 characters in Aegis and in `aegis-oob`. Started without one,
  `aegis-oob` makes a 64-character secret and prints it once on standard output; it is not
  logged and nothing keeps it.
- A callback and the finding it raises are written in one transaction, so a finding cannot
  be lost; a callback whose probe exchange was deleted is still kept, with no finding.
- The first poll reports dropped callbacks only when one of them could have been this
  project's, that is when the oldest callback the server still holds is newer than the
  project's first payload.
- The relay case (C-3) is recorded in KNOWN_GAPS.

## Fourth amendment, 21 December 2026: port-aware poll address (0.12.0, F-05)

The owner's 0.11.0 test on Kali had a lab on `127.0.0.1:8000` in scope and `aegis-oob`'s poll
API on another port of `127.0.0.1`. The first amendment's rule 3 refused it: a host named by
**any** include rule, whatever port that rule is limited to, could not be polled, so only
`[::1]` worked. The window also took only `http://…` while `aegis-oob` takes `host:port`, and said
so only after a failed save.

Rule 3 now reads: **no include rule may cover the poll's host on the poll's port.** A rule with
no port covers every port; a rule's scheme and path limits still do not matter. The same holds
on every address the poll name resolves to (`Scope::names_host_on_port`,
`Scope::included_addresses_on_port`, checked by `ServiceCall::refuse` on the dialled addresses,
IPv4-mapped and carried IPv4 included). A rule for another port of the same host no longer
blocks the poll.

Why this keeps the guarantee the reviews asked for: since the second amendment the secret
never crosses the connection. What can reach another port of an in-scope host is one
`/challenge` request with a fresh client nonce; nothing more is sent unless the answer proves
the secret, and every page is signed. That is the case the second amendment already accepted
for "a program on the poll port that is not the callback server". The first amendment's other
parts stay: loopback only (literal checked when saved, names on the dialled addresses),
excludes do not make a host safe, rule 4 (the payload domain) stays port-blind.

The poll address is taken as `host:port`, `[::1]:port` (a bare address means plain HTTP, which
the poll API speaks), or an `http://` or `https://` URL, and kept as one canonical URL. The
window checks it as it is typed, by the same rules as the engine (`checkPollAddress`), and
`aegis-oob --poll-addr` takes the same forms and prints the address to paste on start.

Tests: `aegis-scope` `poll_checks_are_port_aware_and_agree_across_address_forms` and the
property `prop_poll_check_covers_everything_the_scope_admits` (anything the scope admits on a
host and port is named by the poll check); `aegis-core` live
`a_poll_host_covered_on_its_port_is_refused_whatever_scheme_or_path` (review R1, amended) and
`a_lab_on_loopback_and_aegis_oob_on_another_loopback_port_work_together`; the unchanged review
regressions R2, R3 and RR-2 to RR-6 pass.

The independent check (`docs/evidence/reviews/ADR-0038-collaborator-port-check.md`) passed
with two Low residuals, both fixed in the fifth amendment.

## Fifth amendment, 21 December 2026: the check's residuals

- **Every loopback address and `localhost` are one host (check P-1).** A lab that listens on
  loopback usually answers on every loopback address, so for a poll address on this machine an
  include rule that names any loopback address or range (`127.0.0.0/8`, `::1`, IPv4-mapped
  loopback) or `localhost` (or a name below it) on the poll's port refuses the poll, whichever
  loopback address or name the poll is written with (`Scope::names_loopback_on_port`). With
  `127.0.0.1:8000` in scope, `127.0.0.2:8000`, `[::1]:8000` and `localhost:8000` are refused;
  any loopback address on another port is allowed. The dial-time check refuses every loopback
  address on such a port too. A lab named only by a name that resolves to loopback
  (`juice.test:8000`) is not known to be on loopback from the scope alone; that case stays as
  the check describes, one nonce request at most.
- **The poll name is checked at Save (check P-2).** Saving resolves the poll address once
  through `Egress::service_check`, which applies every check a poll applies before it connects
  (the endpoint rules and the refusals above) without connecting, so a name that every poll
  would refuse is refused at Save with the same reason. Each poll still checks again on the
  addresses it dials, so a rebinding answer after Save is refused there.

Tests: `aegis-scope`
`every_loopback_address_and_localhost_count_as_one_host_on_a_covered_port`; `aegis-core` live
`a_lab_on_loopback_and_aegis_oob_on_another_loopback_port_work_together` (P-1 and P-2 forms),
`a_poll_name_resolving_off_this_machine_is_refused_before_it_is_dialled` (refused at Save, and a
rebinding answer refused at the poll).

With these fixed, the client is releasable again (the coordinator's decision of
21 December 2026 on the check).

## History

On 14 December 2026 the overnight build left this ADR Proposed, because a change to the
invariant the owner had just accepted should not be made unattended. On 15 December 2026 the
owner asked for it to be resolved on technical evidence; the evidence above shows that the
accepted ADR-0036 path already carries the only network behaviour option A needs.
