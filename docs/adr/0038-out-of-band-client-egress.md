# ADR-0038: Out-of-band client polling and its egress path

Status: **Proposed** — awaiting the owner's decision. This ADR records a choice that the
build of 14 December 2026 did **not** make on the owner's behalf, because it widens the one
network invariant (S-01) that the SEC-1 blocker was about. The server side (ADR-0037) ships
complete and standalone; the client side described here is not built.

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

## Recommendation

Option A, gated on the owner's approval and an independent review at the SEC-1 bar. It keeps
egress centralised, which is the property hardest to recover once lost, and it localises the
new risk to a single reviewable change in `aegis-net` with an explicit, narrow admission rule
(one configured endpoint, never a target, never following a redirect off it). The injection
half and the correlation logic can be built and tested behind the off-by-default
configuration in the meantime; only the poll connection waits on this decision.

## Why this was not decided in the overnight build

The owner's standing instruction is to make product and design calls without asking. This is
neither: it is a change to a security invariant that the owner personally accepted after
independent review eleven days into the project, and the project's own gate is to stop for
"major architecture decisions … [and] security-testing authorization." Shipping a
non-scope-gated egress path unattended, on a schedule, with no second reviewer, would be the
one kind of change that gate is for. The honest state for the morning is: the OOB **server**
is a complete, tested, standalone tool in the package; the OOB **client** is one owner
decision away, and this ADR is that decision written up to be made quickly.
