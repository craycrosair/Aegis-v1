# ADR-0016: One named Clippy listener exception for aegis-proxy

Decision: D9 (WP-3 owner decisions, docs/WP3_DESIGN.md section 10)

Status: **Proposed — awaiting owner decision**

## Context and problem

Workspace Clippy rules currently ban outbound sockets, TCP listeners, name resolution, and process spawning, allowing them only in `aegis-net/src/dial.rs` (and named test files: `docs/ARCHITECTURE.md` section 2 says two, while `BAN_LIFTED` in `scripts/check-boundaries.py` lists three test or support files besides `dial.rs`). The proposed `aegis-proxy` crate must bind a local listener to accept browser connections while remaining prohibited from dialing outbound sockets or resolving names.

## Decision question

Should Clippy allow one new named, CI-checked exception solely for the listener file in `aegis-proxy`?

## Recommended option

Yes, as recommended in `docs/WP3_DESIGN.md` sections 3 and 10 (D9): add one named exception for the listener file in `aegis-proxy`, checked in CI by `check-boundaries.py`.

## Alternatives considered

None stated in the source.

## Rationale and trade-offs

Scoping the exception to a single named listener file in `aegis-proxy` lets the proxy accept browser traffic while preserving the Clippy ban across all other crates and files. Pairing the exception with `check-boundaries.py` and a negative script proving CI fails when a violation is injected (as AC-09 does) limits drift. The trade-off is adding one more named exception outside `aegis-net` that CI must verify.

## Security implications and failure behaviour

- `aegis-proxy` remains barred from calling `TcpStream::connect` or resolving names; only `aegis-net` dials.
- The proxy listener exposes no control API: origin-form requests (`GET /...`) to the proxy port are refused (421 or close) and never served with content (SR-26).
- Every listener address (with wildcard binds expanded to interface addresses) is passed to `Egress::new` as `own_listeners` so CONNECT targets resolving to Aegis's own listener are refused after resolution (SR-08).
- Under a non-loopback bind (SR-25), proposed decision D3 treats every client as non-loopback and refuses passthrough private targets for all clients.

## Architecture and crate-boundary consequences

- `aegis-proxy` depends on `aegis-model`, `aegis-scope`, `aegis-net`, `aegis-http`, and `aegis-ca`, and must not depend on `aegis-store`.
- Outbound connections from `aegis-proxy` go through `aegis-net`, including the proposed `Egress::open` leased `GatedStream` for in-scope traffic.
- `AuthorizedTarget::passthrough` lives in `aegis-scope`, callable only from `aegis-proxy`, and cannot produce a `ScopedRequest`.
- `check-boundaries.py` gains allowlist entries for `aegis-http`, `aegis-ca`, `aegis-proxy`, and new third-party dependencies, plus the named listener exception and injection test.
- `aegis-mcp` keeps no dependency path to `aegis-proxy`.

## Dependencies and prerequisites

- Gate G1 (owner accepts SEC-1) and decision D2 — OPEN and blockers.
- Gate G2 (authorise and build the async `Policy::current` change) and decision D1 — OPEN and blockers.
- Gate G3 (SEC-2 fixed), Gate G4 (prototypes P1, P2, P3), and Gate G5 (SEC-4 re-confirmation).
- Related open decision D3 (non-loopback bind interaction with passthrough private addresses).

## Conditions before implementation

Implementation is not authorised. Gates G1, G2, G3, G4, and G5 must be passed in order, and owner decisions D1 through D9 (including D9) must be resolved before `aegis-proxy` or changes to `check-boundaries.py` are implemented.

## References

- [WP3_DESIGN](../WP3_DESIGN.md) (sections 1, 3, 4.1, 4.3, 5, 10)
- [ARCHITECTURE](../ARCHITECTURE.md) (sections 2, 3.1)
- [SEC-1](../security/SEC-1.md)
- [KNOWN_GAPS](../security/KNOWN_GAPS.md)
- [ADR-0003](0003-scope-and-egress-chokepoint.md)
