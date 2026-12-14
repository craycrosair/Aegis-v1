# ADR-0011: Close open tunnels when scope would include the host

Decision: D4 (WP-3 owner decisions, docs/WP3_DESIGN.md section 10)

Status: **Proposed — awaiting owner decision**

## Context and problem

Under SEC-1 (remediated, awaiting owner acceptance), a scope change withdraws authorisation for in-scope requests. An out-of-scope tunnel uses `AuthorizedTarget::passthrough` and holds no scope lease because no include rule matched when it opened. However, a subsequent scope change can move that tunnel's host into scope. Leaving an already-open tunnel running would preserve an unrecorded and uninspected channel to a target that is now in scope.

## Decision question

Should the proxy close an open tunnel when a scope change would now include its host, or should tunnels simply run on?

## Recommended option

Yes, as recommended in `docs/WP3_DESIGN.md` sections 4.2 and 10 (D4): the tunnel keeps no lease, and on every scope revision the proxy closes open tunnels whose host the new scope would now include.

## Alternatives considered

Letting already-open out-of-scope tunnels simply run on across scope revisions without closing them (`docs/WP3_DESIGN.md` section 4.2).

## Rationale and trade-offs

Closing newly in-scope tunnels avoids leaving a long-lived, unrecorded, uninspected channel open to an in-scope target. The trade-off is that it costs the operator one reconnect; when the browser reconnects, the host is intercepted and recorded according to the new policy.

## Security implications and failure behaviour

- Out-of-scope tunnels hold no lease; on each scope revision, the proxy closes tunnels whose host the new scope would now include.
- Closing a project, a scope change that revokes a lease, or stopping the proxy cancels tasks through one token tree so dropped tasks close their sockets.
- In-scope traffic follows the proposed SEC-1 revocation behaviour via `Egress::open` and `GatedStream`.
- This ADR does not change what counts as in scope; that depends on the scope rules, including the SEC-2 public-suffix fix (G3).

## Architecture and crate-boundary consequences

- `aegis-proxy` owns connection lifecycle and tunnel cancellation, and must not depend on `aegis-store`.
- `aegis-proxy` cannot resolve names or dial; only `aegis-net` dials, with proposed in-scope proxy network access going through `Egress::open` returning a leased `GatedStream`.
- Passthrough (`AuthorizedTarget::passthrough` in `aegis-scope`, callable only from `aegis-proxy`) remains a separate path from intercepted traffic (`ScopedRequest`) and cannot produce a `ScopedRequest`.

## Dependencies and prerequisites

- Gate G1 (owner accepts SEC-1) and decision D2 — OPEN and blockers.
- Gate G2 (authorise and build the async `Policy::current` change) and decision D1 — OPEN and blockers.
- Gate G3 (SEC-2 fixed before WP-3), Gate G4 (prototypes P1, P2, P3), and Gate G5 (SEC-4 re-confirmation).
- Related open decisions: D3 (passthrough private-address rules), D5 (out-of-scope TLS interception default), and D9 (proxy listener Clippy exception).

## Conditions before implementation

Implementation is not authorised. Gates G1, G2, G3, G4, and G5 must be passed in order, and owner decisions D1 through D9 (including D4) must be resolved before WP-3 implementation begins.

## References

- [WP3_DESIGN](../WP3_DESIGN.md) (sections 1, 3, 4, 4.1, 4.2, 4.3, 5, 10)
- [ARCHITECTURE](../ARCHITECTURE.md) (sections 2, 3, 3.1)
- [SEC-1](../security/SEC-1.md)
- [KNOWN_GAPS](../security/KNOWN_GAPS.md)
- [ADR-0003](0003-scope-and-egress-chokepoint.md)
