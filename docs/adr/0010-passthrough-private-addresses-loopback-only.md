# ADR-0010: Passthrough private addresses for loopback clients and binds only

Decision: D3 (WP-3 owner decisions, docs/WP3_DESIGN.md section 10)

Status: **Proposed — awaiting owner decision**

## Context and problem

The proposed WP-3 proxy forwards the operator's browser traffic, including out-of-scope hosts. Out-of-scope traffic uses a separate passthrough path that resolves once and connects to the checked address. Loopback and private destination addresses could be reached by a local browser without Aegis, so passthrough allows them only when the client connected over loopback. If the proxy uses a non-loopback bind (SR-25), checking only the client address could still expose loopback or private targets on the proxy host's network.

## Decision question

Should passthrough private addresses be allowed only when the client is loopback and the proxy bind is loopback?

## Recommended option

Yes, as recommended in `docs/WP3_DESIGN.md` sections 4.1 and 10 (D3). Under this proposal, `AuthorizedTarget::passthrough` takes the client's peer address, and with a non-loopback bind (SR-25) every client counts as non-loopback so private targets are refused for all clients.

## Alternatives considered

Allowing private targets for a loopback client even when the proxy binds to a non-loopback address, rather than treating every client as non-loopback on a non-loopback bind (implied by the contrast in `docs/WP3_DESIGN.md` section 4.1).

## Rationale and trade-offs

A local browser could reach loopback and private addresses directly without Aegis, so permitting them when both the client and the bind are loopback preserves local browsing behaviour. Treating all clients as non-loopback on a non-loopback bind is the safer reading noted in `docs/WP3_DESIGN.md` section 4.1. The trade-off is that on a non-loopback bind, private targets are refused for every client, even one connecting from loopback.

## Security implications and failure behaviour

- Own listener addresses (with wildcard binds expanded to interface addresses), unspecified addresses, and link-local addresses are refused after resolution, not by string comparison. SR-08 covers the own-listener case; unspecified and link-local refusal comes from specification section 4 ("Proxy traffic and scope").
- Passthrough uses `AuthorizedTarget::passthrough` (reduced checks) and is a separate code path from intercepted traffic (`ScopedRequest` then `AuthorizedTarget`).
- `AuthorizedTarget::passthrough` cannot produce a `ScopedRequest`, so no passthrough connection can be mistaken for tool traffic and no tool path can reach it.
- Scope changes follow the proposed revocation behaviour: passthrough tunnels hold no lease, and closing tunnels whose host a new scope would include is governed by proposed D4.

## Architecture and crate-boundary consequences

- The proposed `AuthorizedTarget::passthrough` constructor lives in `aegis-scope` (pure, no I/O) next to `authorize_addresses` so address rules are fuzzed together.
- `AuthorizedTarget::passthrough` is proposed to be callable only from `aegis-proxy`, enforced by `check-boundaries.py` with an injection test.
- `aegis-proxy` cannot resolve names or dial; only `aegis-net` dials, with proposed proxy network access going through `Egress::open` returning a leased `GatedStream` for in-scope traffic and `own_listeners` passed to `Egress::new`.
- `aegis-proxy` must not depend on `aegis-store`.

## Dependencies and prerequisites

- Gate G1 (owner accepts SEC-1) and decision D2 — OPEN and blockers.
- Gate G2 (authorise and build the async `Policy::current` change) and decision D1 — OPEN and blockers.
- Gate G3 (SEC-2 public-suffix subdomain rules), Gate G4 (prototypes P1, P2, P3), and Gate G5 (SEC-4 re-confirmation).
- Related open decisions: D9 (Clippy listener exception for `aegis-proxy`), D4 (tunnel closing on scope change), and D5 (out-of-scope TLS interception default).

## Conditions before implementation

Implementation is not authorised. Gates G1, G2, G3, G4, and G5 must be passed in order, and owner decisions D1 through D9 (including D3) must be resolved before section 4 onwards of `docs/WP3_DESIGN.md` is built.

## References

- [WP3_DESIGN](../WP3_DESIGN.md) (sections 1, 3, 4, 4.1, 4.3, 5, 10)
- [ARCHITECTURE](../ARCHITECTURE.md) (sections 2, 3.1)
- [SEC-1](../security/SEC-1.md)
- [KNOWN_GAPS](../security/KNOWN_GAPS.md)
- [ADR-0003](0003-scope-and-egress-chokepoint.md)

## Source conflict

`docs/WP3_DESIGN.md` section 4.1 states both that `passthrough` "takes the client's peer address and refuses unless it is loopback" and that with a non-loopback bind every client counts as non-loopback so "private targets are refused for all of them" (matching section 10, D3). `docs/ARCHITECTURE.md` section 2 ("Proposed (WP-3)") states only that `passthrough` "takes the client's peer address and refuses unless that is loopback", omitting the non-loopback bind condition.
