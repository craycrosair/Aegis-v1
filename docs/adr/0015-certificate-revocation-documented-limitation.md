# ADR-0015: Keep certificate revocation (SEC-5) as a documented limitation through WP-3

Decision: D8 (WP-3 owner decisions, docs/WP3_DESIGN.md section 10)

Status: **Proposed — awaiting owner decision**

## Context and problem

Upstream TLS verification in `aegis-net` uses the system trust store and fails requests with bad upstream certificates. However, certificate revocation checking (SEC-5) is not currently implemented. Because WP-3 is "the TLS work" where SEC-5 is due, the project must either implement OCSP/CRL revocation checks now or keep SEC-5 as a documented limitation through WP-3.

## Decision question

Should SEC-5 (upstream certificate revocation checking) be kept as a documented limitation through WP-3, with UI text?

## Recommended option

Yes, with UI text, as recommended in `docs/WP3_DESIGN.md` sections 7 and 10 (D8): document the limitation in the UI (not hidden) and decide OCSP/CRL later using data from prototype P2.

## Alternatives considered

Implementing OCSP/CRL revocation checking in WP-3 rather than deferring it until data from prototype P2 is available (`docs/WP3_DESIGN.md` section 7).

## Rationale and trade-offs

The source defers the OCSP/CRL decision until there is data from prototype P2 and does not say which data. Showing explicit UI text prevents the missing check from being hidden from the operator. The trade-off is that during WP-3, an upstream server presenting a revoked certificate that otherwise chains to a trusted root will not be rejected for revocation.

## Security implications and failure behaviour

- Upstream TLS verification (S-10) remains enabled through `aegis-net` using the system trust store; invalid upstream certificates fail the request with a 502-style error and text reason.
- No global "ignore errors" option exists, and per-origin pinned exceptions remain unbuilt.
- Certificate revocation (SEC-5) is not checked; the UI must visibly disclose this limitation.
- Scope changes still follow the proposed revocation behaviour for leases (SEC-1) and proposed tunnel closing (D4).

## Architecture and crate-boundary consequences

- Upstream TLS verification stays inside `aegis-net` (including the proposed `Egress::open` leased `GatedStream`).
- `aegis-proxy` cannot resolve names or dial, must not depend on `aegis-store`, and keeps `AuthorizedTarget::passthrough` (from `aegis-scope`) separate from `ScopedRequest`.
- `aegis-ca` manages only the local CA and per-host leaves, with no CA private-key export command in WP-3 (public certificate only).

## Dependencies and prerequisites

- Gate G1 (owner accepts SEC-1) and decision D2 — OPEN and blockers.
- Gate G2 (authorise and build the async `Policy::current` change) and decision D1 — OPEN and blockers.
- Gate G3 (SEC-2 fixed) and Gate G5 (SEC-4 re-confirmation).
- Gate G4, specifically prototype P2 (MITM TLS design and performance data named by the source as the data for the later OCSP/CRL decision; the source does not say what P2 would measure for it).
- Related open decisions: D5 (out-of-scope TLS interception default) and D6 (CA and leaf validity).

## Conditions before implementation

Implementation is not authorised. Gates G1, G2, G3, G4 (including P2), and G5 must be passed in order, and owner decisions D1 through D9 (including D8) must be resolved before WP-3 TLS work and UI text are implemented.

## References

- [WP3_DESIGN](../WP3_DESIGN.md) (sections 1, 3, 4.3, 7, 9, 10, 12)
- [ARCHITECTURE](../ARCHITECTURE.md) (sections 2, 3.1, 4)
- [SEC-1](../security/SEC-1.md)
- [KNOWN_GAPS](../security/KNOWN_GAPS.md)
- [ADR-0003](0003-scope-and-egress-chokepoint.md)
- [ADR-0007](0007-secrets-and-ca.md)
