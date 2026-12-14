# ADR-0012: Out-of-scope TLS is not intercepted by default

Decision: D5 (WP-3 owner decisions, docs/WP3_DESIGN.md section 10)

Status: **Proposed — awaiting owner decision**

## Context and problem

The proposed WP-3 proxy forwards both in-scope and out-of-scope browser traffic. Out-of-scope traffic is tunnelled as opaque bytes without TLS interception or recording by default. `docs/WP3_DESIGN.md` also proposes a per-project operator option ("record out-of-scope too") that widens recording and TLS interception per project.

## Decision question

Should out-of-scope TLS never be intercepted unless the per-project option is switched on (default off)?

## Recommended option

Yes, default off, as recommended in `docs/WP3_DESIGN.md` sections 4 and 10 (D5): out-of-scope TLS is never intercepted unless the per-project "record out-of-scope too" option is switched on.

## Alternatives considered

- Never intercepting or recording out-of-scope `AuthorizedTarget::passthrough` connections at all, with no per-project option (the wording in `docs/ARCHITECTURE.md` sections 2 and 3.1; see Source conflict).

No other alternative is stated in the source.

## Rationale and trade-offs

Keeping out-of-scope TLS unintercepted by default ensures ordinary browsing outside the project scope passes through as opaque bytes without MITM or storage. Providing an opt-in per-project setting lets the operator widen TLS interception and recording when needed without altering which authorisation constructor is used.

## Security implications and failure behaviour

- By default, out-of-scope CONNECT traffic uses `AuthorizedTarget::passthrough` to copy opaque bytes without TLS interception or recording.
- Enabling "record out-of-scope too" widens TLS interception and recording per project, but does not change which constructor is used (`AuthorizedTarget::passthrough` cannot produce a `ScopedRequest`).
- When TLS interception is active, upstream TLS verification stays enabled via the system trust store in `aegis-net` (bad upstream certificates fail with a 502-style error), and CA private keys are never stored in plaintext on disk.
- Recorded traffic writes cookies and tokens to disk, which requires Gate G5 (SEC-4 re-confirmation).
- Scope changes follow the proposed revocation behaviour for leased connections (SEC-1) and proposed tunnel closing on newly included hosts (D4).

## Architecture and crate-boundary consequences

- In-scope traffic (`ScopedRequest` then `AuthorizedTarget`) and out-of-scope traffic (`AuthorizedTarget::passthrough`) remain separate paths in `aegis-proxy`.
- `AuthorizedTarget::passthrough` lives in `aegis-scope`, callable only from `aegis-proxy`.
- `aegis-proxy` cannot resolve names or dial (only `aegis-net` dials, via the proposed `Egress::open` leased `GatedStream`) and must not depend on `aegis-store`.
- Leaf certificates for intercepted connections come from `aegis-ca`; there is no CA private-key export command in WP-3 (public certificate only).

## Dependencies and prerequisites

- Gate G1 (owner accepts SEC-1) and decision D2 — OPEN and blockers.
- Gate G2 (authorise and build the async `Policy::current` change) and decision D1 — OPEN and blockers.
- Gate G3 (SEC-2 fixed before WP-3), Gate G4 (prototypes P1, P2, P3), and Gate G5 (SEC-4 re-confirmation).
- Related open decisions: D3 (passthrough rules), D4 (tunnel closing), D6 (CA and leaf validity), D7 (body storage cap), and D9 (proxy listener exception).

## Conditions before implementation

Implementation is not authorised. Gates G1, G2, G3, G4, and G5 must be passed in order, and owner decisions D1 through D9 (including D5) must be resolved before WP-3 implementation begins.

## References

- [WP3_DESIGN](../WP3_DESIGN.md) (sections 1, 3, 4, 4.1, 4.2, 4.3, 5, 7, 8, 10)
- [ARCHITECTURE](../ARCHITECTURE.md) (sections 2, 3.1)
- [SEC-1](../security/SEC-1.md)
- [KNOWN_GAPS](../security/KNOWN_GAPS.md)
- [ADR-0003](0003-scope-and-egress-chokepoint.md)
- [ADR-0007](0007-secrets-and-ca.md)

## Source conflict

`docs/WP3_DESIGN.md` section 4 and section 10 (D5) state that an operator option ("record out-of-scope too", default off) widens recording and TLS interception per project while keeping the same constructor. `docs/ARCHITECTURE.md` section 2 and section 3.1 state that `AuthorizedTarget::passthrough` connections are "never intercepted or recorded" and out-of-scope CONNECT traffic is "not intercepted or recorded", with no mention of the option.

Related open point: the source does not say how a connection that uses `passthrough` becomes intercepted when the option is on, given that `passthrough` is a separate path from intercepted traffic. The owner or a later design revision needs to settle this before D5 is accepted. Neither source document was changed.
