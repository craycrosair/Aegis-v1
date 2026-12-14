# ADR-0013: CA and leaf certificate validity

Decision: D6 (WP-3 owner decisions, docs/WP3_DESIGN.md section 10)

Status: **Proposed — awaiting owner decision**

## Context and problem

HTTPS interception in the proposed `aegis-ca` crate requires generating one CA per installation (on first use of HTTPS interception, not at install) and issuing per-host leaf certificates on demand. Both the root CA and the on-demand leaf certificates require default validity periods. All proposed validity periods, latency targets, and browser compatibility behaviour are untested.

## Decision question

Should the CA validity be 1 year (proposed) and leaf certificate validity be 24 h (proposed)?

## Recommended option

Yes, as recommended in `docs/WP3_DESIGN.md` sections 7 and 10 (D6): a proposed CA validity of 1 year (short by default, visible in the UI) and a proposed leaf certificate validity of 24 h.

## Alternatives considered

None stated in the source.

## Rationale and trade-offs

The source says the CA validity is "short by default" and visible in the UI, and that leaves are "short-lived" and cached in memory only. It gives no further reasoning for the specific values, and this ADR adds none. `nameConstraints` are not used because the operator may test any host. Known consequence from the source: rotating the CA means every browser trust installation must be replaced. Leaf issuance on demand is part of prototype P2, whose browser interoperability and Q-01 latency (15 ms p95) are unmeasured.

## Security implications and failure behaviour

- Each leaf carries only the CONNECT host as a SAN (IP literals as IP SANs), with no wildcard leaves, and is cached in memory only and zeroised on drop.
- The CA private key is stored in Secret Service first, or encrypted under an operator passphrase if unavailable or locked, never plaintext on disk; a locked keyring blocks interception and reports why while plain HTTP and tunnelling keep working.
- There is no CA private-key export command in WP-3: export is public certificate only (PEM and DER), and Aegis does not install trust itself.
- CA rotation creates a new CA and deletes the old key; CA deletion removes the key from the keyring or encrypted file and wipes memory copies.
- Proposed validity limits (1 year, 24 h) and P2 browser behaviour are untested.

## Architecture and crate-boundary consequences

- `aegis-ca` owns CA lifecycle, leaf issuance, and key storage, depending only on `aegis-model`.
- `aegis-proxy` depends on `aegis-ca` (plus `model`, `scope`, `net`, `http`), must not depend on `aegis-store`, and cannot resolve names or dial (only `aegis-net` dials via the proposed `Egress::open` leased `GatedStream`).
- `aegis-core` exposes `ca_*` use cases as the only façade for the UI; `aegis-mcp` has no dependency path to `aegis-ca` or `aegis-proxy`.
- `check-boundaries.py` must allowlist `aegis-ca` and new dependencies (`rcgen`, server-side `tokio-rustls`, `keyring` or `secret-service`), with injection tests.

## Dependencies and prerequisites

- Gate G1 (owner accepts SEC-1) and decision D2 — OPEN and blockers.
- Gate G2 (authorise and build the async `Policy::current` change) and decision D1 — OPEN and blockers.
- Gate G3 (SEC-2 fixed) and Gate G5 (SEC-4 re-confirmation).
- Gate G4, specifically prototype P2 (MITM with rustls and `rcgen`) and prototype P3 (keyring storage and passphrase fallback crate selection).
- Related open decisions: D5 (out-of-scope TLS interception default) and D8 (SEC-5 revocation limitation).

## Conditions before implementation

Implementation is not authorised. Gates G1, G2, G3, G4 (including P2 and P3), and G5 must be passed in order, and owner decisions D1 through D9 (including D6) must be resolved before `aegis-ca` is built.

## References

- [WP3_DESIGN](../WP3_DESIGN.md) (sections 1, 3, 7, 9, 10, 11, 12)
- [ARCHITECTURE](../ARCHITECTURE.md) (sections 2, 3.1, 4)
- [SEC-1](../security/SEC-1.md)
- [KNOWN_GAPS](../security/KNOWN_GAPS.md)
- [ADR-0007](0007-secrets-and-ca.md)
