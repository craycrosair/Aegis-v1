# ADR-0014: Per-project body storage cap

Decision: D7 (WP-3 owner decisions, docs/WP3_DESIGN.md section 10)

Status: **Proposed — awaiting owner decision**

## Context and problem

WP-3 introduces traffic capture, persisting exchanges and bodies to per-project storage (`exchange` and `body` tables, with bodies streamed to the blob store and hashed incrementally so large downloads are not held in memory). Compressed bodies are stored as received. Without a storage limit, captured bodies could grow without bound on disk. The proposed cap has not been tested.

## Decision question

Should the per-project body storage cap default to 2 GiB (proposed), adjustable in settings?

## Recommended option

Yes, adjustable in project settings with a proposed default of 2 GiB, as recommended in `docs/WP3_DESIGN.md` sections 8 and 10 (D7).

## Alternatives considered

None stated in the source.

## Rationale and trade-offs

Streaming and hashing bodies incrementally avoids holding large downloads in memory, and an adjustable per-project cap (proposed default 2 GiB) bounds disk consumption per project. Entering a visible "recording stopped: full" state makes storage exhaustion explicit rather than failing silently. The trade-off is that recording stops once the cap is reached until storage or the project cap setting is adjusted.

## Security implications and failure behaviour

- Attempt-first recording emits the attempt record before sending and updates it with the response, so a crash leaves an attempt without a response rather than a response without an attempt.
- Recording writes are batched, bounded, and never block the forwarding path; if the recorder falls behind, the proxy applies back-pressure instead of dropping silently; if the database refuses, interception stops and reports why.
- Reaching the proposed 2 GiB cap enters a visible "recording stopped: full" state.
- Because captured cookies and tokens land on disk (0600 files in 0700 directories, secure delete on project delete, no encryption at rest under SEC-4), Gate G5 requires re-confirming SEC-4.
- The proposed 2 GiB default cap is untested.

## Architecture and crate-boundary consequences

- `aegis-proxy` must not depend on `aegis-store`; it emits capture events through a trait that `aegis-core` implements, and `aegis-core` persists exchanges and deduplicated SHA-256 bodies in `aegis-store`.
- `aegis-proxy` cannot resolve names or dial (only `aegis-net` dials via the proposed `Egress::open` leased `GatedStream`).
- `AuthorizedTarget::passthrough` remains in `aegis-scope`, callable only from `aegis-proxy`, kept separate from intercepted traffic (`ScopedRequest`).
- Scope changes follow the proposed SEC-1 revocation behaviour and proposed D4 tunnel closing.

## Open points in the source

The source does not say whether the cap counts raw (compressed) bytes or deduplicated storage, or what the "recording stopped: full" wording is.

## Dependencies and prerequisites

- Gate G1 (owner accepts SEC-1) and decision D2 — OPEN and blockers.
- Gate G2 (authorise and build the async `Policy::current` change) and decision D1 — OPEN and blockers.
- Gate G3 (SEC-2 fixed) and Gate G4 (prototypes P1, P2, P3).
- Gate G5 (re-confirm SEC-4—no encryption at rest—because capture stores cookies and tokens on disk).
- Related open decisions: D5 (whether out-of-scope traffic is recorded when the per-project option is switched on).

## Conditions before implementation

Implementation is not authorised. Gates G1, G2, G3, G4, and G5 must be passed in order, and owner decisions D1 through D9 (including D7) must be resolved before WP-3 capture and persistence are implemented.

## References

- [WP3_DESIGN](../WP3_DESIGN.md) (sections 1, 2, 3, 5, 8, 10, 12)
- [ARCHITECTURE](../ARCHITECTURE.md) (sections 2, 3.1, 5)
- [SEC-1](../security/SEC-1.md)
- [KNOWN_GAPS](../security/KNOWN_GAPS.md)
- [ADR-0004](0004-sqlite-storage.md) (accepted; already says bodies are deduplicated by hash "with a capture size cap", without saying whether per body or per project)
- [ADR-0007](0007-secrets-and-ca.md)
