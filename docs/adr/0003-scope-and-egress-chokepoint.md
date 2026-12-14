# ADR-0003: Scope enforced by construction

Status: accepted

## Decision

- `aegis-scope` is pure and is the only place that decides.
- `aegis-net` is the only crate that opens outbound connections, and only for an
  `AuthorizedTarget` built by `aegis-scope`.
- Clippy bans and a dependency test keep it that way.
- Names are resolved once with the system resolver (so `/etc/hosts`, VPN and lab
  DNS behave as the operator expects); every address is classified; the socket
  connects to a checked address with SNI set to the name.
- Tool-originated traffic is strictly scoped. The operator's proxied browsing is
  forwarded even when out of scope, but not intercepted or recorded.

## Consequences

No feature can "just open a socket". Adding a network feature means going
through scope, rate limiting and cancellation.

## Implementation notes (WP-2)

- One address the rules forbid refuses the whole request, even if the same
  answer holds permitted ones.
- Scope is re-read after every wait, and every authorisation carries a lease
  that a change of permissions withdraws. Each connect, read and write is made
  under that lease, so a change also stops requests already running
  ([SEC-1](../security/SEC-1.md)). One process uses a data directory.
- Only the engine can create that permission: `Authority` and `Grant` exist in
  `aegis-lease`, which only `aegis-core` and `aegis-scope` may depend on. The
  boundary is Cargo reachability, checked from metadata and proved by
  `scripts/test-forgery.sh`; a text rule is a second layer.
- `hyper` runs over the stream `aegis-net` opened and never sees a resolver
  ([evidence](../evidence/wp2/P8.md)).
