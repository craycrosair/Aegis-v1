---
name: aegis-egress-review
description: Use when changing or reviewing anything that decides or makes an outbound connection in Aegis - aegis-scope, aegis-net, URL parsing, scope rules, DNS or IP classification, TLS, redirects, rate limits, cancellation, a new caller of Egress, or a new listener.
---

# Aegis egress review

Authority: `docs/adr/0003-scope-and-egress-chokepoint.md`, specification S-01 to
S-05, S-09, S-10, threat model N1 to N9. Evidence format: `docs/evidence/wp2/P8.md`.

## Check, in this order

1. **One path.** Only `crates/aegis-net/src/dial.rs` connects or resolves. A new
   caller goes through `Egress::send` with a `Policy` from `Aegis::policy`.
2. **Checked equals connected.** Nothing between `authorize_addresses` and
   `connect` takes a host name. The HTTP library receives a finished stream.
3. **What is matched is what is sent.** `Host`, request target and TLS name all
   come from the parsed `Destination`, never from a string supplied again.
4. **Waits.** After every `await` that can last (rate limit, connection slot,
   DNS), scope is read again before it is relied on.
   Anything that touches the target runs inside the lease (`Lease::run`, never
   `is_current` then act), and every change of permissions goes through
   `Inner::changing` (`docs/security/SEC-1.md`).
5. **Redirects** are parsed, admitted, resolved, pinned and verified afresh.
6. **Fail closed.** Missing, invalid or unreadable policy denies. One forbidden
   address refuses the whole answer.
7. **Listeners.** Every Aegis listener address reaches `Egress::new`; wildcard
   non-loopback binds are expanded to interface addresses.
8. **TLS.** No custom verifier, no skip option, no resumption.
9. **Limits.** Time, size, header count and concurrency stay bounded, and a
   cancelled request leaves no state that delays others.

## Prove it

- A bypass idea becomes a test that fails first. Parsing and rules go in
  `crates/aegis-scope/tests/adversarial.rs`; connection behaviour in
  `crates/aegis-net/tests/egress.rs`; public-address cases in
  `crates/aegis-net/tests/public_address.rs`.
- `cargo test -p aegis-scope -p aegis-net`, `scripts/test-netns.sh`,
  `python3 -I scripts/check-boundaries.py .`
- Parser or rule changes: `scripts/fuzz-scope.sh 600`, and extend the invariants
  in `fuzz/fuzz_targets/scope.rs` if the change adds one.

Never test against a third-party host.
