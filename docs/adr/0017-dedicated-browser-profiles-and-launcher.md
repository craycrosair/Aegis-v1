# ADR-0017: Dedicated browser profiles and the launcher's process exception

Decision: master plan D2 and D4, approved by the owner on 14 December 2026; execution
sequence M1 (WP-9.1 M1 part, acceptance tests AT-03 and AT-12)

Status: **Accepted** (implemented in M1, 14 December 2026)

## Context and problem

Intercepting HTTPS needs a browser that sends its traffic to the Aegis proxy and trusts the
Aegis CA. Changing the system trust store or the user's own browser profiles would make every
program and every browsing session on the machine trust a key that Aegis holds. M1 forbids
that: AT-03 checks that the system and user certificate stores do not change, and AT-12
checks that removing trust makes the Aegis browsers show certificate errors again.

The workspace Clippy rules ban starting processes outside named files. The launcher has to
start Firefox ESR, Chromium and NSS `certutil`.

## Decision

1. Aegis starts Firefox ESR and Chromium only with profiles of its own, under the Aegis data
   directory, created with mode 0700.
   - **Firefox ESR:** `--no-remote --new-instance --profile <dir>`, with a `user.js` that sets
     the proxy for HTTP and HTTPS, switches HTTP/3 off, turns DNS over HTTPS and Encrypted
     Client Hello off, ignores the system's enterprise roots and turns background services
     off.
   - **Chromium:** `--user-data-dir=<dir> --proxy-server=http://<proxy> --disable-quic` plus
     first-run and background-networking switches. Chromium on Linux reads extra trust only
     from `$HOME/.pki/nssdb`, so it runs with `HOME` set to a directory Aegis owns.
2. Trust is added with `certutil` to each profile's own NSS database under the nickname
   `Aegis Interception CA`, and only when a CA exists and is unlocked. "Remove certificate
   trust" deletes that entry from both profiles.
3. The proxy address passed to a browser must be a loopback address; any other is refused.
4. Programs are started only from `crates/aegis-browser/src/run.rs`. That file is the one
   named Clippy exception for process spawning in the crate; `scripts/check-boundaries.py`
   lists it in `BAN_LIFTED`, and `aegis-browser` depends only on `aegis-model`.
5. The browser channel to Aegis (D9: native messaging) is not part of M1.

## Consequences and limits

- The user's own browsers, the system store and any other NSS database are never written.
- Firefox and Chromium send requests for `localhost` and loopback addresses straight to the
  target, not through a proxy, unless told otherwise. M1 leaves that default alone, so local
  targets are reached by another host name or are not captured; this is recorded in
  `docs/security/KNOWN_GAPS.md`.
- A browser started by Aegis keeps running when Aegis exits; the next start reuses the profile.
- `certutil` comes from `libnss3-tools`, which the `.deb` depends on.

## References

- [ADR-0012](0012-out-of-scope-tls-not-intercepted-by-default.md)
- [ADR-0013](0013-ca-and-leaf-validity.md)
- [ADR-0007](0007-secrets-and-ca.md)
