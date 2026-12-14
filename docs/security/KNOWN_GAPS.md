# Known security gaps

Tracked as issues in the private tracker. **SEC-3 to SEC-5 are not solved.** Detail,
options and acceptance conditions are in each issue.

| ID | Gap | Decide or fix by | Issue |
|---|---|---|---|
| SEC-1 | Revoking scope did not stop a request that had passed its last check | **Remediated, awaiting the owner's acceptance. Still a BLOCKER until then** | #1 (private tracker) |
| SEC-2 | Subdomain rules accepted public suffixes such as `co.uk` | **Fixed** (see below); limits remain | #2 (private tracker) |
| SEC-3 | Audit log has no rotation and is not tamper-evident | before WP-5 | #3 (private tracker) |
| SEC-4 | Databases are not encrypted at rest | before traffic is captured (WP-3) | #4 (private tracker) |
| SEC-5 | TLS certificate revocation is not checked | with WP-3 TLS work | #5 (private tracker) |

## SEC-1 blocker

Set by the owner on 2026-12-08, as the condition of accepting WP-2. Before any
application feature may send outbound traffic, SEC-1 is **fixed and
independently verified** (by someone other than the author of the fix), and:

- only currently authorised in-scope targets receive traffic (S-01);
- a scope change invalidates outstanding authorisation;
- queued requests are cancelled or revalidated;
- every connection, redirect and subsequent request uses current authorisation.

The regression test `revocation_after_the_last_read_stops_the_request` is not to
be weakened or removed; the fix makes it pass and drops its `#[ignore]`. Passing
it is not enough by itself: it revokes right after the third policy read, so
merely adding a read would satisfy it. Revocation during a stalled handshake,
during a body read and between redirect hops need their own tests.

## SEC-1 follow-ups (open; none blocks SEC-1)

From the final independent review ([record](../evidence/wp2/SEC-1-FINAL-REVIEW.md)).
Not silently closed; no GitHub issue has been opened for them yet.

| ID | Item | Priority | Decide or fix by |
|---|---|---|---|
| F3 | The data-directory lock is advisory `flock`: unreliable on network filesystems; racing creators of `lock` can see `Io` instead of `InUse` (fails closed); opened without `O_NOFOLLOW`. Document network filesystems as unsupported, then harden. | Low | before the app is offered for use on shared storage |
| F5 | The rate limiter is keyed by host only, so one project's slow rate delays another project's requests to the same host (availability only). Key it by project and host. | Low | WP-3 (many projects, one engine) |
| F6 | A `Revoked` result drops earlier redirect hops; `timeout_secs` is read once per `send`. The caller that records history must record the attempt before sending. | Info | WP-3, with the history recorder |
| F7 | The regression test asserts only `is_err()`. Unchanged by the owner's rule; case 1 (`a_rule_removed_after_authorisation_connects_nowhere`) asserts more. | Info | none unless the owner lifts the rule |
| Policy reads | **Implemented 2026-12-09, awaiting the owner's acceptance** ([record](SEC-1-POLICY-READS.md#implementation-2026-12-09)): async `Policy::current`, blocking pool inside `ProjectPolicy`, bounded at 8. Uncommitted. | Medium (latency) | owner acceptance before the first production caller of `Egress::send` |
| `serde`, `serde_core`, `serde_derive` 1.0.229 yanked | Found 2026-12-09 by `cargo audit` in the closure run (the baseline had one warning, the `chrono` one; the locked versions did not change, so crates.io yanked them since). `cargo deny` still passes. Not changed here: updating dependencies is outside the SEC-1 closure package. | Low to Medium (supply chain) | owner decision on a lock update, before the next release build |
| `RUSTSEC-2026-0543` | `chrono` unmaintained; listed only as an optional dependency of `serde_with`, not compiled. A warning, not suppressed. | Low | at the next dependency review |

## SEC-2 fix

A subdomain **include** rule whose host is itself a public suffix (`co.uk`,
`github.io`, `s3.amazonaws.com`) is refused with `RuleError::PublicSuffix`. The
check uses the Public Suffix List compiled into the `psl` crate, private section
included. Exclude rules, exact-host rules and CIDR rules are unaffected. Tests:
`cargo test -p aegis-scope --test adversarial` (section 13); the fuzz target
`fuzz/fuzz_targets/scope.rs` checks the same invariant.

Limits: a suffix added to the list after the compiled `psl` version is not
known until that dependency is updated. A stored scope that contains a rule
which now fails the check fails closed as a whole: the operator has to remove or
replace that rule before the project authorises anything.

## SEC-1 remediation

Done on 2026-12-09: root cause, design, tests, reviews and remaining limitations
are in [SEC-1.md](SEC-1.md). The regression test runs with the suite:

```sh
cargo test -p aegis-net --test egress revocation_after_the_last_read
```
