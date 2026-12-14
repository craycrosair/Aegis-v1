# SEC-1: scope revocation race

## Root cause

Authorisation was a **point-in-time snapshot with no link back to its source**.

`Egress::run` (`crates/aegis-net/src/lib.rs`) read the policy, built an
`AuthorizedTarget` and then relied on it for as long as the hop took: TCP connect
(`dial::connect`), TLS handshake (`tls::handshake`), request write (the spawned
`hyper` connection task), response head, and body (`Egress::collect`). Nothing
after the read could learn of a change. `AuthorizedTarget` carried a
`scope_revision`, but it was only reported, never compared.

The mutations that were not seen (`crates/aegis-core/src/lib.rs`): `add_rule`,
`remove_rule`, `set_archived`, `delete_project`.

So the window ran from the last read to the end of the response, bounded only by
the project timeout (300 s at most) and partly controlled by the target.

Two smaller defects on the same path:

- A request that had waited for the rate limit or a connection slot resolved its
  host name **before** looking at the scope again, so a revoked name could still
  be looked up.
- Two Aegis processes could open one data directory. A change made in one could
  not reach requests running in the other.

Another read just before `connect` would not fix it: check and use would still be
two steps, and nothing would cover the rest of the exchange.

## Design

**Lease.** Each project has one `Authority` (`aegis-lease`). A policy takes a
`Grant` from it *before* reading the rules and attaches it to the `Scope`
(`Scope::leased`); the `Lease` inside travels into `AuthorizedTarget`. A scope
without a lease cannot send.

**Who can create permission** (final review F1). Only the engine. Rust has no
friend crates, so the boundary is reachability: `Authority` and `Grant` exist
only in `aegis-lease`, and a crate can name that only if its own manifest lists
it, even when it is in the same build. `aegis-scope` re-exports the opaque
`Lease`, `Revoked` and `Withdrawn` and nothing that can make one, and
`Scope::leased` takes a `Grant`, which cannot be cloned or made from a `Lease`:
a lease cloned out of one scope cannot be attached to rules it was not taken
for. `scripts/check-boundaries.py` reads Cargo's metadata and allows the
dependency to `aegis-core` and `aegis-scope`, and, as dev-dependencies for test
stand-ins, `aegis-net` (`scripts/test-guards.sh` plants each violation). A text
rule remains as a second layer. `scripts/test-forgery.sh` builds a crate outside
that set and shows seven forgery attempts failing to compile, with a control that
compiles. What this does **not** stop: a crate whose manifest is edited to list
`aegis-lease` (the boundary check refuses it in review and in CI), and `Scope::new`
remains public, so anyone can build rules, but rules without a `Grant` send
nothing.

**Gate.** Every operation that touches the target's socket (each connect, read
and write poll) runs inside `Lease::run`, which holds the authority's read lock,
checks the lease and performs the operation. Check and use are one step.

**Revocation.** A scope or project change calls `Authority::revoke` before it
touches the database. That takes the write lock, so it waits for operations in
progress, and makes every earlier lease stale. Leases taken while the change is
being written are stale too. Running requests are woken and fail with `Revoked`;
queued ones are decided again.

**Guarantee.** Once a change has returned (in fact before it is committed), no
connect, read or write happens under an earlier authorisation.

**Single process.** The store takes an exclusive lock on the data directory.

## Status

**Remediated on `feat/wp2-foundation`; awaiting the owner's independent
acceptance.** Until then the blocker stands: no feature may send traffic.

## What changed

| File | Change |
|---|---|
| `aegis-lease/src/lib.rs` (new crate, moved from `aegis-scope`) | `Authority`, `Lease`, `Change`, `Grant` |
| `aegis-scope/src/lib.rs` | lease carried from `Scope` to `AuthorizedTarget`; `Scope::leased` takes a `Grant`; only `Lease`, `Revoked`, `Withdrawn` re-exported |
| `aegis-net/src/guard.rs` (new) | gated connect, stream and lookup start |
| `aegis-net/src/dial.rs` | refuses a target without a good lease; returns a gated stream |
| `aegis-net/src/lib.rs` | hop runs under its lease; queued waits end on a change; `NetError::Revoked` |
| `aegis-core/src/lib.rs` | per-project authority; permission writes serialised and revoking |
| `aegis-core/src/policy.rs` | rules read through `read_under_lease`, which takes the lease first |
| `aegis-store/src/store.rs` | one process per data directory |
| `scripts/check-boundaries.py` | only the engine's policy may grant permission |

No dependency was added. No feature sends traffic.

## Synchronisation model

| Step | Rule |
|---|---|
| Take a lease | before reading rules; stale from birth if a change is in progress |
| Use a lease | `Lease::run`: read lock held across the check **and** one non-blocking operation |
| Change permissions | writer mutex → `revoke` (write lock, epoch moves, waiters woken) → store the change → end |

Lock order: writer mutex, then the authority, then store locks. Readers never
take the writer mutex, and no authority lock is held while a store lock is taken
or across an `.await`.

What a change does to a request:

| Request is | Outcome |
|---|---|
| waiting for the rate limit or a slot | wait ends; decided again from the top |
| about to look a name up | lookup starts only under the lease it was decided with; if that is withdrawn the request fails with `Revoked` and is not decided again (final review F2) |
| looking a name up | answer decided on under the new rules |
| connecting, in TLS, sending or receiving | aborted with `Revoked`; connection closed; data read is discarded |
| between redirect hops | next hop decided under the new rules |
| another project's | unaffected |

Every change of rules or of a project's archive state revokes, including one
that widens the scope. Request limits (rate, redirects, timeout) are not
permissions and do not revoke.

## Behaviour changes

- A request in flight when its project's scope changes now fails with `Revoked`.
  One existing test, `a_scope_change_applies_to_the_next_hop`, expected the hop in
  flight to finish; its expected error was updated.
- A second Aegis using the same data directory reports that the folder is in use
  instead of opening it.

## The original regression test

`revocation_after_the_last_read_stops_the_request` is unchanged except that its
`#[ignore]` line is gone. Its fixture `TestPolicy` now revokes when its rules are
changed, as the engine does. It passes because the connection is refused, not
because of an added read: the number of policy reads is the same, and with the
lease check disabled the suite fails (mutant `lease never checked`).

It stands for the 300 s window: the longest case, a target stalling the TLS
handshake with the timeout at 300 s, is
`a_stalled_tls_handshake_ends_when_the_scope_changes`, which ends on the change
and does not wait for the clock.

## Tests

| Required case | Test (crate) |
|---|---|
| 1 rule removed before execution | `a_rule_removed_after_authorisation_connects_nowhere` (net) |
| 2 rule narrowed | `a_rule_narrowed_after_authorisation_connects_nowhere`, `any_scope_change_ends_earlier_authorisations` (net) |
| 3 changed while queued | `a_request_queued_for_the_rate_limit_does_not_even_look_the_name_up`, `a_change_ends_a_queued_wait_at_once`, `running_and_queued_requests_are_stopped_and_cleaned_up` (net) |
| 4 changed during DNS | `a_change_during_resolution_is_applied_to_the_answer` (net) |
| 5 between address check and connect | cases 1 and 2; `a_revoked_or_unleased_target_is_not_connected` (net, `dial.rs`) |
| 6 while being processed | `a_stalled_tls_handshake_ends…`, `waiting_for_the_response_ends…`, `a_half_read_body_is_discarded…`, `the_connected_stream_stays_under_the_lease`, `nothing_crosses_a_revoked_stream…`, `a_hop_finished_under_a_withdrawn_lease_is_discarded` (net) |
| 7 redirect no longer permitted | `a_redirect_to_a_destination_no_longer_permitted_is_not_followed`, `a_change_between_two_hops_stops_before_the_second_lookup` (net) |
| 8 several redirects | `every_redirect_hop_is_authorised_again` (net) |
| 9 concurrent changes | `linearisation_no_operation_runs_after_revoke_returns`, `every_interleaving_of_leases_and_changes_agrees_with_the_model` (scope; all 65,536 orders of eight operations), `changes_racing_requests_never_hang_or_leak` (net), `a_current_lease_never_comes_with_old_rules`, `rule_writes_and_archiving_do_not_interleave` (core) |
| 10 two projects | `one_projects_change_leaves_another_projects_request_alone` (net), `projects_are_revoked_independently` (core) |
| 11 cancellation and cleanup | `running_and_queued_requests_are_stopped_and_cleaned_up` (net), `withdrawn_*` (scope) |
| 12 repetition | `the_original_reproduction_holds_every_time`, 200 rounds (net) |

All use loopback fixtures. Changes are made from a hook at an exact step or after
the server reports what it saw; timeouts only turn a hang into a failure. One new
test, `a_change_still_being_written_does_not_make_requests_spin`, watches a 200 ms
window; its bound is on how often a request asks, which load cannot raise. Five
older tests in `egress.rs` still use short sleeps.

## Verification

Run on 2026-12-09 on the final code ([evidence](../evidence/wp2/sec1/)).

| Command | Result |
|---|---|
| `scripts/check.sh` | exit 0; 172 Rust tests passed, 25 frontend; guards, boundaries, deny, audits, gitleaks |
| `scripts/test-netns.sh` (part of the above) | 4 passed; these are the 4 ignored in the ordinary run |
| `python3 -I scripts/mutate-security.py` | exit 0; 50 mutants, 48 caught, 2 accepted, none survived |
| `scripts/fuzz-scope.sh 600` | exit 0; 5,206,265 runs, no failure |
| `scripts/accept-runtime.sh target/release` | exit 0; no TCP or UDP listener or connection |
| MCP `tools/list` on the built bridge | `aegis_status` only |
| Second instance on one data folder (virtual display) | shows the "in use" error ([screenshot](../evidence/wp2/sec1/second-instance.png)) |

`cargo audit` reports one warning, as at the WP-2 gate (RUSTSEC-2026-0543).
No package was built or installed. CI runs on the pushed commit.

The two accepted mutants: the connected-peer check, which no test can trigger,
and revocation on deletion, which is redundant because only an archived project
can be deleted.

## Review

**Delegated tests** (`agy`, conversation `90da9306-9759-41d3-8fff-89c5888c402b`):
`aegis-scope/tests/lease.rs`, read in full before applying. It reported two
defects in `lease.rs`, both reproduced by a failing test and fixed: a panicking
waker left the authority stuck; a finished wait stayed registered.

**Independent review of the integrated change** (`agy`, separate conversation
`c95f4b4d-ce32-4750-8fcd-48ec6adce122`; it did not write the implementation and
cannot run code):

| Finding | Severity | Action |
|---|---|---|
| Egress tests would pass without the socket gate, hidden by the `select!` | high | fixed: `dial.rs` tests the gate alone |
| Rule writes could interleave with archive or delete | medium | fixed: writes serialised, checks inside (the 500-rule bypass it also described is stopped by a database trigger) |
| A future `Policy` or lease source could escape revocation | medium | fixed for production code by a boundary rule with planted violations |
| Policy reads block async worker threads | medium | fixed 2026-12-09 (async `Policy::current`), awaiting the owner's acceptance; latency, not permission |
| Queued waits ignored a change and consumed shared rate turns | low | the wait now ends; a rate turn is still used if the change arrives during the later wait for a slot |
| A resolver that touches the authority on first poll would deadlock | low | accepted: contract documented; the only resolver is the system one |
| A panicking waker leaves other waiters unwoken | low | accepted: they are still refused all I/O; runtime wakers do not panic |
| Tighten the original test's assertion | — | declined: owner requires it unchanged; the stricter assertions are in case 1 |

**Second independent review, of the integrated diff after those fixes** (`agy`,
conversation `9768e357-79c2-40cb-80b5-74bfbeb0b4f0`). No finding on lock order or
re-entrancy, on whether a stale lease can become good again, or on `while_leased`,
`resolve` and `started_under`. Findings:

| Finding | Severity | Action |
|---|---|---|
| A queued request spun, re-reading the database, while a change was being written (introduced by the fix above) | medium | fixed with a 10 ms pause; reproduced by a failing test first |
| A refused request can still use a rate turn while waiting for a slot | low | accepted, wording corrected |
| This document overstated retries, mutant coverage and a test count | low | corrected; mutant added for deletion |
| The boundary rule ignored code placed after a test module | low | fixed, with a planted violation |

The fixes in this second table were checked by tests, mutants and Claude, not by
a further independent review.

Claude also found, before that review, that a name lookup could start between the
"still current?" test and the call; fixed by making the call inside the lease.

## Limitations

- Bytes handed to the kernel before a change returns cannot be recalled and may
  still be transmitted; closing the connection follows at once.
- A name lookup already running finishes. No connection follows without a new
  decision.
- Only changes made through the running engine revoke. Another program editing
  the database is seen at the next read; it is outside the trust boundary.
- A change stops every request of that project that has started to connect, and
  the caller must send again. A request still *waiting* for the rate limit or a
  slot is decided again under the new rules and may proceed. One whose lookup is
  about to start finds its lease withdrawn and fails with `Revoked` (it is not
  decided again; the window is the instant between the end of the wait and the
  start of the lookup). One whose lookup is already running has its answer
  decided under the new rules, and may proceed.
- Code inside `aegis-core` could still write permissions without `changing`;
  tests and mutants cover the four writes that exist.
- A request stopped by a change returns only `Revoked`. Part or all of it may
  already have reached the target, and the earlier hops are not reported. The
  first caller that records history must record the attempt before sending.
- Boundary rules: the crate boundary is enforced by the compiler and checked from
  Cargo metadata; the second layer is textual and can be evaded by aliases, which
  no longer compile for a crate outside the boundary.
- Future long-lived connections (tunnels, upgrades) must be built on the gated
  stream.

## Closure of the final review

The independent review of `5a1a2cc` ([record](../evidence/wp2/SEC-1-FINAL-REVIEW.md))
found no authorisation bypass and left F1, F2, F4 and F8 for a closure package.
Done on 2026-12-09 on `feat/wp2-foundation`; evidence in
[`sec1/`](../evidence/wp2/sec1/) (this link named a `sec1-closure/` directory that does not exist; the closure files are in `sec1/`).

| Finding | Closure |
|---|---|
| F1 Lease construction was public | New crate `aegis-lease`; `Grant`; only `Lease`, `Revoked`, `Withdrawn` re-exported (see *Who can create permission*). Metadata rule in `check-boundaries.py`; seven forgery attempts fail to compile (`scripts/test-forgery.sh`); five planted violations fail the checks (`scripts/test-guards.sh`) |
| F2 `resolve` retry | No retry: a lookup under a withdrawn lease fails at once with `Revoked`. Chosen over a bounded retry because a lease taken while a change is open is stale from the start, so a second look can only fail the same way or wait for the change to end; the caller can send again at no extra cost. The behaviour table and limitations above now say so. Test `a_lookup_under_a_withdrawn_lease_is_refused_at_once` (finished change, change still open, and a current-lease control; it fails if the call waits) |
| F4 No real-engine test | `aegis-core/tests/engine_revocation.rs`, four tests, real `Aegis`, `ProjectPolicy` and `Egress` against loopback servers, no fabricated policy. Pauses by server barriers (request head received) and by a delegating policy that only counts or hooks. See below |
| F8 Missing screenshot | Unrecoverable (not in any commit, the tree, or 32 unreferenced snapshots). Raw output kept untouched; [note](../evidence/wp2/sec1/README.md) says visual evidence of that build's window does not exist |
| Policy reads | [Decision record](SEC-1-POLICY-READS.md): implemented 2026-12-09 (async `Policy::current`), awaiting the owner's acceptance |

**What the F4 tests prove, and what they do not.** They drive a request to a
controlled pause (the server has the request head), change the scope through the
engine, and require `Revoked`, a closed connection, no further bytes, and a
refusal of the next request (rule removed, exclude added, project archived);
isolation from another project's request; a request waiting for the rate limit
decided again when the scope changes (finished inside 8 s against a 10 s wait;
the barrier cannot show that the request had already parked, which
`a_change_ends_a_queued_wait_at_once` does with a waiter count); and redirects
(followed, refused by a port rule, refused after a change between the hops, the
change made by the engine from inside the policy read that opens hop two).
Run alone against weakened code they catch: a lease never checked, a hop not
stopped, adding or removing a rule or archiving without revoking, no change
revoking anything, and a queued wait that ignores a change. They do **not**
catch weakened socket gating (connect, reads, writes) or keeping the result of a
revoked hop, because in the full path `while_leased` drops the connection as
well; those are caught by the isolated tests in `dial.rs` and `guard.rs` and by
the full mutation run, as designed.

**Boundary exception.** `engine_revocation.rs` binds a loopback listener, which
the Clippy bans refuse, so it is the fourth file in `BAN_LIFTED`. It cannot live
in `aegis-net` (which must not depend on `aegis-core`), `#[path]` is itself
banned, and the exception is one attribute on one function, bound to
`127.0.0.1:0`.

### Verification (2026-12-09, final tree)

| Command | Result |
|---|---|
| `scripts/check.sh` | exit 0. Rust: `cargo test --workspace --locked` 177 passed, 0 failed, 4 ignored; the 4 ignored run in `test-netns` and pass; frontend 25 passed. fmt, clippy `-D warnings`, boundary and skill checks, `test-guards` (all 24 guards), `test-forgery` (control and 7 attempts), shellcheck, `cargo deny`, `npm audit` (0), gitleaks (history and tree) clean |
| `cargo audit` | exit 0 with **4 allowed warnings**: `RUSTSEC-2026-0543` (`chrono`, as before) and, new since the last run, `serde`, `serde_core` and `serde_derive` 1.0.229 **yanked**. `Cargo.lock` differs from `5a1a2cc` only by the new crate, so crates.io changed. Tracked in [KNOWN_GAPS](KNOWN_GAPS.md), not changed here |
| `cargo test -p aegis-net --test egress revocation_after_the_last_read` | passes, unchanged |
| `python3 -I scripts/mutate-security.py` | exit 0: 51 mutants, 49 caught, 2 accepted (peer address check; deletion, both as before), 0 survived, 0 invalid or stale. Two mutants are new (a refused lookup reporting success; the unleased-scope mutant rewritten to sit in `aegis-scope`, because `aegis-net` can no longer name an `Authority`) |
| Targeted run of `engine_revocation` alone against 11 gating mutants | 7 caught, 4 not (see above) |
| `scripts/fuzz-scope.sh 600` | exit 0, 3,546,878 runs, no failure (5,206,265 before; fewer runs on this machine at this time, same duration) |

### Independent review of the closure

A fresh read-only `agy` conversation (`e026ef09-7f88-4afb-8c0e-fad4df7edeb9`)
reviewed the integrated diff from a clean clone. It could not run code. It found
no way to forge authorisation, no weakness in the metadata rule, and no change to
what a request may do apart from the moved code, `Grant` and the removed retry.
Its findings, all handled: stale committed evidence (regenerated); the queue-test
barrier firing before the request parks (the test's comment now says so);
`aegis-scope` sharing the exemption for naming an `Authority` (narrowed, with a
guard); `Authority::grant` being public to crates that may depend on the crate
(accepted: they are the trusted set); and the socket gating not being isolated in
the engine tests (see above). Independence is limited as before: `agy` also wrote
`aegis-scope/tests/lease.rs` and, in this package, the first draft of
`engine_revocation.rs`, which Claude then reviewed, compiled and ran. The code,
docs and scripts were written by Claude.

### Still open

F3, F5, F6, F7, `RUSTSEC-2026-0543` and the yanked `serde`
crates: [KNOWN_GAPS](KNOWN_GAPS.md#sec-1-follow-ups-open-none-blocks-sec-1).
