# Decision record: policy reads on async threads

Status: **implemented (Option A) on `feat/wp2-foundation`, 2026-12-09, uncommitted;
awaiting the owner's acceptance.** Raised by the independent review of SEC-1
(commit `5a1a2cc`), where it was the one medium finding left open. The change
alters the public `Policy` trait. The owner's build-completion instruction of
2026-12-09 named D1 as the first work item and told Claude to implement the
approved direction; that was taken as authorisation of this trait change and of
nothing else (not SEC-1 acceptance, not WP-3). The sections below up to
"What the owner must decide" are the original record, kept as written; the
implementation and its evidence are at the end.

## The problem

`Policy::current` is a synchronous method. `ProjectPolicy::current`
(`aegis-core/src/policy.rs`) answers it with SQLite reads: the project handle, the
rules, the settings. `Egress::run` calls it from async code: once in `send` for the
timeout, then at least twice per hop (before the waits and after them, before the
connection). So a request makes about three blocking reads per hop on whichever
runtime thread polls it.

**It is not an authorisation defect.** Nothing about permission depends on which
thread reads, and a read never holds a lease lock: `Authority::lease` takes and
releases its lock before the reading starts, and `Lease::run` is only ever held
across one non-blocking poll. It is a latency and fairness problem.

## Evidence

`ProjectPolicy::current` timed in an **unoptimised** build (so an upper bound,
not a release figure), on this machine, one thread, a throwaway project:

| Rules in the scope | p50 | p99 | max |
|---|---|---|---|
| 1 | 0.17 ms | 0.86 ms | 2.3 ms |
| 100 | 1.4 ms | 5.6 ms | 53 ms (one outlier) |
| 500 (the limit) | 4.2 ms | 9.7 ms | 29 ms |
| 100, while another thread added and removed rules (810 changes in 3 s) | 2.6 ms | 5.0 ms | 7.4 ms |

Most of the cost is reading and compiling every rule, so it grows with the rule
count. A writer slows readers but does not stall them for long: the worst read
under a hammering writer was 7 ms. (The measuring test was thrown away; it is not
in the repository.)

What this means once WP-3 runs many requests on one runtime: each hop blocks a
worker for a few milliseconds, three times. With a few workers, a handful of
concurrent hops can occupy every worker for a few milliseconds at a time, and
unrelated tasks (the interception UI, other connections) wait. Nothing deadlocks
and nothing is unsafe; responsiveness suffers under load.

## Options

| Option | Keeps atomic revocation | Cost |
|---|---|---|
| **A. Async `Policy::current`, with `spawn_blocking` inside `ProjectPolicy`** | Yes (below) | Changes the trait and its callers; a thread hop per read |
| B. `spawn_blocking` around each call inside `Egress` | Yes | `Egress` would need `Arc<dyn Policy>` (a `&dyn` is not `'static`); same trait-level change in practice |
| C. `block_in_place` | Yes | Panics on a current-thread runtime; ties the engine to a runtime flavour. Rejected |
| D. Cache the scope and settings, valid while the lease is current | Yes for permissions | A change of *settings* does not revoke, so the cache needs its own invalidation. A stale cache is a permission bug class, and it ends the WP-2 rule that scope is read afresh for every hop. Needs measurement first and an owner decision. Rejected for now |
| E. Leave it | n/a | Acceptable until a production caller exists. There is none today |

## Recommendation: A

Make the method return a boxed future, as `Resolver::resolve` already does, and
let `ProjectPolicy` run its reads on the blocking pool. `ProjectPolicy` already
owns an `Arc<Inner>` and a `ProjectId`, so the closure is `'static` with no change
to what it holds. The lease is taken **inside** the closure, before the reads,
exactly as now.

Why this keeps revocation atomic:

- Validity is decided by the lease's epoch when the lease is *used*, not by where
  or when the data was read. A change that lands while the blocking read runs makes
  the lease taken at its start stale, whichever thread finishes first.
- `Authority::read_under_lease` is unchanged and still the only way to read: grant
  first, then data.
- No lock moves. The order stays writes, authorities, authority state, waiters,
  then `open` and the store (`SEC-1.md`, synchronisation model). A blocking-pool
  read takes the same locks in the same order as today's caller does.

Deadlock: a reader waits for the store while a writer holds it inside `changing`;
the writer waits for the authority's write lock, which only a thread inside
`Lease::run` can hold, and that thread is running a non-blocking poll, not waiting
for anything. There is no cycle. The blocking pool is large (512 threads by
default) and each read is milliseconds, so exhausting it needs hundreds of
simultaneous hops, which the 20-connection semaphore does not bound (the reads
happen before it). Put a small bound on concurrent policy reads when this is
built.

Cancellation: if the awaiting future is dropped, the blocking task still finishes
and its result is discarded. It leaves nothing behind: the lease it took is
dropped with it and no quota was reserved. A cancelled request therefore cannot
delay another, as `limit.rs` already requires.

Performance: about tens of microseconds per thread hop, against reads that cost
0.2 to 4 ms in the worst build. Three hops per request is noise next to the read
itself, and the workers stay free.

## Must it be done before WP-3?

**Before the first production caller of `Egress::send` on a shared runtime**, which
is WP-3's first network task, so: yes, as WP-3's first step, not later. It does not
block SEC-1 acceptance: no caller exists, and the behaviour is a latency cost with
no effect on who may be contacted.

## What the owner must decide

Whether to authorise the change to the `Policy` trait (A), or to prefer D and ask
for a measured design first. This package does not touch the trait. Until then
every future caller must call `Egress::send` from a context where a few
milliseconds of blocking is acceptable.

## Implementation (2026-12-09)

**What changed.** `Policy::current` returns `PolicyRead<'_>`, a boxed future, like
`Resolver::resolve` (`aegis-net/src/lib.rs`). `ProjectPolicy::current`
(`aegis-core/src/policy.rs`) waits for a place on a shared gate, then runs
`read_now` on the blocking pool. `read_now` takes the grant first and reads after
(`Authority::read_under_lease`), unchanged. The gate is a
`tokio::sync::Semaphore` of `MAX_POLICY_READS = 8`, one per engine (`Inner`); its
place moves into the blocking task and is returned when the task ends, so a
cancelled caller cannot exceed the bound. A panic, a closed pool or a closed gate
is `PolicyUnavailable` (nothing is sent). `tokio` became a normal dependency of
`aegis-core` (already on its `check-boundaries.py` allowlist).

**One addition not in the original recommendation.** `Egress::send` now races its
first policy read against the cancellation token. Before, a cancelled request
could wait for a stalled read; it cannot send anything either way. Found by the
independent review.

**Atomicity argument.** Unchanged from the analysis above: validity is decided by
the lease epoch when the lease is used, and the lease is taken inside the blocking
task before any rule is read. A change that lands while the task waits for a
place, while it reads, or afterwards leaves that lease stale. No lock moved; no
lock is held across an `.await`.

**Evidence** (this machine, 2026-12-09; see the handover for the exact final run):

| Check | Result |
|---|---|
| Existing revocation tests (`aegis-net` 18, `aegis-core` 5 and 4), migrated mechanically | pass, no assertion weakened (hook and counter order preserved; reviewed line by line) |
| New unit tests of the gate (`policy.rs`): never above the bound, a cancelled caller keeps its place until the task ends, panic and closed gate give no answer, waiting does not block the runtime | pass |
| New: `ProjectPolicy` uses the engine's shared gate; closed gate means no answer from the real policy | pass |
| New: `cancelling_while_the_policy_is_read_returns_at_once` (a stalled read, then cancel) | pass |
| Four new mutants (place returned early, bound ignored, gate of its own, cancellation ignored) | all caught |
| Independent review (`agy`, fresh conversation `bb647f5e-88d8-438b-ab7a-9dc4b70840cf`, read-only) | no bypass, stale-lease path, deadlock, cancellation leak or fail-open path; findings handled: stale documents (this edit), tests did not cover the real policy's wiring (added), cancellation during the first read (fixed), redundant clone (removed) |

**Limits.** The independent reviewer could not run code. The latency figures in
this record are still from an unoptimised build; no release-build measurement of
the new path was made. Read concurrency is bounded at 8 by choice, not by
measurement. The change is uncommitted.
