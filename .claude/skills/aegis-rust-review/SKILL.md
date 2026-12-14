---
name: aegis-rust-review
description: Use when reviewing Rust changes in Aegis for correctness and security - async and Tokio use, locks, cancellation, error handling, secrets in logs or errors, integer limits on untrusted input, or a new dependency.
---

# Aegis Rust review

Authority: `docs/CONVENTIONS.md`. Clippy already denies `unwrap`, `expect`,
`panic` and `unsafe`; look for what it cannot see.

## Async

- No `std` lock guard held across `.await`. Blocking work (SQLite, files) called
  from async goes through `spawn_blocking`.
- What happens if this future is dropped at each `.await`? No reserved quota,
  half-written state or leaked task may remain.
- Anything read before a wait may be stale after it, especially permissions.
- Every spawned task has an owner that stops it. Channels and queues are bounded.

## Untrusted input

- Lengths from the network or the agent are bounded before allocation.
- Arithmetic on them is checked or saturating (release builds wrap).
- Errors across a boundary are `AegisError { code, message }`; no secrets or
  captured data in messages, logs or `Debug`.

## Dependencies

A new one needs an entry in `scripts/check-boundaries.py`, a reason, and
`cargo deny check`. Network and database libraries belong to one crate each.

## Prove it

A defect becomes a test that fails before the fix. Then `scripts/check.sh`.
