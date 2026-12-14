---
name: aegis-sqlite-review
description: Use when changing or reviewing aegis-store - schema, migrations, indexes, history search, FTS5, transactions, connection handling, project deletion, the audit log, or database performance.
---

# Aegis storage review

Authority: ADR-0004, `docs/ARCHITECTURE.md` section 5, `docs/evidence/wp2/P4.md`.

## Rules

- A migration that has shipped is never edited: add the next numbered file under
  `crates/aegis-store/migrations/`, forward only, with a test that upgrades a
  database made by the previous version.
- Every value is a bound parameter; FTS terms are quoted as phrases.
- Projects never share a connection, file or query. `app.db` holds no request
  content; the audit log is append-only.
- Index and search URLs only. Indexing headers or bodies is a new decision.
- Errors and `Debug` output carry no query values, headers, bodies or paths.
- A long-lived connection that has searched can report false FTS5 corruption:
  run integrity checks on a fresh connection.

## Performance

Measure, do not guess. Targets are in `docs/evidence/wp2/p4-targets.md`.

```sh
cargo run --release -p aegis-store --example store_bench -- 100000
cargo run --release -p aegis-store --example store_bench -- 1000000
```

For a new query shape add it to `crates/aegis-store/examples/store_bench.rs` and
read `EXPLAIN QUERY PLAN`. Check insert rate and size, not only latency. Capture
should batch writes.

## Prove it

`cargo test -p aegis-store -p aegis-core`
