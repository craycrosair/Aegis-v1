# ADR-0004: SQLite with rusqlite, one database per project

Status: accepted. P4 passed: trigram over URLs only
([evidence](../evidence/wp2/P4.md)). WP-2 uses one mutex-guarded write
connection per project rather than a writer thread.

## Decision

`rusqlite` with bundled SQLite (FTS5 compiled in), WAL, a single writer thread
and separate readers. One database per project; bodies stored inside it,
deduplicated by hash, with a capture size cap. Forward-only migrations keyed on
`user_version`.

## Rejected

- `sqlx`: its compile-time checking and async pool add weight; SQLite work is
  blocking either way.
- Bodies as loose files: breaks atomicity and single-file project handling.
- SQLCipher: deferred. Adds OpenSSL and key management; see threat model §6.
