# ADR-0035: Full-text search over headers and text bodies

Decision: master plan D5 (storage, FTS5 trigram) and execution sequence M1 (WP-2.2 M1 part,
acceptance test AT-07)

Status: **Accepted** (implemented in M1, 14 December 2026)

## Context and problem

Until M1 the project database indexed URLs only (`exchange_url_fts`, evidence P4). M1's
History search must find text in URLs, headers and text bodies. Bodies are stored once, by
SHA-256, often compressed by the server, and can be large.

## Decision

1. Migration `project_0002` adds `exchange_text_fts`, an FTS5 table with the `trigram`
   tokenizer, `content=''` and `contentless_delete=1`. It stores the index only, not a second
   copy of the text.
2. For each exchange Aegis indexes the request (URL, request line, headers and decoded body text) at
   `rowid = exchange.id`, and the response (status line, headers and decoded body text) at
   `rowid = -exchange.id`. A trigger deletes both rows when the exchange is deleted.
3. A body is indexed after decoding (gzip, deflate, brotli), up to its first 1 MiB of text.
   When decoding fails, the stored bytes are indexed if they are text. Binary bodies are not
   indexed.
4. Queries are bound parameters. A search needs at least three characters, the trigram
   minimum; shorter input is refused with a message instead of matching nothing.

## Consequences

- Search is substring matching and ignores case. Text past the first 1 MiB of
  a body is stored and shown but not found by search.
- The index lives in the same per-project database, with the same 0600 permissions, as the
  bodies it is built from, so it adds no new place where captured data is kept. It does make
  the text recoverable from the index alone; SEC-4 (no encryption at rest, accepted for 1.0 by
  D5) applies to it as it does to the bodies.
- Deleting a project removes its database and therefore its index.

## References

- [ADR-0004](0004-sqlite-storage.md), [ADR-0014](0014-body-storage-cap.md)
- `crates/aegis-store/migrations/project_0002.sql`, `crates/aegis-core/src/capture.rs`
