# ADR-0022: Storage (D5)

Decision: D5 in the Aegis 1.0 master plan decision register

Status: **Accepted**: approved by the owner on 14 December 2026

## Decision

Extend the per-project SQLite store (WAL, STRICT, FTS5 trigram) with zstd blobs and encrypted archives. SEC-4 (encryption at rest) for 1.0: disk encryption plus encrypted archives, recorded as an accepted risk, with SQLCipher evaluated for 1.1

## Main trade-off

SQLCipher adds build and key-handling cost for limited gain over disk encryption

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
