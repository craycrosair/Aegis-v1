# ADR-0023: Plugin runtime (D6)

Decision: D6 in the Aegis 1.0 master plan decision register

Status: **Accepted**: approved by the owner on 14 December 2026

## Decision

Wasmtime component model only; JavaScript plugins run QuickJS compiled to Wasm inside Wasmtime, never a native in-process JS engine

## Main trade-off

Larger JS plugin binaries; one sandbox to audit

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
