# ADR-0019: Desktop shell (D2)

Decision: D2 in the Aegis 1.0 master plan decision register

Status: **Accepted**: approved by the owner on 14 December 2026

## Decision

Tauri 2 on WebKitGTK, with a Phase 0 performance gate and Electron as the pre-agreed fallback

## Main trade-off

Tauri is ~10x smaller and denies OS access by default; WebKitGTK has GPU and editor-performance risk on Linux

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
