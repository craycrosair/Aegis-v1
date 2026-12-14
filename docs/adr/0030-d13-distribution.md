# ADR-0030: Distribution (D13)

Decision: D13 in the Aegis 1.0 master plan decision register

Status: **Accepted**: approved by the owner on 14 December 2026

## Decision

Signed APT repository with `.deb` as the primary channel; AppImage as secondary with Tauri's signed updater

## Main trade-off

Tauri's updater only updates AppImage on Linux, so `.deb` updates must come through apt

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
