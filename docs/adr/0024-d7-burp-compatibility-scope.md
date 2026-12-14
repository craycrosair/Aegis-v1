# ADR-0024: Burp compatibility scope (D7)

Decision: D7 in the Aegis 1.0 master plan decision register

Status: **Accepted**: approved by the owner on 14 December 2026

## Decision

Data and config interop (saved-items XML, issues XML, project options JSON, HAR), a clean-room BCheck subset, proxy chaining. No Montoya runtime, no JVM bridge, no AI transpiler in 1.0

## Main trade-off

Burp extensions do not run in Aegis; legal risk stays near zero

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
