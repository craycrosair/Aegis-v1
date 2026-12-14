# ADR-0033: Repository and migration (D16)

Decision: D16 in the Aegis 1.0 master plan decision register

Status: **Accepted as changed**: approved by the owner on 14 December 2026, then moved the same day to the new public repository

## Decision

Build on the existing code in the new public repository `craycrosair/Aegis-v1`, seeded with one fresh commit of the reviewed tree from `95edd40` plus the SEC-2 fix and the proprietary licence files. The private `craycrosair/aegis` stays untouched with its full history. The first push waits for your yes

## Main trade-off

Aegis-v1 starts without the old commit history, which stays in the private repository; public CI is free for amd64 and arm64

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
