# ADR-0018: Process model (D1)

Decision: D1 in the Aegis 1.0 master plan decision register

Status: **Accepted**: approved by the owner on 14 December 2026

## Decision

One engine library (`aegis-core`) with two hosts: the desktop app embeds it by default, so nothing runs once the window closes (the repo's current safety rule), and `aegisd` runs the same engine headless only when you start it for CLI or CI work. CLI, MCP and browser connect to whichever host is running

## Main trade-off

Keeps the existing safety property and adds headless use; a desktop crash stops capture, so the writer must flush cleanly

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
