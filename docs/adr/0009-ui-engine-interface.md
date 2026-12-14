# ADR-0009: Tauri IPC with `ts-rs` generated types

Status: accepted

## Decision

The UI talks to the engine only through Tauri commands and events. Shared types
are generated from Rust with `ts-rs`; a small hand-written TypeScript client
wraps `invoke`.

## Rejected

- `tauri-specta`: also generates command signatures, but is still `2.0.0-rc`.
  Revisit when stable.
- A local REST/WebSocket API: another listener to defend.
