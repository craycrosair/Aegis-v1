# ADR-0001: Stack and version pins

Status: accepted (stack locked by owner)

## Decision

Tauri 2, React + TypeScript, Rust + Tokio, SQLite. Exact dependency versions are
locked by `Cargo.lock` and `package-lock.json`. Rust is pinned in
`rust-toolchain.toml`. npm is the package manager (already installed).

- Tauri stays on 2.x (2.13.0). 3.0 is alpha, and a bare `cargo add tauri` would
  now select it, so the requirement is written as `"2"`.
- TypeScript stays on 6.0.x until `typescript-eslint` supports 7.
- Tauri CLI comes from `@tauri-apps/cli`, not a global cargo install.

## Consequences

No other language or framework without a new ADR. The Linux UI runs on
WebKitGTK, which is slower and less uniform than Chromium (prototypes P5, P6).
