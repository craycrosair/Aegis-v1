# Engineering conventions

## Errors

- Anything that crosses a boundary (UI, agent) is `AegisError { code, message }`
  with a stable `ErrorCode`. Messages never contain secrets or captured data.
- Library crates use `thiserror` enums and convert at the boundary.
- `unwrap`, `expect` and `panic` are denied outside tests.
- A failure in an optional channel disables that channel and says why in the UI.
  It does not stop the app.

## Logging

- `tracing`, to stderr only. stdout of `aegis-mcp` carries the MCP protocol.
- Log events, never tool arguments, results, headers, bodies or secrets.
- Levels are fixed in code: the app logs `INFO`, the bridge `WARN` (dependency
  debug output could echo protocol messages).

## Configuration

- There is no configuration file. Inputs are `XDG_RUNTIME_DIR` and
  `XDG_DATA_HOME` (default `~/.local/share`).
- Security properties are not configurable. Per-project request limits are
  stored in the project database, bounded, and hold no secrets.

## Dependencies

- Shared versions go in `[workspace.dependencies]`; lockfiles are committed;
  npm versions are exact.
- A new crate or direct dependency needs an entry in
  `scripts/check-boundaries.py`.

## Checks

```sh
scripts/check.sh            # everything CI runs
scripts/test-netns.sh       # address tests in a network namespace (part of check.sh)
scripts/fuzz-scope.sh 600   # fuzz the scope engine; needs nightly and cargo-fuzz
scripts/accept-runtime.sh   # installed app, needs an X11 session
scripts/test-jail.sh        # delegation jail, needs the desktop session bus
AEGIS_UPDATE_BINDINGS=1 cargo test -p aegis-model --test bindings   # regenerate
```

Build the package with `cd apps/desktop && npm run tauri build`.

## Documented exceptions

| Exception | Where | Reason |
|---|---|---|
| `unwrap`, `expect`, `panic` allowed | integration test files | a failed assumption should fail the test |
| ShellCheck SC2016 | `test-guards.sh` | literal backticks match Clippy output |
| Socket ban lifted | `aegis-net/src/dial.rs`, `aegis-net/tests/support/mod.rs` | the one place that connects and resolves; local test servers |
| Process ban lifted | `aegis-mcp/tests/protocol.rs` | starts the bridge it tests |
| ISC licence | `deny.toml` | rustls certificate verification and `aws-lc-rs` |
| `allow-invalid` on Tokio ban paths | `clippy.toml` | not every crate links Tokio; the guard tests prove the bans fire |
| Licences beyond MIT and Apache-2.0 | `deny.toml` | required by Tauri's dependency tree |
| `cargo audit` warning RUSTSEC-2026-0543 (`chrono` unmaintained) | `Cargo.lock` | listed only as an optional dependency of `serde_with`; not compiled. Warning, not suppressed. |

Limits of the checks: Clippy's socket bans cover workspace code, not
dependencies, and the bypass scan is textual.
