# Toolchain recommendations

Nothing here was installed by this audit.

## In use

`cargo fmt`, Clippy with socket and process bans, `check-boundaries.py`,
`test-guards.sh`, `test-netns.sh`, proptest, `cargo-fuzz` (nightly, local),
`cargo deny`, `cargo audit`, `npm audit`, gitleaks, ShellCheck, Vitest, ESLint.

## Add, in order of value

| Tool | Why for Aegis | When | Needs |
|---|---|---|---|
| `cargo-mutants` | shows whether scope and egress tests would notice a weakened check | after WP-2: run on `aegis-scope`, then `aegis-net` | user-level `cargo install`; slow, so not in CI at first |
| Scheduled fuzz job in CI | fuzzing now runs only when someone remembers | WP-3, with the HTTP codec | nightly toolchain on the runner |
| `cargo-llvm-cov` | finds untested branches in security code | before WP-3 | user-level install |
| `tauri-driver` and `webkitgtk-webdriver` | repeatable desktop UI tests instead of scripted clicks (prototype P9) | WP-4 | `sudo apt install`, owner |
| `accesslint` plugin (already installed) | accessibility of the new screens | any UI change | built front end |

## Not now

| Tool | Reason |
|---|---|
| Semgrep | little Rust value beyond Clippy for this codebase; registry rules need network access |
| CodeQL | for private repositories it needs GitHub Advanced Security |
| `cargo-geiger` | `unsafe` is already forbidden in our crates |
| `cargo-nextest` | the suite is fast enough |
| Miri | no `unsafe` of our own |
