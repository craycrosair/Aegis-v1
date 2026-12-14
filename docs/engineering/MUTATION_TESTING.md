# Mutation testing: scope, egress and revocation

Purpose: show that weakening a scope or egress check makes a test fail. Local
and on demand. **Not in CI** (one rebuild per mutant).

## Stage 1, available now: targeted mutants

```sh
python3 -I scripts/mutate-security.py              # all, about 10 minutes on 4 cores
python3 -I scripts/mutate-security.py redirect TLS # by name
```

No tool to install. The script copies the repository to a temporary directory,
checks the unmodified copy passes, then applies one hand-written weakening at a
time and runs the tests of `aegis-lease`, `aegis-scope`, `aegis-net`,
`aegis-core` and `aegis-store`. `SURVIVED` or `STALE` (the code moved, so
update the mutant) fails the run. The SEC-1 run is in
[`sec1/mutants.txt`](../evidence/wp2/sec1/mutants.txt).

Run it when a check in one of those crates changes, and add a mutant with every new
check. Do not run it next to other heavy builds: a timing test that fails under
load would count a mutant as caught.

Its limit: it only tries the weakenings someone thought of.

## Stage 2, not done: cargo-mutants

Generates mutants mechanically, so it finds checks nobody listed.

| | |
|---|---|
| Version evaluated | 27.1.0, MIT, needs Rust 1.88 (we use 1.100.1) |
| Installed here | no; not installed during WP-2 gate closure |
| Install, with approval | `cargo install cargo-mutants --version 27.1.0 --locked --root ~/.local/share/aegis-tools` (nothing in the project toolchain or `PATH` changes) |
| Risk | builds and runs third-party code as the operator; mutated tests run real code on loopback |

Run it on a clean tree. It works on a copy, never in place; do not pass
`--in-place`.

```sh
~/.local/share/aegis-tools/bin/cargo-mutants mutants \
  -p aegis-scope -p aegis-net --test-package aegis-scope,aegis-net \
  --timeout 300 --output target/mutants-report -- --locked
```

Expect 20 to 60 minutes on this machine. Triage every missed mutant into: a new
test, or a written reason it cannot be observed. Keep the namespace tests in
mind: they are `#[ignore]`d, so cargo-mutants does not run them.
