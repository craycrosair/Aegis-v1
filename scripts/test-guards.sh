#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Aegis Authors
# SPDX-License-Identifier: Apache-2.0
# Prove the guards bite (AC-09, AC-11): plant each violation in a temporary copy
# of the repository and require the matching check to fail for the right reason.
set -euo pipefail

repo=$(git -C "$(dirname "$(readlink -f "$0")")" rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset AEGIS_UPDATE_BINDINGS
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$repo/target/guards}

fresh() {
  rm -rf "$work/ws"
  mkdir "$work/ws"
  (cd "$repo" && git ls-files -z --cached --others --exclude-standard |
    while IFS= read -r -d '' f; do
      # Fresh timestamps, so Cargo never reuses a build of an earlier violation.
      if [[ -f $f ]]; then cp --parents --preserve=mode -- "$f" "$work/ws/"; fi
    done)
  cd "$work/ws"
}

boundaries() { python3 -I scripts/check-boundaries.py .; }

# expect_failure <label> <pattern the output must contain> <command...>
expect_failure() {
  local label=$1 pattern=$2 output
  shift 2
  if output=$("$@" 2>&1); then
    echo "FAIL  $label: the check passed despite the violation" >&2
    exit 1
  fi
  if ! grep -Eq -- "$pattern" <<<"$output"; then
    echo "FAIL  $label: failed for another reason:" >&2
    tail -20 <<<"$output" >&2
    exit 1
  fi
  echo "ok    $label"
}

fresh
boundaries >/dev/null
cargo clippy -q -p aegis-core -p aegis-ipc -- -D warnings
cargo test -q -p aegis-model --test bindings >/dev/null
echo "ok    control: the unmodified copy passes"

fresh
sed -i '/^\[dependencies\]/a aegis-core.workspace = true' crates/aegis-mcp/Cargo.toml
expect_failure "aegis-mcp gains a path to aegis-core" \
  'aegis-mcp: may not depend on aegis-core' boundaries

# Its tests may use h2; the engine may not.
fresh
sed -i '/^\[dependencies\]/a h2.workspace = true' crates/aegis-core/Cargo.toml
expect_failure "a test-only library reaches the engine itself" \
  'aegis-core: h2 is not a listed dependency' boundaries

fresh
cat >>crates/aegis-core/src/lib.rs <<'EOF'

pub fn violation() -> bool {
    std::net::TcpStream::connect("127.0.0.1:1").is_ok()
}
EOF
# Backticks are literal: they match Clippy's message.
# shellcheck disable=SC2016
expect_failure "std TcpStream::connect" \
  'disallowed method `std::net::TcpStream::connect`' \
  cargo clippy -q -p aegis-core -- -D warnings

fresh
cat >>crates/aegis-ipc/src/lib.rs <<'EOF'

pub async fn violation() -> bool {
    tokio::net::TcpStream::connect("127.0.0.1:1").await.is_ok()
}
EOF
# Backticks are literal: they match Clippy's message.
# shellcheck disable=SC2016
expect_failure "tokio TcpStream::connect" \
  'disallowed method `tokio::net::TcpStream::connect`' \
  cargo clippy -q -p aegis-ipc -- -D warnings

fresh
sed -i '1i #![allow(clippy::disallowed_methods)]' crates/aegis-core/src/lib.rs
expect_failure "switching the ban off" 'disables the socket bans' boundaries

fresh
sed -i '1i # ! [ allow ( clippy :: style ) ]' crates/aegis-core/src/lib.rs
expect_failure "switching the ban off, spelled differently" \
  'disables the socket bans' boundaries

fresh
sed -i '/^\[lints\]$/,+1d' crates/aegis-core/Cargo.toml
expect_failure "dropping the workspace lints" 'must inherit workspace lints' boundaries

fresh
printf '\npub fn violation(_: std::net::UdpSocket) {}\n' >>crates/aegis-core/src/lib.rs
# Backticks are literal: they match Clippy's message.
# shellcheck disable=SC2016
expect_failure "a UDP socket" 'disallowed type `std::net::UdpSocket`' \
  cargo clippy -q -p aegis-core -- -D warnings

fresh
sed -i '/^\[dependencies\]/a rusqlite = "0.43"' crates/aegis-core/Cargo.toml
expect_failure "SQLite outside aegis-store" 'only aegis-store may depend on rusqlite' boundaries

fresh
sed -i '/^\[dependencies\]/a hyper.workspace = true' crates/aegis-core/Cargo.toml
expect_failure "HTTP outside aegis-net" 'only aegis-net may depend on hyper' boundaries

fresh
sed -i '/^\[dependencies\]/a reqwest = "0.13"' crates/aegis-net/Cargo.toml
expect_failure "a second HTTP client, even in aegis-net" \
  'direct dependency on reqwest is not allowed' boundaries

fresh
sed -i '/^\[dependencies\]/a aegis-net.workspace = true' apps/desktop/src-tauri/Cargo.toml
expect_failure "the desktop shell reaching the network directly" \
  'aegis-desktop: may not depend on aegis-net' boundaries

fresh
sed -i '1i #![allow(clippy::disallowed_methods)]' crates/aegis-net/src/lib.rs
expect_failure "lifting the ban elsewhere in aegis-net" 'disables the socket bans' boundaries

fresh
cat >>crates/aegis-net/src/limit.rs <<'EOF'

pub(crate) async fn violation() -> bool {
    tokio::net::lookup_host("localhost:80").await.is_ok()
}
EOF
# Backticks are literal: they match Clippy's message.
# shellcheck disable=SC2016
expect_failure "a second DNS lookup" 'disallowed method `tokio::net::lookup_host`' \
  cargo clippy -q -p aegis-net -- -D warnings

fresh
printf '\n// config.dangerous().set_certificate_verifier(v)\n' >>crates/aegis-net/src/tls.rs
expect_failure "replacing certificate verification" \
  'replaces TLS certificate verification' boundaries

fresh
cat >>crates/aegis-core/src/lib.rs <<'EOF'

pub fn violation() -> bool {
    std::process::Command::new("curl").status().is_ok()
}
EOF
# Backticks are literal: they match Clippy's message.
# shellcheck disable=SC2016
expect_failure "spawning a program" 'disallowed method `std::process::Command::new`' \
  cargo clippy -q -p aegis-core -- -D warnings

fresh
sed -i '/^\[dependencies\]/a minreq = "2"' crates/aegis-core/Cargo.toml
expect_failure "an unlisted dependency" 'minreq is not a listed dependency' boundaries

fresh
printf '\n#![allow(clippy::restriction)]\n' >>crates/aegis-core/src/lib.rs
expect_failure "lifting the whole lint group" 'disables the socket bans' boundaries

fresh
printf '\ninclude!("hidden.inc");\n' >>crates/aegis-core/src/lib.rs
expect_failure "source hidden from the scan" 'compiles source from elsewhere' boundaries

fresh
printf '\nfn violation(s: aegis_scope::Scope, l: aegis_scope::Lease) {\n    s.leased(l);\n}\n' \
  >>crates/aegis-core/src/lib.rs
expect_failure "granting permission outside the policy" \
  'may grant permission to send' boundaries

fresh
printf '\n#[cfg(test)]\nmod tests {\n}\n\nfn violation(s: aegis_scope::Scope, l: aegis_scope::Lease) {\n    s.leased(l);\n}\n' \
  >>crates/aegis-core/src/lib.rs.new
sed -i '/^#\[cfg(test)\]$/,$d' crates/aegis-core/src/lib.rs
cat crates/aegis-core/src/lib.rs.new >>crates/aegis-core/src/lib.rs
rm crates/aegis-core/src/lib.rs.new
expect_failure "granting permission after a test module" \
  'may grant permission to send' boundaries

fresh
printf '\nimpl aegis_net::Policy for Aegis {}\n' >>crates/aegis-core/src/lib.rs
expect_failure "a second policy" 'may grant permission to send' boundaries

fresh
sed -i '/^\[dependencies\]/a aegis-lease.workspace = true' crates/aegis-net/Cargo.toml
expect_failure "aegis-net gains the power to create permission" \
  'aegis-net: may not depend on aegis-lease' boundaries

fresh
sed -i '/^\[dependencies\]/a aegis-lease.workspace = true' crates/aegis-mcp/Cargo.toml
expect_failure "aegis-mcp gains the power to create permission" \
  'aegis-mcp: may not depend on aegis-lease' boundaries

fresh
sed -i '/^\[dev-dependencies\]/a aegis-lease.workspace = true' crates/aegis-store/Cargo.toml
expect_failure "a crate that is no test stand-in uses it in tests" \
  'aegis-store: may not depend on aegis-lease' boundaries

fresh
printf '\nfn violation() {\n    let _ = Authority::new();\n}\n' >>crates/aegis-net/src/lib.rs
expect_failure "naming an authority outside the engine" \
  'may not create or name permission' boundaries

fresh
printf '\nfn violation() {\n    let _ = Authority::new();\n}\n' >>crates/aegis-scope/src/lib.rs
expect_failure "aegis-scope naming an authority" \
  'may not create or name permission' boundaries

fresh
printf '\nfn violation() {\n    let _ = aegis_net::Routes::from_settings(Default::default(), |_| aegis_net::UpstreamSecret::None);\n}\n' >>crates/aegis-proxy/src/lib.rs
expect_failure "building upstream routes outside the engine (ADR-0044)" \
  'may not build upstream proxy routes' boundaries

fresh
sed -i 's/^    pub version: String,$/    pub version: String,\n    pub drifted: bool,/' \
  crates/aegis-model/src/lib.rs
grep -q 'pub drifted' crates/aegis-model/src/lib.rs
expect_failure "a type change without regenerated bindings" \
  'drift detected in AppInfo.ts' cargo test -q -p aegis-model --test bindings

echo "all guards verified"
