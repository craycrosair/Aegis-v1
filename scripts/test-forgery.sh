#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# SEC-1 / F1: show that a crate outside the engine cannot make permission to send.
#
# A throwaway crate that depends on aegis-scope and aegis-net, as any downstream
# crate may, tries each way of creating an `Authority`, a `Grant` or a `Lease`, or
# of attaching a borrowed lease to rules of its own. Each attempt must fail to
# compile, with the error that says why. A control that only does what a
# downstream crate is meant to do must compile, so a broken harness cannot pass.
#
# The one way round is to list `aegis-lease` in a manifest; the boundary check
# refuses that (scripts/test-guards.sh plants it).
set -euo pipefail

repo=$(git -C "$(dirname "$(readlink -f "$0")")" rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$repo/target/forgery}

mkdir "$work/src"
cp "$repo/Cargo.lock" "$repo/rust-toolchain.toml" "$work/"
cat >"$work/Cargo.toml" <<EOF
[package]
name = "forgery"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
aegis-model = { path = "$repo/crates/aegis-model" }
aegis-net = { path = "$repo/crates/aegis-net" }
aegis-scope = { path = "$repo/crates/aegis-scope" }

# Each attempt uses only some of them.
[lints.cargo]
unused_dependencies = "allow"

# Not part of the repository's workspace.
[workspace]
EOF

build() { (cd "$work" && cargo check --offline --quiet 2>&1); }

# attempt <label> <rustc error the output must contain> <source>
attempt() {
  local label=$1 pattern=$2 output
  printf '%s\n' "$3" >"$work/src/lib.rs"
  if output=$(build); then
    echo "FAIL  $label: it compiled, so permission can be forged" >&2
    exit 1
  fi
  if ! grep -Eq -- "$pattern" <<<"$output"; then
    echo "FAIL  $label: failed for another reason:" >&2
    tail -20 <<<"$output" >&2
    exit 1
  fi
  echo "ok    $label"
}

# Backticks in the fixture's comment are literal.
# shellcheck disable=SC2016
printf '%s\n' '
use aegis_model::ProjectId;
use aegis_scope::{Lease, Revoked, Scope};

pub fn runs_under_a_lease_it_was_given(lease: &Lease) -> Result<(), Revoked> {
    lease.run(|| ())
}

pub fn builds_scopes_that_permit_nothing(project: ProjectId) -> bool {
    Scope::new(project, 1, &[]).is_ok_and(|scope| scope.lease().is_none())
}

// Anyone may write a policy. One without a lease sends nothing (aegis-net
// refuses it; `a_scope_without_a_lease_sends_nothing`).
pub struct Inert(pub ProjectId);

impl aegis_net::Policy for Inert {
    fn current(&self) -> aegis_net::PolicyRead<'\''_> {
        Box::pin(async move {
            let scope =
                Scope::new(self.0.clone(), 1, &[]).map_err(|_| aegis_net::PolicyUnavailable)?;
            Ok((scope, aegis_model::ProjectSettings::default()))
        })
    }
}
' >"$work/src/lib.rs"
if ! output=$(build); then
  echo "FAIL  control: legitimate downstream use does not compile:" >&2
  tail -20 <<<"$output" >&2
  exit 1
fi
echo "ok    control: what a downstream crate is meant to do compiles"

attempt "an Authority from aegis-scope" 'E0433|E0432|E0425' \
  'pub fn forge() { let _ = aegis_scope::Authority::new(); }'

attempt "the lease crate is not nameable without its own manifest entry" 'E0432|E0433' \
  'pub fn forge() { let _ = aegis_lease::Authority::new(); }'

attempt "a Grant cannot be named" 'E0603|E0432|E0433' \
  'pub use aegis_scope::Grant;'

attempt "a Lease has no constructor" 'E0599' \
  'pub fn forge() -> aegis_scope::Lease { aegis_scope::Lease::new() }'

attempt "a Lease cannot be built from its fields" 'E0063|E0423|E0451|E0560|private fields' \
  'pub fn forge() -> aegis_scope::Lease { aegis_scope::Lease { } }'

attempt "a lease cloned from another scope cannot be attached to new rules" 'E0308' \
  'pub fn forge(rules: aegis_scope::Scope, borrowed: &aegis_scope::Lease) -> aegis_scope::Scope {
    rules.leased(borrowed.clone())
}'

attempt "a scope cannot be leased with nothing at all" 'E0308' \
  'pub fn forge(rules: aegis_scope::Scope) -> aegis_scope::Scope { rules.leased(()) }'

echo "all forgery attempts refused"
