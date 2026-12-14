#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# Single source of truth for local and CI verification checks.
set -euo pipefail

die() {
  echo "check.sh: $*" >&2
  exit 1
}

repo=$(dirname "$(dirname "$(readlink -f "$0")")")
cd "$repo" || exit 1

# Would turn the bindings drift check into a regeneration.
unset AEGIS_UPDATE_BINDINGS

for tool in cargo npm python3 shellcheck gitleaks git; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done
cargo deny --version >/dev/null 2>&1 || die "missing required tool: cargo-deny"
cargo audit --version >/dev/null 2>&1 || die "missing required tool: cargo-audit"

step() {
  echo "==> $1"
  shift
  "$@"
}

step "npm ci" npm ci --prefix apps/desktop
step "npm typecheck" npm run --prefix apps/desktop typecheck
step "npm lint" npm run --prefix apps/desktop lint
step "npm test" npm run --prefix apps/desktop test
step "npm build" npm run --prefix apps/desktop build
step "cargo fmt" cargo fmt --all --check
step "cargo clippy" cargo clippy --workspace --all-targets --locked -- -D warnings
step "cargo test" cargo test --workspace --locked
step "check-boundaries" python3 -I scripts/check-boundaries.py .
step "check-skills" python3 -I scripts/check-skills.py
step "no-stub" python3 -I scripts/check-no-stub.py .
step "licensing" bash scripts/check-licensing.sh
step "test-guards" bash scripts/test-guards.sh
step "test-forgery" bash scripts/test-forgery.sh
step "test-netns" bash scripts/test-netns.sh
step "shellcheck" shellcheck scripts/*.sh
step "cargo deny" cargo deny check
step "cargo audit" cargo audit
step "npm audit" npm audit --prefix apps/desktop --audit-level=high
step "third-party notices" python3 -I scripts/third-party-notices.py --check
step "gitleaks (history)" gitleaks git --no-banner --redact .

# History misses uncommitted work, so also scan every file git would accept.
scan=$(mktemp -d)
trap 'rm -rf "$scan"' EXIT
git ls-files -z --cached --others --exclude-standard |
  while IFS= read -r -d '' f; do
    if [[ -f $f ]]; then cp --parents -- "$f" "$scan/"; fi
  done
step "gitleaks (working tree)" gitleaks dir --no-banner --redact "$scan"
