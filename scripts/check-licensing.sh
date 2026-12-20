#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Aegis Authors
# SPDX-License-Identifier: Apache-2.0
# Licensing check (ADR-0040; docs/legal/LICENSING.md). Aegis is Apache-2.0
# with its name and Kiro artwork kept as brand assets: the licence files must
# say so, every manifest names Apache-2.0, and every first-party source file
# carries the two SPDX lines (the brand artwork carries the brand identifier).
set -euo pipefail

repo=$(dirname "$(dirname "$(readlink -f "$0")")")
cd "$repo" || exit 1

holder="The Aegis Authors"
notice="Copyright 2026 ${holder}"
licence="Apache-2.0"
brand="LicenseRef-Aegis-Brand"
# Files that hold brand artwork rather than Apache-2.0 code.
brand_files=(apps/desktop/src/kiro/mascot.ts)
failures=0

fail() {
  echo "check-licensing: $*" >&2
  failures=$((failures + 1))
}

# 1. Licence and notice files.
grep -q "Version 2.0, January 2004" LICENSE || fail "LICENSE is not the Apache License 2.0 text"
grep -q "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION" LICENSE ||
  fail "LICENSE lacks the Apache terms"
grep -qF -- "$notice" NOTICE || fail "NOTICE lacks the copyright line"
grep -qF -- "BRAND.md" NOTICE || fail "NOTICE does not point to BRAND.md"
[[ -f BRAND.md ]] || fail "BRAND.md is missing"
[[ -f CONTRIBUTING.md ]] || fail "CONTRIBUTING.md is missing"
grep -q "Developer Certificate of Origin" CONTRIBUTING.md || fail "CONTRIBUTING.md does not ask for DCO sign-off"
[[ -f SECURITY.md ]] || fail "SECURITY.md is missing"
grep -qF -- "$notice" README.md || fail "README.md lacks the copyright line"
grep -q '^## Licence' README.md || fail "README.md has no Licence section"
grep -qF -- "\"copyright\": \"${notice}." apps/desktop/src-tauri/tauri.conf.json ||
  fail "tauri.conf.json bundle copyright is not the notice line"
grep -q "^License: Apache-2.0" packaging/debian/copyright || fail "debian/copyright does not license the files under Apache-2.0"
grep -q "^License: ${brand}" packaging/debian/copyright || fail "debian/copyright does not mark the brand assets"
[[ -f apps/desktop/src-tauri/icons/BRAND-ASSETS.md ]] || fail "the icons folder is not marked as brand assets"

# 2. Every manifest names the licence. Nothing is published to crates.io or
# npm from this repository.
grep -q "^license = \"${licence}\"" Cargo.toml || fail "workspace licence is not ${licence}"
grep -q '^publish = false' Cargo.toml || fail "workspace does not set publish = false"
while IFS= read -r manifest; do
  [[ $manifest == Cargo.toml ]] && continue
  if ! grep -qE "^license(\\.workspace = true| = \"${licence}\")" "$manifest"; then
    fail "$manifest does not use the ${licence} licence"
  fi
  if ! grep -qE '^publish(\.workspace = true| = false)' "$manifest"; then
    fail "$manifest can be published"
  fi
done < <(git ls-files -- 'Cargo.toml' '*/Cargo.toml')
grep -q '"private": true' apps/desktop/package.json || fail "package.json is not private"
grep -q "\"license\": \"${licence}\"" apps/desktop/package.json || fail "package.json licence is not ${licence}"

# 3. No leftover proprietary terms in first-party files. Third-party notices
# and lock files quote other projects' notices on purpose; ADRs keep history.
while IFS= read -r -d '' file; do
  case $file in
    THIRD_PARTY_NOTICES.md | Cargo.lock | apps/desktop/package-lock.json | .claude/* | docs/adr/* | docs/legal/* | scripts/check-licensing.sh) continue ;;
  esac
  [[ -f $file ]] || continue
  if grep -qE -- 'LicenseRef-Proprietary|All rights reserved' "$file"; then
    fail "$file still carries a proprietary notice"
  fi
done < <(git ls-files -z --cached --others --exclude-standard)

# 4. SPDX lines near the top of every first-party source file. ts-rs writes
# apps/desktop/src/bindings/ and the drift check keeps them as generated.
is_brand() {
  local f
  for f in "${brand_files[@]}"; do [[ $1 == "$f" ]] && return 0; done
  return 1
}
while IFS= read -r -d '' file; do
  case $file in
    apps/desktop/src/bindings/* | .claude/*) continue ;;
  esac
  [[ -f $file ]] || continue
  top=$(head -n 5 -- "$file")
  want=$licence
  if is_brand "$file"; then want=$brand; fi
  if [[ $top != *"SPDX-FileCopyrightText: 2026 ${holder}"* || $top != *"SPDX-License-Identifier: ${want}"* ]]; then
    fail "$file lacks the SPDX lines (${want})"
  fi
done < <(git ls-files -z --cached --others --exclude-standard -- \
  '*.rs' '*.ts' '*.tsx' '*.js' '*.mjs' '*.cjs' '*.css' '*.py' '*.sh' '*.html')

if ((failures > 0)); then
  echo "check-licensing: ${failures} problem(s)" >&2
  exit 1
fi
echo "check-licensing: passed"
