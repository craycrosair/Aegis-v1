#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# Licensing check (D14; docs/legal/LICENSING.md). Aegis is proprietary: the
# notices must say so, no open-source licence text may appear in first-party
# files, nothing may be publishable to crates.io or npm, and every first-party
# source file carries the two SPDX lines.
set -euo pipefail

repo=$(dirname "$(dirname "$(readlink -f "$0")")")
cd "$repo" || exit 1

holder="craycrosair"
notice="Copyright (c) 2026 ${holder}. All rights reserved."
failures=0

fail() {
  echo "check-licensing: $*" >&2
  failures=$((failures + 1))
}

# 1. Notices.
grep -qF -- "$notice" LICENSE || fail "LICENSE lacks the notice line"
grep -qi "proprietary" LICENSE || fail "LICENSE does not say the software is proprietary"
grep -qF -- "$notice" README.md || fail "README.md lacks the notice line"
grep -q '^## Licence' README.md || fail "README.md has no Licence section"
grep -qF -- "\"copyright\": \"${notice}\"" apps/desktop/src-tauri/tauri.conf.json ||
  fail "tauri.conf.json bundle copyright is not the notice line"

# 2. Nothing publishable, and every manifest names the proprietary licence.
grep -q '^license = "LicenseRef-Proprietary"' Cargo.toml || fail "workspace licence is not LicenseRef-Proprietary"
grep -q '^publish = false' Cargo.toml || fail "workspace does not set publish = false"
while IFS= read -r manifest; do
  [[ $manifest == Cargo.toml ]] && continue
  if ! grep -qE '^license(\.workspace = true| = "LicenseRef-Proprietary")' "$manifest"; then
    fail "$manifest does not use the proprietary licence"
  fi
  if ! grep -qE '^publish(\.workspace = true| = false)' "$manifest"; then
    fail "$manifest can be published"
  fi
done < <(git ls-files -- 'Cargo.toml' '*/Cargo.toml')
grep -q '"private": true' apps/desktop/package.json || fail "package.json is not private"
grep -q '"license": "UNLICENSED"' apps/desktop/package.json || fail "package.json licence is not UNLICENSED"

# 3. No open-source licence text in first-party files. Third-party notices
# and lock files list other projects' licences on purpose.
osi_text='Permission is hereby granted, free of charge|Licensed under the Apache License|GNU (Lesser |Affero )?General Public License|Mozilla Public License|Redistribution and use in source and binary forms'
while IFS= read -r -d '' file; do
  case $file in
    THIRD_PARTY_NOTICES.md | Cargo.lock | apps/desktop/package-lock.json | .claude/* | docs/legal/* | scripts/check-licensing.sh) continue ;;
  esac
  [[ -f $file ]] || continue
  if grep -qE -- "$osi_text" "$file"; then
    fail "$file holds open-source licence text"
  fi
done < <(git ls-files -z --cached --others --exclude-standard)

# 4. SPDX lines near the top of every first-party source file. ts-rs writes
# apps/desktop/src/bindings/ and the drift check keeps them as generated.
while IFS= read -r -d '' file; do
  case $file in
    apps/desktop/src/bindings/* | .claude/*) continue ;;
  esac
  [[ -f $file ]] || continue
  top=$(head -n 5 -- "$file")
  if [[ $top != *"SPDX-FileCopyrightText: 2026 ${holder}"* || $top != *"SPDX-License-Identifier: LicenseRef-Proprietary"* ]]; then
    fail "$file lacks the SPDX lines"
  fi
done < <(git ls-files -z --cached --others --exclude-standard -- \
  '*.rs' '*.ts' '*.tsx' '*.js' '*.mjs' '*.cjs' '*.css' '*.py' '*.sh' '*.html')

if ((failures > 0)); then
  echo "check-licensing: ${failures} problem(s)" >&2
  exit 1
fi
echo "check-licensing: passed"
