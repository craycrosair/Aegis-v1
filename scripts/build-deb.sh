#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Aegis Authors
# SPDX-License-Identifier: Apache-2.0
# Builds the unsigned local .deb (WP-10.3, M1). Runtime dependencies come from
# dpkg-shlibdeps on the three shipped binaries, plus certutil (libnss3-tools),
# which Aegis runs to put its CA into the dedicated browser profiles.
#
#   scripts/build-deb.sh            builds target/release/bundle/deb/aegis_<v>_amd64.deb
set -euo pipefail

repo=$(dirname "$(dirname "$(readlink -f "$0")")")
cd "$repo" || exit 1

for tool in cargo npm dpkg-shlibdeps dpkg-deb python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "build-deb: missing $tool" >&2; exit 1; }
done

npm ci --prefix apps/desktop
cargo build --release --locked -p aegis-mcp
cargo build --release --locked -p aegis-oob

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Build the desktop binary first so dpkg-shlibdeps can read it; the Tauri
# build below reuses it.
npm run --prefix apps/desktop tauri -- build --no-bundle

mkdir -p "$work/debian"
printf 'Source: aegis\n\nPackage: aegis\nArchitecture: amd64\n' > "$work/debian/control"
shlibs=$(cd "$work" && dpkg-shlibdeps -O -e"$repo/target/release/aegis-desktop" \
  -e"$repo/target/release/aegis-mcp" -e"$repo/target/release/aegis-oob" 2>/dev/null \
  | sed -n 's/^shlibs:Depends=//p')
[[ -n $shlibs ]] || { echo "build-deb: dpkg-shlibdeps found no dependencies" >&2; exit 1; }

# Debian requires gzip -9 with no timestamp, so the file is reproducible.
if [[ -f packaging/debian/changelog ]]; then
  gzip -9nc packaging/debian/changelog > target/release/changelog.gz
fi
# One manual page for each shipped program (lintian: no-manual-page).
mkdir -p target/release/man
for page in packaging/man/*.1; do
  gzip -9nc "$page" > "target/release/man/$(basename "$page").gz"
done

python3 -I - "$shlibs" "$work/overlay.json" <<'PY'
import json, os, sys
shlibs, out = sys.argv[1], sys.argv[2]
# bubblewrap and passt (pasta): the sandbox and own network namespace around
# the operator's own agents (ADR-0043).
depends = [d.strip() for d in shlibs.split(",") if d.strip()] + ["libnss3-tools", "bubblewrap", "passt"]
overlay = {"bundle": {"linux": {"deb": {
    "depends": depends,
    "recommends": ["firefox-esr", "chromium"],
    # Free software since ADR-0040 (Apache-2.0); the brand assets ship
    # unmodified under BRAND.md, which Debian treats like an upstream logo.
    "section": "net",
    "priority": "optional",
    "files": {
        "/usr/bin/aegis-mcp": "../../../target/release/aegis-mcp",
        "/usr/bin/aegis-oob": "../../../target/release/aegis-oob",
        "/usr/share/doc/aegis/copyright": "../../../packaging/debian/copyright",
        "/usr/share/doc/aegis/THIRD_PARTY_NOTICES.md": "../../../THIRD_PARTY_NOTICES.md",
        # Apache-2.0 section 4(d): the NOTICE travels with the binaries.
        "/usr/share/doc/aegis/NOTICE": "../../../NOTICE",
        "/usr/share/doc/aegis/BRAND.md": "../../../BRAND.md",
    },
}}}}
# Debian wants the changelog at usr/share/doc/<binary package>/changelog.gz.
# Tauri's own "changelog" key installs it under the product name instead
# ("Aegis"), which leaves two doc directories and lintian reporting
# no-changelog, so install the compressed file through "files" like copyright.
if os.path.exists("target/release/changelog.gz"):
    overlay["bundle"]["linux"]["deb"]["files"][
        "/usr/share/doc/aegis/changelog.gz"] = "../../../target/release/changelog.gz"
for page in sorted(os.listdir("target/release/man")):
    overlay["bundle"]["linux"]["deb"]["files"][
        f"/usr/share/man/man1/{page}"] = f"../../../target/release/man/{page}"
with open(out, "w") as f:
    json.dump(overlay, f, indent=2)
print("Depends:", ", ".join(depends))
PY

npm run --prefix apps/desktop tauri -- build --bundles deb --config "$work/overlay.json"
ls -l target/release/bundle/deb/*.deb
