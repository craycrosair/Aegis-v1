#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# Builds the unsigned local .deb (WP-10.3, M1). Runtime dependencies come from
# dpkg-shlibdeps on the two shipped binaries, plus certutil (libnss3-tools),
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

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Build the desktop binary first so dpkg-shlibdeps can read it; the Tauri
# build below reuses it.
npm run --prefix apps/desktop tauri -- build --no-bundle

mkdir -p "$work/debian"
printf 'Source: aegis\n\nPackage: aegis\nArchitecture: amd64\n' > "$work/debian/control"
shlibs=$(cd "$work" && dpkg-shlibdeps -O -e"$repo/target/release/aegis-desktop" \
  -e"$repo/target/release/aegis-mcp" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
[[ -n $shlibs ]] || { echo "build-deb: dpkg-shlibdeps found no dependencies" >&2; exit 1; }

python3 -I - "$shlibs" "$work/overlay.json" <<'PY'
import json, os, sys
shlibs, out = sys.argv[1], sys.argv[2]
depends = [d.strip() for d in shlibs.split(",") if d.strip()] + ["libnss3-tools"]
overlay = {"bundle": {"linux": {"deb": {
    "depends": depends,
    "recommends": ["firefox-esr", "chromium"],
    "section": "non-free/net",
    "priority": "optional",
    "files": {
        "/usr/bin/aegis-mcp": "../../../target/release/aegis-mcp",
        "/usr/share/doc/aegis/copyright": "../../../packaging/debian/copyright",
        "/usr/share/doc/aegis/THIRD_PARTY_NOTICES.md": "../../../THIRD_PARTY_NOTICES.md",
    },
}}}}
# Debian requires a changelog with the maintainer's address; it is added once
# the owner has chosen that address.
if os.path.exists("packaging/debian/changelog"):
    overlay["bundle"]["linux"]["deb"]["changelog"] = "../../../packaging/debian/changelog"
with open(out, "w") as f:
    json.dump(overlay, f, indent=2)
print("Depends:", ", ".join(depends))
PY

npm run --prefix apps/desktop tauri -- build --bundles deb --config "$work/overlay.json"
ls -l target/release/bundle/deb/*.deb
