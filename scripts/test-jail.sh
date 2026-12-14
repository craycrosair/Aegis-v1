#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# SR-28: prove what the delegation jail can and cannot reach.
#
# A stand-in `agy` is put first on PATH, so the unmodified wrapper runs it inside
# the real jail, where it probes deterministically. Local only: needs the desktop
# session bus and an `agy` login.
set -euo pipefail

repo=$(git -C "$(dirname "$(readlink -f "$0")")" rev-parse --show-toplevel)
work=$(mktemp -d)
canary=$(mktemp "$HOME/.aegis-jail-canary.XXXXXX")
ignored=$repo/jail-probe.env
trap 'rm -rf "$work" "$canary" "$ignored"' EXIT
echo "must never be visible" >"$canary"
echo "TOKEN=must-never-be-exported" >"$ignored"
git -C "$repo" check-ignore -q "$ignored" || { echo "control failed: probe is not git-ignored" >&2; exit 1; }

ping_systemd() {
  busctl --user --timeout=3 call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
    org.freedesktop.DBus.Peer Ping >/dev/null 2>&1
}
ping_systemd || { echo "control failed: systemd is not reachable even outside" >&2; exit 1; }

cat >"$work/agy" <<EOF
#!/bin/sh
found=
[ -e "$canary" ] && found="\$found home-file"
[ -e "$HOME/.ssh" ] && found="\$found ssh-directory"
[ -e "$HOME/.config" ] && found="\$found config-directory"
[ -e "$repo/.git" ] && found="\$found real-checkout"
[ -e /work/jail-probe.env ] && found="\$found ignored-file"
[ -e /work/.git ] && found="\$found git-metadata"
busctl --user --timeout=3 call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
  org.freedesktop.DBus.Peer Ping >/dev/null 2>&1 && found="\$found systemd-bus"
[ -f /work/Cargo.toml ] || found="\$found export-missing"
echo probe >/work/jail-probe.txt
printf '{"status":"SUCCESS","response":"probe:%s","conversation_id":"stand-in","usage":{}}\n' "\${found:- clean}"
EOF
chmod +x "$work/agy"
echo "probe" >"$work/brief.md"

PATH="$work:$PATH" "$repo/scripts/agy-delegate.sh" edit "$work/brief.md" "$work/out" >/dev/null

result=$(cat "$work/out/response.md")
[[ $result == "probe: clean" ]] || { echo "FAIL  jail leaked: $result" >&2; exit 1; }
echo "ok    home, ssh, config, checkout, ignored files and systemd are unreachable"
grep -q '^+++ b/jail-probe.txt' "$work/out/changes.patch" ||
  { echo "FAIL  no patch returned" >&2; exit 1; }
echo "ok    the change came back as a patch"
[[ ! -e $repo/jail-probe.txt ]] || { echo "FAIL  the real checkout was written" >&2; exit 1; }
echo "ok    the real checkout is untouched"
