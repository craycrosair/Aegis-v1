#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# Exercise public-address behaviour with no real network: the tests run in a new
# network and mount namespace where "public" addresses live on loopback and
# /etc/hosts is a test file. Needs unprivileged user namespaces (Kali), or run
# with AEGIS_NETNS_SUDO=1 where they are restricted (CI runners).
set -euo pipefail

repo=$(dirname "$(dirname "$(readlink -f "$0")")")
cd "$repo"

# Build outside the namespace, then run the test binary inside it.
binary=$(cargo test -p aegis-net --test public_address --locked --no-run --message-format=json |
  python3 -I -c '
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("reason") == "compiler-artifact" and message["target"]["name"] == "public_address":
        print(message["executable"])
')
[[ -x $binary ]] || { echo "test-netns: test binary not found" >&2; exit 1; }

hosts=$(mktemp)
trap 'rm -f "$hosts"' EXIT
cat >"$hosts" <<'HOSTS'
127.0.0.1 localhost
93.184.216.34 hosts-public.test
93.184.216.34 hosts-mixed.test
10.1.2.3 hosts-mixed.test
HOSTS
chmod 644 "$hosts"

if [[ ${AEGIS_NETNS_SUDO:-0} == 1 ]]; then
  enter=(sudo unshare --net --mount)
else
  enter=(unshare --user --map-root-user --net --mount)
fi

# $1 and $2 are expanded by the inner shell.
# shellcheck disable=SC2016
"${enter[@]}" bash -euc '
  ip link set lo up
  ip addr add 93.184.216.34/32 dev lo
  ip addr add 93.184.216.35/32 dev lo
  ip -6 addr add 2606:4700:4700::1111/128 dev lo nodad
  mount --bind "$1" /etc/hosts
  "$2" --ignored --test-threads=1
' netns "$hosts" "$binary"
