#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# Run a bounded task on the `agy` sub-agent inside a bubblewrap jail.
#
#   scripts/agy-delegate.sh <review|edit> <brief-file> <out-dir> [model]
#
# Why a jail: `agy --sandbox` only restricts its terminal tool. Its file tools
# were observed reading and writing outside the workspace (see ADR-0008).
#
# agy sees a disposable export of the repository (tracked + untracked files that
# are not git-ignored), never the real checkout. In `edit` mode its changes come
# back as <out-dir>/changes.patch for the lead to review and apply.
#
# Exit codes: 0 ok, 2 usage, 3 agent failed, was denied a tool, or said nothing.
set -euo pipefail

die() { echo "agy-delegate: $*" >&2; exit "${2:-2}"; }

[[ $# -ge 3 ]] || die "usage: $0 <review|edit> <brief-file> <out-dir> [model]"
mode=$1 brief=$2 out=$3 model=${4:-gemini-4-hydrogen-high}
case $mode in review | edit) ;; *) die "mode must be review or edit" ;; esac
[[ -f $brief ]] || die "brief not found: $brief"
for tool in agy bwrap xdg-dbus-proxy git python3; do
  command -v "$tool" >/dev/null || die "missing tool: $tool"
done

repo=$(git -C "$(dirname "$(readlink -f "$0")")" rev-parse --show-toplevel)
agy_bin=$(readlink -f "$(command -v agy)")
install_id=$HOME/.gemini/antigravity-cli/installation_id
runtime=${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR is not set}
[[ -n ${DBUS_SESSION_BUS_ADDRESS:-} ]] || die "no session bus (agy login lives in the keyring)"

mkdir -p "$out"
out=$(readlink -f "$out")
work=$(mktemp -d)
bus_dir=$(mktemp -d "$runtime/agy-bus.XXXXXX")
proxy_pid=
cleanup() {
  if [[ -n $proxy_pid ]]; then kill "$proxy_pid" 2>/dev/null || true; fi
  rm -rf "$work" "$bus_dir"
}
trap cleanup EXIT

# Export the repository. git-ignored files (secrets, captures) never leave.
mkdir "$work/ws"
(cd "$repo" && git ls-files -z --cached --others --exclude-standard |
  while IFS= read -r -d '' f; do
    [[ -f $f && ! -L $f ]] && cp --parents -p -- "$f" "$work/ws/"
    true
  done)

# Baseline kept outside the jail so the agent cannot rewrite it.
g() { git --git-dir="$work/base.git" --work-tree="$work/ws" "$@"; }
g init -q
g add -A -f
g -c user.name=base -c user.email=base@localhost commit -qm base --allow-empty

# Only the Secret Service is reachable on the bus (no systemd-run escape).
xdg-dbus-proxy "$DBUS_SESSION_BUS_ADDRESS" "$bus_dir/bus" --filter \
  --talk=org.freedesktop.secrets &
proxy_pid=$!
for _ in $(seq 50); do
  [[ -S $bus_dir/bus ]] && break
  sleep 0.1
done
[[ -S $bus_dir/bus ]] || die "bus proxy did not start" 3

agy_mode=accept-edits
[[ $mode == review ]] && agy_mode=plan

preamble="You are a sub-agent working in /work. Do not use the terminal: it is denied.
Use only file tools. If something is denied or unknown, say so; never invent results.
Files in /work (you may have no directory listing tool):
$(g ls-files)"

rc=0
bwrap --die-with-parent --new-session --unshare-pid --unshare-ipc --unshare-uts \
  --proc /proc --dev /dev \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin \
  --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --ro-bind /etc /etc --ro-bind-try /run/NetworkManager /run/NetworkManager \
  --tmpfs /tmp --tmpfs /home --dir "$HOME/.gemini/antigravity-cli" \
  --ro-bind "$agy_bin" /opt/agy \
  --ro-bind "$install_id" "$install_id" \
  --bind "$bus_dir/bus" "$runtime/bus" \
  --bind "$work/ws" /work --chdir /work \
  --clearenv --setenv HOME "$HOME" --setenv PATH /usr/bin --setenv LANG C.UTF-8 \
  --setenv XDG_RUNTIME_DIR "$runtime" \
  --setenv DBUS_SESSION_BUS_ADDRESS "unix:path=$runtime/bus" \
  timeout 900 /opt/agy --mode "$agy_mode" --model "$model" --output-format json \
  --print-timeout 14m -p "$preamble

$(cat "$brief")" </dev/null >"$out/raw.txt" 2>"$out/stderr.txt" || rc=$?

if [[ $mode == edit ]]; then
  g add -A -f
  g diff --cached --binary HEAD >"$out/changes.patch"
fi

# agy reports SUCCESS and exits 0 even when a tool was denied and nothing was
# produced, so check the payload itself.
python3 -I - "$out" "$rc" <<'PY' || exit 3
import json, pathlib, sys
out, rc = pathlib.Path(sys.argv[1]), int(sys.argv[2])
raw = (out / "raw.txt").read_text(errors="replace")
line = next((l for l in reversed(raw.splitlines()) if l.startswith("{")), None)
if line is None:
    sys.exit(f"agy-delegate: no JSON result (rc={rc}); see {out}")
result = json.loads(line)
(out / "response.md").write_text(result.get("response") or "")
problems = []
if rc: problems.append(f"exit {rc}")
if result.get("status") != "SUCCESS": problems.append(f"status {result.get('status')}")
if result.get("denied_actions"):
    problems.append("denied: " + ", ".join(d["action"] for d in result["denied_actions"]))
if not (result.get("response") or "").strip(): problems.append("empty response")
print(f"conversation={result.get('conversation_id')} "
      f"tokens={result.get('usage', {}).get('total_tokens')} out={out}")
if problems:
    sys.exit("agy-delegate: FAILED: " + "; ".join(problems))
PY
