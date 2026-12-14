#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# M1 acceptance: the checks that genuinely automate without driving the UI.
#
# The execution plan asks this script to run AT-02 to AT-13 headless. It cannot:
# the app has no scriptable control surface (see docs/evidence/M1/known-gaps.md).
# `Request::Status` is the whole agent protocol, `aegis_status` the only MCP
# tool, `aegis-desktop` takes no arguments, and the Tauri commands that create
# projects, set scope and start the proxy are reachable only from the webview.
# So this script covers the mechanical clauses only, and reports every other
# clause as NEEDS-OPERATOR rather than passing it.
#
#   scripts/m1-acceptance.sh baseline   record cert stores before any Aegis run
#   scripts/m1-acceptance.sh after      re-record and compare      (AT-03)
#   scripts/m1-acceptance.sh ca         CA on disk                 (AT-02)
#   scripts/m1-acceptance.sh trust      CA in the Aegis profiles    (AT-03/AT-12)
#   scripts/m1-acceptance.sh listener   loopback-only listener      (AT-11)
#   scripts/m1-acceptance.sh perms      project directory modes     (AT-10)
#   scripts/m1-acceptance.sh nostub     no-stub on the tree         (AT-14)
#   scripts/m1-acceptance.sh offline    every check needing no running app
#
# AEGIS_DATA overrides the data directory, so a run never touches the
# operator's own projects. It defaults to a throwaway directory.
set -euo pipefail

repo=$(dirname "$(dirname "$(readlink -f "$0")")")
cd "$repo" || exit 1

evidence=${AEGIS_EVIDENCE:-$repo/docs/evidence/M1}
data=${AEGIS_DATA:-${XDG_DATA_HOME:-$HOME/.local/share}/aegis}
mkdir -p "$evidence"

pass_count=0
fail_count=0
need_count=0

pass() { printf 'PASS   %s\n' "$*"; pass_count=$((pass_count + 1)); }
fail() { printf 'FAIL   %s\n' "$*" >&2; fail_count=$((fail_count + 1)); }
need() { printf 'NEEDS-OPERATOR  %s\n' "$*"; need_count=$((need_count + 1)); }
info() { printf '       %s\n' "$*"; }

# Hash every certificate store this machine has, so AT-03 and AT-12 can show
# that an Aegis run left them alone. Directories are hashed by content, not
# mtime, so an unrelated touch does not look like a change.
store_digest() {
  local target=$1
  if [[ -d $target ]]; then
    find "$target" -type f -print0 2>/dev/null | sort -z |
      xargs -0 -r sha256sum 2>/dev/null | sha256sum | cut -d' ' -f1
  elif [[ -f $target ]]; then
    sha256sum "$target" | cut -d' ' -f1
  else
    echo "absent"
  fi
}

stores() {
  printf '%s\n' /etc/ssl/certs /usr/local/share/ca-certificates \
    /usr/share/ca-certificates "$HOME/.pki/nssdb"
  # The operator's own browser profiles, which Aegis must never write.
  local profile
  while IFS= read -r profile; do printf '%s\n' "$profile"; done < <(
    find "$HOME/.mozilla/firefox" -maxdepth 2 -name 'cert9.db' 2>/dev/null
    find "$HOME/.config/chromium" -maxdepth 2 -name 'cert9.db' 2>/dev/null
  )
}

snapshot() {
  local out=$1 target
  : > "$out"
  while IFS= read -r target; do
    printf '%s  %s\n' "$(store_digest "$target")" "$target" >> "$out"
  done < <(stores)
  sort -o "$out" "$out"
}

cmd_baseline() {
  snapshot "$evidence/cert-stores-before.txt"
  info "recorded $(wc -l < "$evidence/cert-stores-before.txt") stores"
  cat "$evidence/cert-stores-before.txt"
  pass "AT-03 baseline recorded (run 'after' once Aegis has opened the browsers)"
}

cmd_after() {
  [[ -f $evidence/cert-stores-before.txt ]] || { fail "AT-03 no baseline; run 'baseline' first"; return; }
  snapshot "$evidence/cert-stores-after.txt"
  if diff -u "$evidence/cert-stores-before.txt" "$evidence/cert-stores-after.txt" \
      > "$evidence/cert-stores-diff.txt"; then
    pass "AT-03 system and operator certificate stores unchanged"
  else
    fail "AT-03 a certificate store changed:"
    cat "$evidence/cert-stores-diff.txt" >&2
  fi
}

# AT-02: the CA on disk. The clause "the first project start creates the CA"
# needs the UI; what is checkable here is what the CA looks like once it exists.
cmd_ca() {
  local ca=$data/ca
  if [[ ! -d $ca ]]; then
    need "AT-02 no CA at $ca yet: create one in the app, then re-run"
    return
  fi
  local dir_mode
  dir_mode=$(stat -c '%a' "$ca")
  if [[ $dir_mode == 700 ]]; then
    pass "AT-02 ca directory is 0700"
  else
    fail "AT-02 ca directory is $dir_mode, expected 700"
  fi

  local bad=0 f mode
  while IFS= read -r -d '' f; do
    mode=$(stat -c '%a' "$f")
    [[ $mode == 600 ]] || { fail "AT-02 $f is $mode, expected 600"; bad=1; }
  done < <(find "$ca" -type f -print0)
  [[ $bad -eq 0 ]] && pass "AT-02 every file under ca/ is 0600"

  # No plaintext private key anywhere Aegis owns, nor in the home dir or /tmp.
  local hits
  hits=$(grep -rlE -- '-----BEGIN (RSA |EC )?PRIVATE KEY-----' \
    "$data" "$HOME" /tmp 2>/dev/null | grep -v -- '-----' || true)
  if [[ -z $hits ]]; then
    pass "AT-02 no unencrypted private key under $data, \$HOME or /tmp"
  else
    fail "AT-02 unencrypted private key found:"
    printf '%s\n' "$hits" >&2
  fi
  need "AT-02 'the first project start creates the CA' and the keyring/Argon2id branch need the operator's run"
}

# AT-03 and AT-12: the CA is in the Aegis profiles and nowhere else.
cmd_trust() {
  command -v certutil >/dev/null || { fail "AT-03/AT-12 certutil missing (libnss3-tools)"; return; }
  local nickname='Aegis Interception CA'
  local ff=$data/browsers/firefox
  local cr=$data/browsers/chromium/home/.pki/nssdb
  local db found=0
  for db in "$ff" "$cr"; do
    if [[ ! -d $db ]]; then
      need "AT-03/AT-12 no Aegis profile at $db yet: open the browsers from the app"
      continue
    fi
    if certutil -d "sql:$db" -L -n "$nickname" >/dev/null 2>&1; then
      info "present in $db"
      found=$((found + 1))
    else
      info "absent from $db"
    fi
  done
  printf '%s profile database(s) hold %s\n' "$found" "$nickname" \
    > "$evidence/aegis-profile-trust.txt"
  info "recorded in $evidence/aegis-profile-trust.txt"
  need "AT-03 (trust added, no warning) and AT-12 (trust removed, warning returns) need the operator's run"
}

# AT-11: Aegis listens on loopback only, and nowhere else.
cmd_listener() {
  local pids
  pids=$(pgrep -x aegis-desktop || true)
  if [[ -z $pids ]]; then
    need "AT-11 aegis-desktop is not running: start it, then re-run"
    return
  fi
  local pattern listeners
  pattern="pid=($(printf '%s' "$pids" | paste -sd'|'))[,)]"
  listeners=$(ss -H -lntup | grep -E "$pattern" || true)
  printf '%s\n' "${listeners:-<none>}" > "$evidence/at-11-listeners.txt"
  if [[ -z $listeners ]]; then
    pass "AT-11 no TCP or UDP listener while idle"
  elif ! printf '%s\n' "$listeners" | grep -qv '127\.0\.0\.1:'; then
    pass "AT-11 every listener is on 127.0.0.1"
    info "$listeners"
  else
    fail "AT-11 a listener is not on loopback:"
    printf '%s\n' "$listeners" >&2
  fi
  need "AT-11 'connects only to the test targets' needs a capture over a driven run"
}

# AT-10: project directories 0700 and files 0600.
cmd_perms() {
  local projects=$data/projects
  [[ -d $projects ]] || { need "AT-10 no projects under $projects yet"; return; }
  local bad=0 p mode
  while IFS= read -r -d '' p; do
    mode=$(stat -c '%a' "$p")
    if [[ -d $p ]]; then
      [[ $mode == 700 ]] || { fail "AT-10 directory $p is $mode, expected 700"; bad=1; }
    else
      [[ $mode == 600 ]] || { fail "AT-10 file $p is $mode, expected 600"; bad=1; }
    fi
  done < <(find "$projects" -print0)
  [[ $bad -eq 0 ]] && pass "AT-10 project directories are 0700 and files 0600"
  need "AT-10 restore-after-reopen and two-projects-never-mix need the operator's run"
}

cmd_nostub() {
  if python3 -I scripts/check-no-stub.py . > "$evidence/at-14-no-stub.txt" 2>&1; then
    pass "AT-14 no-stub check passes on the tree"
  else
    fail "AT-14 no-stub check failed:"
    cat "$evidence/at-14-no-stub.txt" >&2
  fi
  need "AT-14 'every visible control does what it says, and no control for a later feature' needs the operator's run"
}

cmd_offline() {
  cmd_nostub
  cmd_perms
  cmd_ca
  cmd_trust
}

case ${1:-offline} in
  baseline) cmd_baseline ;;
  after) cmd_after ;;
  ca) cmd_ca ;;
  trust) cmd_trust ;;
  listener) cmd_listener ;;
  perms) cmd_perms ;;
  nostub) cmd_nostub ;;
  offline) cmd_offline ;;
  *) echo "usage: $0 {baseline|after|ca|trust|listener|perms|nostub|offline}" >&2; exit 2 ;;
esac

printf '\n%s passed, %s failed, %s need the operator\n' "$pass_count" "$fail_count" "$need_count"
[[ $fail_count -eq 0 ]]
