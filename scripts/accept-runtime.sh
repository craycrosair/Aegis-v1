#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# Runtime acceptance on a real X11 session: AC-03 (launch, 30 s, screenshot),
# AC-05 (closed and open), AC-07 (permissions on the live socket) and AC-08 (no
# listeners). Starts and stops the app itself.
#
#   scripts/accept-runtime.sh [bin-dir] [evidence-dir]
#
# bin-dir defaults to /usr/bin, that is, the installed package.
set -euo pipefail

bin=${1:-/usr/bin}
repo=$(git -C "$(dirname "$(readlink -f "$0")")" rev-parse --show-toplevel)
evidence=${2:-$repo/target/evidence}
sock=${XDG_RUNTIME_DIR:?}/aegis/agent.sock
for tool in xdotool import ss python3; do
  command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 2; }
done
[[ -x $bin/aegis-desktop && -x $bin/aegis-mcp ]] || { echo "no binaries in $bin" >&2; exit 2; }
if pgrep -x aegis-desktop >/dev/null; then
  echo "close the running Aegis first" >&2
  exit 2
fi
mkdir -p "$evidence"

app=
cleanup() { if [[ -n $app ]]; then kill "$app" 2>/dev/null || true; fi; }
trap cleanup EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*" >&2; exit 1; }

# One MCP session: handshake, call aegis_status, print "<ms> <result json>".
call_status() {
  python3 -I - "$bin/aegis-mcp" <<'PY'
import json, subprocess, sys, time
p = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def send(message):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    p.stdin.flush()
send({"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25",
      "capabilities": {}, "clientInfo": {"name": "accept", "version": "0"}}})
p.stdout.readline()
send({"method": "notifications/initialized"})
started = time.monotonic()
send({"id": 2, "method": "tools/call", "params": {"name": "aegis_status", "arguments": {}}})
reply = json.loads(p.stdout.readline())
print(round((time.monotonic() - started) * 1000), json.dumps(reply["result"], sort_keys=True))
p.stdin.close()
p.wait(timeout=5)
PY
}

tree() {
  local pid=$1 child
  echo "$pid"
  for child in $(pgrep -P "$pid" || true); do tree "$child"; done
}

read -r ms result < <(call_status)
echo "      closed: ${ms} ms $result"
[[ $result == *app_not_running* && $ms -lt 2000 ]] || fail "AC-05 app closed"
pass "AC-05 closed: app_not_running in ${ms} ms"

"$bin/aegis-desktop" >"$evidence/app.log" 2>&1 &
app=$!
window=$(timeout 20 xdotool search --sync --all --onlyvisible --pid "$app" --name '^Aegis$' | head -1) ||
  fail "AC-03 no window appeared"
sleep 30
kill -0 "$app" 2>/dev/null || fail "AC-03 the app exited"
pass "AC-03 running with a window after 30 s"
import -window "$window" "$evidence/aegis-window.png"
echo "      screenshot: $evidence/aegis-window.png"

read -r ms result < <(call_status)
echo "      open: ${ms} ms $result"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$repo/Cargo.toml" | head -n 1)
echo "$result" | python3 -I -c '
import json, sys
version = sys.argv[1]
r = json.load(sys.stdin)
assert not r.get("isError")
s = r["structuredContent"]
assert sorted(s) == ["app_version", "contract_version", "shared_project"], s
assert s["app_version"] == version and s["shared_project"] is None, s
' "$version" || fail "AC-05 app open"
pass "AC-05 open: version returned, only the three expected fields"

modes="$(stat -c '%a' "$(dirname "$sock")") $(stat -c '%a %F' "$sock")"
[[ $modes == "700 600 socket" ]] || fail "AC-07 live socket permissions: $modes"
pass "AC-07 live directory 700, socket 600"

pids=$(tree "$app")
echo "      process tree: $(for p in $pids; do ps -o comm= -p "$p"; done | tr '\n' ' ')"
pattern="pid=($(echo "$pids" | paste -sd'|'))[,)]"
listeners=$(ss -H -lntup | grep -E "$pattern" || true)
[[ -z $listeners ]] || fail "AC-08 listeners: $listeners"
pass "AC-08 no TCP or UDP listener"
connections=$(ss -H -tunp | grep -E "$pattern" || true)
[[ -z $connections ]] || fail "network connections: $connections"
pass "no TCP or UDP connection either"

# A normal close (what the window's close button sends) must exit and remove the
# socket. Targets this window only; no keystrokes are injected into the desktop.
python3 -I - "$window" <<'PY'
import ctypes, sys
x = ctypes.CDLL("libX11.so.6")
x.XOpenDisplay.restype = ctypes.c_void_p
x.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
x.XDefaultRootWindow.restype = ctypes.c_ulong
x.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
x.XInternAtom.restype = ctypes.c_ulong
x.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
x.XFlush.argtypes = [ctypes.c_void_p]
class ClientMessage(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", ctypes.c_int),
                ("display", ctypes.c_void_p), ("window", ctypes.c_ulong),
                ("message_type", ctypes.c_ulong), ("format", ctypes.c_int),
                ("data", ctypes.c_long * 5)]
class Event(ctypes.Union):
    _fields_ = [("message", ClientMessage), ("pad", ctypes.c_long * 24)]
display = x.XOpenDisplay(None)
event = Event()
event.message.type = 33  # ClientMessage
event.message.window = int(sys.argv[1])
event.message.message_type = x.XInternAtom(display, b"_NET_CLOSE_WINDOW", 0)
event.message.format = 32
event.message.data[1] = 2  # requested by a tool on the user's behalf
x.XSendEvent(display, x.XDefaultRootWindow(display), 0, (1 << 19) | (1 << 20), ctypes.byref(event))
x.XFlush(display)
PY
timeout 10 tail --pid="$app" -f /dev/null || fail "the app did not exit when its window was closed"
wait "$app" || fail "the app exited with an error"
app=
[[ ! -e $sock ]] || fail "the socket was left behind"
pass "window close: clean exit, socket removed"
read -r ms result < <(call_status)
[[ $result == *app_not_running* && $ms -lt 2000 ]] || fail "after close: $result"
pass "after close: app_not_running again"
