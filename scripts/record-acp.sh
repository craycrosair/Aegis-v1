#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Aegis Authors
# SPDX-License-Identifier: Apache-2.0
#
# Records what a real ACP agent answers to Aegis's handshake, for the
# conformance tests in crates/aegis-agenthost/tests/conformance.rs (ADR-0043).
#
#   scripts/record-acp.sh NAME PROGRAM [ARG...]
#
# Runs PROGRAM with ARG, with an empty HOME and a minimal environment, sends
# the same `initialize` and `session/new` that Aegis sends, and writes every
# line the agent prints on stdout to
# crates/aegis-agenthost/tests/transcripts/NAME.jsonl, prefixed by the
# requests. With an empty HOME the agent is not signed in, which is the case
# the transcript records: a real agent's capabilities, auth methods and its
# answer to an unsigned session.
#
# The agent may reach the network as it starts (version checks). Nothing is
# signed in and no key is given to it. Read the transcript before committing
# it: it must hold no path, name or token of yours.
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 NAME PROGRAM [ARG...]" >&2
    exit 2
fi
name=$1
shift
if [[ ! $name =~ ^[a-z0-9-]+$ ]]; then
    echo "NAME must be lower-case letters, digits and hyphens" >&2
    exit 2
fi
program=$(command -v "$1")
shift

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/crates/aegis-agenthost/tests/transcripts/$name.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/home" "$work/cwd" "$(dirname "$out")"

# Agents written for Node find `node` on PATH.
runtime=""
if node=$(command -v node); then
    runtime=":$(dirname "$node")"
fi
env -i HOME="$work/home" PATH="$(dirname "$program")$runtime:/usr/bin:/bin" LANG=C.UTF-8 \
    python3 -I - "$out" "$work/cwd" "$program" "$@" <<'PY'
import json, subprocess, sys, threading, queue

out, cwd, program, *args = sys.argv[1:]
proc = subprocess.Popen([program, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL, cwd=cwd)
lines = queue.Queue()
threading.Thread(target=lambda: [lines.put(l) for l in proc.stdout], daemon=True).start()

record = []

def send(message):
    record.append({"to_agent": message})
    proc.stdin.write((json.dumps(message) + "\n").encode())
    proc.stdin.flush()

def answer(want_id, wait=60):
    while True:
        try:
            line = lines.get(timeout=wait)
        except queue.Empty:
            code = proc.poll()
            ended = "" if code is None else f"; the agent exited with code {code}"
            record.append({"note": f"no answer to request {want_id} within {wait} s{ended}"})
            return None
        text = line.decode("utf-8", "replace").strip()
        if not text:
            continue
        try:
            message = json.loads(text)
        except ValueError:
            record.append({"from_agent_not_json": text[:200]})
            continue
        record.append({"from_agent": message})
        if message.get("id") == want_id and "method" not in message:
            return message

# The same requests the client in crates/aegis-agenthost/src/session.rs sends.
send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
    "protocolVersion": 1,
    "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False},
    "clientInfo": {"name": "aegis", "title": "Aegis", "version": "0.12.0"}}})
init = answer(0)
if init is not None and "result" in init:
    send({"jsonrpc": "2.0", "id": 1, "method": "session/new", "params": {
        "cwd": cwd, "mcpServers": []}})
    new = answer(1)
    # As Aegis does: an agent with modes is put in one where it asks first.
    modes = ((new or {}).get("result") or {}).get("modes") or {}
    asking = ["default", "ask", "manual"]
    available = [m.get("id") for m in modes.get("availableModes", [])]
    if modes and modes.get("currentModeId") not in asking + ["plan"]:
        target = next((m for m in asking if m in available), None)
        if target:
            send({"jsonrpc": "2.0", "id": 2, "method": "session/set_mode", "params": {
                "sessionId": new["result"]["sessionId"], "modeId": target}})
            answer(2)
proc.terminate()
try:
    proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()
# Lists that describe the agent's vendor offering (its models, prices and
# slash commands) change with every release and are not protocol: left out.
# A session option in the "mode" category is protocol (Aegis watches it), so
# that one is kept.
LEFT_OUT = {"configOptions", "availableCommands"}
def trim(value):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key == "configOptions" and isinstance(item, list):
                kept = [o for o in item if isinstance(o, dict) and o.get("category") == "mode"]
                out[key] = trim(kept)
                if len(kept) != len(item):
                    out["_aegis_left_out"] = "configOptions other than modes"
            elif key in LEFT_OUT:
                out["_aegis_left_out"] = key
            else:
                out[key] = trim(item)
        return out
    if isinstance(value, list):
        return [trim(v) for v in value]
    return value

record = [trim(entry) for entry in record]

# The working folder is a temporary one; the transcript names the folder Aegis
# would use instead, so it holds no path of this machine.
with open(out, "w", encoding="utf-8") as f:
    for entry in record:
        line = json.dumps(entry, sort_keys=True).replace(cwd, "/home/op/.local/share/aegis/agent-work/p1")
        f.write(line + "\n")
print(f"wrote {len(record)} lines to {out}")
PY
