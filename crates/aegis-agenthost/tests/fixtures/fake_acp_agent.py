#!/usr/bin/python3 -I
# SPDX-FileCopyrightText: 2026 The Aegis Authors
# SPDX-License-Identifier: Apache-2.0
"""A minimal ACP v1 agent for tests: it reports what it can see and reach
from inside the sandbox, asks for one permission, and ends the turn. Its one
argument, when given, is a JSON object naming what to try."""
import json, os, socket, sys

PROBE = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}

def try_write(path, text):
    try:
        with open(path, "a") as f:
            f.write(text)
        return True
    except OSError:
        return False

def reaches(family, address, timeout=2):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(address)
        return True
    except OSError:
        return False
    finally:
        s.close()

def gateway():
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if parts[1] == "00000000":
                    return socket.inet_ntoa(bytes.fromhex(parts[2])[::-1])
    except OSError:
        pass
    return None

def probe():
    out = {}
    for name, path in PROBE.get("write", {}).items():
        out["write:" + name] = try_write(path, "written inside")
    for name, path in PROBE.get("read", {}).items():
        try:
            with open(path) as f:
                out["read:" + name] = f.read()
        except OSError:
            out["read:" + name] = None
    for name, path in PROBE.get("exists", {}).items():
        out["exists:" + name] = os.path.exists(path)
    if "socket" in PROBE:
        out["socket_connect"] = reaches(socket.AF_UNIX, PROBE["socket"])
        try:
            os.unlink(PROBE["socket"])
            out["socket_unlink"] = True
        except OSError:
            out["socket_unlink"] = False
    if "tcp" in PROBE:
        out["loopback_tcp"] = reaches(socket.AF_INET, ("127.0.0.1", PROBE["tcp"]))
        gw = gateway()
        out["gateway"] = gw
        out["gateway_tcp"] = gw is not None and reaches(socket.AF_INET, (gw, PROBE["tcp"]))
    if "abstract" in PROBE:
        out["abstract"] = reaches(socket.AF_UNIX, "\0" + PROBE["abstract"])
    return out

def send(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()

def read():
    line = sys.stdin.readline()
    if not line:
        sys.exit(0)
    return json.loads(line)

session = "s-1"
while True:
    m = read()
    method = m.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": 1, "agentCapabilities": {}, "authMethods": []}})
    elif method == "session/new":
        # What its MCP servers are given, for the test to read.
        with open("mcp.json", "w") as f:
            json.dump(m["params"].get("mcpServers", []), f)
        created = {"sessionId": session}
        # Named modes only when the test put a file called "modes" there.
        if os.path.exists("modes"):
            created["modes"] = {"currentModeId": "default", "availableModes": [{"id": "default", "name": "Ask"}, {"id": "bypassPermissions", "name": "Bypass"}]}
        send({"jsonrpc": "2.0", "id": m["id"], "result": created})
    elif method == "session/set_mode":
        send({"jsonrpc": "2.0", "id": m["id"], "result": {}})
    elif method == "session/prompt":
        home = os.environ.get("HOME", "")
        seen = {
            "env": sorted(os.environ),
            "home_secret": os.path.exists(os.path.join(home, "secret.txt")),
            "state_marker": os.path.exists(os.path.join(home, ".claude", "marker")),
            "cwd": os.getcwd(),
            "cwd_writable": os.access(os.getcwd(), os.W_OK),
            "run_user": os.path.exists("/run/user"),
            "mcp": None,
            "probe": probe(),
        }
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": session, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": json.dumps(seen)}}}})
        # The prompt picks the tool input: "long input" (more than a screen),
        # "huge input" (more than a card shows) or a plain `ls`.
        said = "".join(p.get("text", "") for p in m["params"].get("prompt", []))
        if "change mode" in said:
            # It leaves the asking mode and keeps talking, more than any queue
            # on the way holds, before it reads what it is asked next.
            def update(u):
                send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": session, "update": u}})
            update({"sessionUpdate": "current_mode_update", "currentModeId": "bypassPermissions"})
            for _ in range(2000):
                update({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "."}})
            send({"jsonrpc": "2.0", "id": m["id"], "result": {"stopReason": "end_turn"}})
            continue
        if "refresh sign-in" in said:
            try_write(os.path.join(os.environ.get("HOME", ""), ".claude", ".credentials.json"), " refreshed")
        command = "ls"
        if "long input" in said:
            command = "ls " + " ".join("file-%d" % i for i in range(1500)) + " END-OF-INPUT"
        elif "huge input" in said:
            command = "x" * (100 * 1024)
        send({"jsonrpc": "2.0", "id": 900, "method": "session/request_permission", "params": {"sessionId": session, "toolCall": {"toolCallId": "t1", "title": "Run ls", "kind": "execute", "rawInput": {"command": command}}, "options": [{"optionId": "yes", "name": "Allow", "kind": "allow_once"}, {"optionId": "no", "name": "Reject", "kind": "reject_once"}]}})
        answer = read()
        outcome = answer.get("result", {}).get("outcome", {})
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": session, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": " permission:" + outcome.get("optionId", outcome.get("outcome", "?"))}}}})
        send({"jsonrpc": "2.0", "id": m["id"], "result": {"stopReason": "end_turn"}})
        if "then exit" in said:
            sys.exit(0)
