#!/usr/bin/python3 -I
# SPDX-FileCopyrightText: 2026 The Aegis Authors
# SPDX-License-Identifier: Apache-2.0
"""A minimal ACP v1 agent for tests: it reports what it can see from inside
the sandbox, asks for one permission, and ends the turn."""
import json, os, sys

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
        send({"jsonrpc": "2.0", "id": m["id"], "result": {"sessionId": session}})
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
        }
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": session, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": json.dumps(seen)}}}})
        send({"jsonrpc": "2.0", "id": 900, "method": "session/request_permission", "params": {"sessionId": session, "toolCall": {"toolCallId": "t1", "title": "Run ls", "kind": "execute", "rawInput": {"command": "ls"}}, "options": [{"optionId": "yes", "name": "Allow", "kind": "allow_once"}, {"optionId": "no", "name": "Reject", "kind": "reject_once"}]}})
        answer = read()
        outcome = answer.get("result", {}).get("outcome", {})
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": session, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": " permission:" + outcome.get("optionId", outcome.get("outcome", "?"))}}}})
        send({"jsonrpc": "2.0", "id": m["id"], "result": {"stopReason": "end_turn"}})
