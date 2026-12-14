---
name: aegis-ipc-mcp-review
description: Use when changing or reviewing the Aegis MCP bridge, the agent Unix socket, MCP tools, a Tauri command, a capability or CSP setting, rendering of captured data, or anything about agent permissions or approvals.
---

# Aegis boundary review: agent and WebView

Authority: ADR-0005, ADR-0006, `docs/MCP_INTEGRATION.md`, threat model W1, W2,
M1 to M8, specification S-06, S-07, S-11, S-12.

## Agent side

- Tools are the contract v1 set in `docs/MCP_INTEGRATION.md` ("Built so far"):
  reads of the one shared project, masked, and proposals. Another needs an
  authorised work package.
- `aegis-mcp` depends on `aegis-model` and `aegis-ipc` only: no network, database
  or engine path.
- No socket message can approve, change scope or widen access.
- Frames stay size-limited; unknown fields and message types are rejected; the
  peer UID is checked on both ends; every agent call is audited without content.
- Approvals: given only in the Aegis window, single use, bound to the digest of
  the exact request shown; the send still passes the scope gate. MCP elicitation and
  Claude Code hooks are not approval. Never describe this as an OS boundary.

## Desktop side

- A new command needs entries in `apps/desktop/src-tauri/build.rs`,
  `capabilities/main.json` and `apps/desktop/src-tauri/tests/security_config.rs`.
  No plugin or core permissions.
- Commands name their project; the backend keeps no current project.
- Rust decides. The frontend may format, never authorise or validate scope.
- Captured or agent-supplied text is rendered as text. No
  `dangerouslySetInnerHTML`, iframes or remote content; CSP stays strict.
- Slow work runs off the UI thread; a late reply for another project is ignored.

## Prove it

`cargo test -p aegis-mcp -p aegis-desktop`, `npm test` in `apps/desktop`,
`python3 -I scripts/check-boundaries.py .`, `scripts/accept-runtime.sh`.
