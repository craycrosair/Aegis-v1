# ADR-0006: Approvals happen only in the Aegis window

Status: accepted

## Decision

Agent actions are drafts. Execution needs a single-use operator approval given
in the GUI, bound to the hash of the exact requests and the scope revision.
There is no auto-approve setting and no approval message on the agent socket.

MCP elicitation is not used for approval: the client answers it, and Claude Code
supports hooks that answer elicitations without a dialog.

## Consequences

Agent-driven testing is deliberately slower. The guarantee covers the MCP
channel only, not other things a same-user process can do.
