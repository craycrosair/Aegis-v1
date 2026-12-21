# ADR-0043: Kiro hosts the operator's own agents (Agent Client Protocol)

> Note, 21 December 2026: the assistant and mascot this record calls Kiro is now named **Aelo**. The owner renamed it because AWS ships an AI agent called Kiro. The record keeps its original wording.

Status: **Proposed, awaiting the owner's decision** (21 December 2026). Nothing in this
record is built. It relaxes a workspace invariant (a second process-launch exception
beside ADR-0017) and adds a runtime dependency, so it needs the owner's yes first.

## Context

The owner wants to "sign in with Claude so that I can chat with Claude or agy or any
other agent" from the Kiro panel, and have those agents work with Aegis (F-13). Today Kiro
talks only to model endpoints (ADR-0036), and outside agents reach Aegis only from their
own terminal through `aegis-mcp`.

Aegis must never hold a Claude, Google or other account credential, and a consumer
subscription's sign-in is not something a third-party app may offer itself. What these
agents do offer is the **Agent Client Protocol (ACP)**: an editor starts the agent as a
subprocess and talks JSON-RPC over its stdin and stdout; the agent keeps its own sign-in.
Zed and JetBrains work this way. Checked on 21 December 2026:

| Agent | How it speaks ACP | Sign-in |
|---|---|---|
| Antigravity (`agy`) | native: `agy acp` | the agent's own (`agy acp --login`, or an earlier interactive `agy` session) |
| Claude Code | adapter `@agentclientprotocol/claude-agent-acp` (Apache-2.0), on the Claude Agent SDK | the agent's own |
| Gemini CLI | native: `gemini --acp` | the agent's own |
| Codex | adapter `codex-acp` | the agent's own |
| GitHub Copilot CLI, OpenCode, Qwen Code, others | native or adapter | the agent's own |

ACP gives the client: `initialize` (capabilities, sign-in methods), `session/new` with a
working directory and **the MCP servers the agent should use**, streamed `session/update`
messages (text, tool calls, plans), `session/request_permission` before the agent's own
tool runs, `session/cancel`, and optionally `session/load`. A sign-in of type `terminal`
is run by the client as a separate interactive process of the same agent program; the
client never sees the credential.

## Proposed decision

1. **An agent host in the engine**, a new crate `aegis-agenthost`, owning the second
   process-launch exception (`#[allow(clippy::disallowed_methods)]` with a reason, as in
   `aegis-browser/src/run.rs`). It launches only programs the operator picked in Settings,
   by absolute path, with arguments as separate values and no shell.
2. **Detection, not downloads.** Settings lists known agents found on `PATH` (`agy`,
   `claude-agent-acp`, `gemini`, `codex-acp`, `copilot`, `opencode`) and the operator's own
   entries. Not installed and not signed in are shown as such, with the command to fix it.
   Aegis installs nothing and runs no `npx`.
3. **Sign-in stays with the agent.** For a `terminal` sign-in, Aegis opens a terminal
   window that runs the agent's own login and waits for it to exit; for an `agent`
   sign-in it sends `authenticate`. Aegis never reads, stores or relays the credential.
4. **The agent reaches Aegis only through `aegis-mcp`**, passed in `session/new` as a stdio
   MCP server (the installed `/usr/bin/aegis-mcp`). Everything it reads passes the
   redaction boundary (ADR-0042); everything that would touch a target is a card approved
   in the window (ADR-0006). Starting a session for a project shares that project with
   agents for the session, and says so.
5. **No file system or terminal from Aegis.** The client advertises neither the `fs` nor
   the `terminal` capability, so the agent cannot ask Aegis to read or write files or run
   commands.
6. **The agent's own tool use waits for the operator.** Each `session/request_permission`
   becomes a card in the panel showing what the agent wants to run; nothing is approved
   by default, no "always allow" is offered, and an unanswered request is refused after
   15 minutes.
7. **A sandbox around the agent process** with bubblewrap (`bwrap`, Debian package
   `bubblewrap`, added to the `.deb`'s Depends): the agent sees a private working
   directory under the project's data folder, its own install and its own sign-in folder
   (`~/.claude`, `~/.gemini`, Antigravity's), read-only system paths, and no other home
   files, no Aegis databases, no CA, no keyring socket, no X11 or Wayland socket.
   Network stays on, because the agent must reach its model provider. Where `bwrap`
   cannot create namespaces (some hardened kernels), the session does not start and says
   why; there is no unsandboxed fallback.
8. **The panel:** an agent picker beside the model picker; streamed replies; tool calls
   and plans as collapsible rows; permission and send cards as today; Cancel; per-project
   history kept for the session (ACP `session/load` where the agent offers it).
9. **Protocol code:** the client side of ACP v1 written in-house over `serde_json`
   (initialize, authenticate, session/new, prompt, update, request_permission, cancel,
   load), about the size of `aegis-ai`, so no new dependency tree is added. The official
   `agent-client-protocol` crate is the alternative if the protocol moves faster than we
   can follow; it would need its own dependency review.

## Consequences

- The API-key and local-model paths stay, as other choices in the same picker.
- Aegis now starts third-party programs. The sandbox narrows what they can touch on
  disk, but it is not a security boundary against the agent's model provider, which sees
  whatever the agent reads, already redacted by Aegis.
- Agents' own terms govern how they are used; Aegis only launches what the operator
  installed and signed in to.
- Kali needs `bubblewrap` (present on current Kali and Debian; added to Depends).

## Open points for the owner

- Approve the process-launch exception and the `bubblewrap` dependency (items 1 and 7).
- Name: AWS also ships an agentic IDE and CLI named **Kiro** (`kiro-cli`, listed among ACP
  agents). An Aegis panel called Kiro that can host other agents may confuse users and
  touches the open trademark question already in the channel's notes.
