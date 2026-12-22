# ADR-0043: Aelo hosts the operator's own agents (Agent Client Protocol)

Status: **Accepted** (21 December 2026), with the conditions under "Decision record"
below, decided by the channel coordinator under the owner's delegation of product and
design calls. The independent reviewer reviews `aegis-agenthost` and the sandbox before
release. The assistant was renamed from Kiro to Aelo the same day (AWS ships a product
called Kiro); this record uses the new name.

## Context

The owner wants to "sign in with Claude so that I can chat with Claude or agy or any
other agent" from the assistant panel, and have those agents work with Aegis (F-13). Today the assistant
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
   in the window (ADR-0006). The agent reads the project its session was started in and
   no other: Aegis gives its `aegis-mcp` a random token (`AEGIS_AGENT_GRANT`) that every
   request carries, and the token ends with the session. The sandbox holds only the hosted
   agents' own socket (`$XDG_RUNTIME_DIR/aegis/hosted/aegis/agent.sock`), which refuses a
   request without a token; the socket outside agents use is not in it (T-1 and review G-1,
   since 0.12.1; before, a session changed the one shared project of the whole app). What
   the operator shares with other agents is separate and unchanged. Archiving a project ends its session;
   deleting it also removes the agent's working and private folders (T-9).
5. **No file system or terminal from Aegis.** The client advertises neither the `fs` nor
   the `terminal` capability, so the agent cannot ask Aegis to read or write files or run
   commands.
6. **The agent's own tool use waits for the operator.** Each `session/request_permission`
   becomes a card in the panel showing what the agent wants to run; nothing is approved
   by default, no "always allow" is offered, and an unanswered request is refused after
   15 minutes.
7. **A sandbox around the agent process** with bubblewrap (`bwrap`, Debian package
   `bubblewrap`, added to the `.deb`'s Depends): the agent sees a private working
   directory under the project's data folder, its own install (narrowed), private copies
   of its settings and its sign-in files (see the decision record), read-only system
   paths, and no other home files, no Aegis databases, no CA, no keyring socket, no X11
   or Wayland socket. It has its own network namespace with outbound access only. Where `bwrap`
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
- Kali needs `bubblewrap` and `passt` (both packaged on current Kali and Debian; added
  to Depends).

## Decision record (21 December 2026)

1. **Process launch.** `aegis-agenthost` is the second documented exception to the
   process ban (after ADR-0017), listed in `scripts/check-boundaries.py`. It starts only
   agents from a fixed catalogue that the operator picks in Settings: absolute path found
   on `PATH`, a fixed argument list per agent, no shell, no `npx`, no installs. The
   environment is cleared and rebuilt from a short allowlist (no `AEGIS_*`, no proxy or CA
   variables, no D-Bus, keyring, display or SSH agent variables). The sandbox's process
   group is killed when the session ends or Aegis quits.
2. **Sandbox.** `bubblewrap` and `passt` (for `pasta`) are in the `.deb`'s Depends. If
   either cannot start (missing, or the kernel refuses unprivileged user namespaces), no
   session starts and Aegis says why; there is no unsandboxed fallback. Changed after
   the independent review (`docs/evidence/reviews/ADR-0043-agenthost-review.md`):
   - **Settings are private copies (H-1).** Each agent's settings folders (`~/.claude`,
     `~/.gemini`, `~/.gemini/antigravity-cli`, `~/.codex`) are, inside the sandbox,
     folders Aegis owns under `<data>/agent-state/<project>/<agent>`, emptied when a
     session starts and ends. Its settings files are copied in at start and never
     written back, so a hook, MCP server or notify command the agent writes there never
     reaches the real settings. Its sign-in files (`.claude/.credentials.json`,
     `.gemini/oauth_creds.json`, `.codex/auth.json`) are private copies too, and in 0.12.0
     no copy is ever written back (re-reviews V-1 and W-1): an account named in a file
     can stay the same while its tokens are swapped, so Aegis cannot tell a refresh from
     another account's sign-in. When an agent changed its copy, the panel says plainly
     that the operator's own sign-in is as it was and to sign in again in a terminal if
     the agent asks. Links are not followed. Claude Code and
     Codex are pointed at the private folder with `CLAUDE_CONFIG_DIR` and `CODEX_HOME`,
     so Claude's `.claude.json` is a private copy too.
   - **Installs are narrowed (H-2).** The agent's program is bound by itself, or its npm
     package folder (`…/node_modules/<package>`), never the npm prefix; a script's
     interpreter (`#!/usr/bin/env node`) is bound by its own install folder when it is
     not under `/usr`. A bind that is the home folder or above it, holds or sits above
     Aegis's data folder, or holds or sits inside `~/.ssh`, `~/.gnupg`, cloud and
     container credentials, the keyring or browser profiles is refused with a message
     that says to install the agent somewhere of its own. `aegis-mcp` is bound as a
     single file, not its folder.
   - **The socket folder is read-only (M-1).** Connecting to Aegis's agent socket needs
     no write access; the agent cannot remove or replace the socket.
   - **Own network namespace (M-2).** The agent has its own network namespace (`bwrap
     --unshare-net`), and `pasta` (from `passt`) gives it outbound connections and DNS
     through the host (`--config-net --no-map-gw`, no ports forwarded either way, DNS
     on `169.254.1.53`). It cannot reach the host's loopback interface by address or
     through the gateway, nor abstract Unix sockets: Aegis's proxy listener, the X
     server, local databases and other local services are out of reach. The agent is
     held (`--block-fd`) until the network is set up; if `pasta` fails, the session
     does not start. `bwrap` runs twice (since 0.12.1, owner test F2): the outer one makes
     the user and network namespaces and holds, the inner one is the sandbox. With one
     `bwrap`, a new `/dev` makes it move a normal user into a second user namespace that
     does not own the network, and `pasta` is refused ("Couldn't switch to pasta
     namespaces: Operation not permitted"); as root this does not happen, so the tests now
     also run as a normal user. **The agent can still reach the internet**, because it must reach
     its model provider. Its only view of Aegis is `aegis-mcp`.
3. **Protocol.** In-house ACP v1 client on `serde_json`. Protocol version 1 is pinned; an
   agent that answers another version is refused. Unknown capabilities and update kinds
   are ignored; unknown requests from the agent are answered "method not found".
   Conformance tests replay real handshakes recorded with `scripts/record-acp.sh`
   (`crates/aegis-agenthost/tests/transcripts/`: Gemini CLI 0.74.1 and Claude's ACP adapter
   0.118.1, not signed in; vendor model and command lists left out), and protocol
   exchanges from the published ACP v1 specification for what an unsigned agent never
   reaches (a turn's updates, permissions, cancel). agy is not published where the
   recordings were made; its transcript is to be recorded the same way on a machine
   that has it.
5. **Asking mode** (found in the recording). Claude's adapter starts a session in its
   `auto` mode, where it decides on its own tool use and would not send
   `session/request_permission`. An agent that reports session modes is therefore moved
   to one that asks first (`default`, `ask` or `manual`; `plan` also counts), with
   `session/set_mode`, before the session is used. An agent that cannot be moved is not
   started. If the agent later switches itself to another mode, Aegis switches it back,
   or ends it if that fails. Modes reported as a session option in the `mode` category
   (`configOptions`, `session/set_config_option`, `config_option_update`) are handled the
   same way (review M-3); the Claude adapter reports its mode both ways.
   **What the modes are for (review M-3).** Anything the agent does inside its sandbox is
   contained by the sandbox; everything that touches Aegis goes through `aegis-mcp` and
   its approval cards. Asking modes are a further layer where an agent has them. An
   agent with no modes is started, and the panel says plainly that it decides for itself
   when to ask, that its tools run only inside the sandbox, and that anything touching
   Aegis still needs approval.
6. **Finding agents.** Programs are looked for on `PATH` and then in the user's usual
   install folders (`~/.local/bin`, `~/.npm-global/bin`, `~/bin`, `/usr/local/bin`), which a
   window started from the desktop menu often lacks on its `PATH`. Only the catalogue's
   fixed program names are looked for.
7. **Name.** The panel is Aelo; the agent picker shows each agent by its own name.
8. **Cards and limits (review L-1, L-2, I-1).** A permission card shows the tool's whole
   title and input, scrollable; a request whose title and input exceed 64 KiB is refused
   rather than shown in part. At most 1 MiB per message and 32 waiting messages are
   accepted from an agent, and one reply keeps at most 256 KiB in the chat, then says
   the rest was dropped. An agent that ends on its own is tidied up as a Stop would:
   its sandbox, network helper, private folder and access to the project are ended. The
   real-sandbox tests are skipped, with a printed reason, only where `bwrap` or `pasta`
   is not installed; where they are installed but cannot run, the tests fail.

9. **Sandbox check.** Aelo's options ("Your agents") has a Check the sandbox button. It
   really runs each step: bubblewrap and pasta are present, a sandbox starts with
   `/usr/bin/true` in it, and a second sandbox gets its own network from pasta and reads
   its own routing table (nothing contacts the internet). Both sandboxes are started by the
   same code and with the same layout as an agent's. A failed step shows what
   happened and the fix in plain words, read from the kernel's settings where one is the
   cause (`kernel.unprivileged_userns_clone`, `user.max_user_namespaces`,
   `kernel.apparmor_restrict_unprivileged_userns`). Aegis never changes a system setting
   itself; the fix is the operator's.

10. **Cloud (T-15, decided 22 December 2026).** Anything that sends project
    data off this machine counts as cloud. A hosted agent sends what it reads to its
    provider, so it starts only in a project where "Allow cloud models" is on; until then
    the chat says so and nothing is started. Turning the setting off ends a running agent.
    A model is "on this computer" only at a loopback address or `localhost`; one at a
    private address is a cloud model (plain `http` to it stays allowed). Aegis cannot tell
    whether a program on this machine passes on what it is sent; the settings say so.
11. **pnpm (T-17).** pnpm puts a shell script on `PATH` that names the program inside its
    `.pnpm` folder. Aegis starts that program itself and binds that `.pnpm` folder
    read-only, because the package's dependencies are links into it. It holds the packages
    installed with it and nothing else. An agent that ends before it opens a session is
    reported with the last 600 characters of its error output, in the chat only; Aegis's
    log gets the kind of failure, not the agent's words.
12. **After a crash (T-18).** `agent-state` is emptied when Aegis starts, unless another
    Aegis has the same data folder open (each holds a lock on `agent-state.lock`).
13. **The install never reaches the home folder (batch 2 review).** What is bound for the
    program is compared with the home folder, Aegis's data and the folders that hold keys
    both as named and with links followed; the home folder and anything above it are
    refused, with how to install the agent instead.
14. **Leaving the asking mode (T-16).** Aegis puts the agent back while it keeps reading
    what the agent says, so a talkative agent is not ended for answering late.

## Known limits

- A turn's last streamed words can reach the chat just after the turn ends; the window
  shows them through its watch.
- An agent's own vendor extensions (Claude's `auth/status_update`, for one) are
  ignored; "not signed in" is learned from `session/new` or from the first prompt.

- Antigravity keeps a Google sign-in in the desktop keyring, which the sandbox does not
  open. Inside Aegis, `agy` works with an API key (`GEMINI_API_KEY`, with its
  `modelProvider` setting on `gemini`); a keyring sign-in shows as not signed in.
- An agent that keeps its sign-in only in the keyring has the same limit. Claude Code,
  Gemini CLI and Codex keep theirs in files, given to them as private copies that are
  never written back. A token an agent refreshes inside Aegis is not kept; if its
  provider then refuses the older token, the operator signs in again in a terminal.
- Settings changed inside Aegis (a model choice in the agent's own `/config`, say) last
  for that session only, because they are made in the private copy.
- The agent can reach any internet address; DNS goes through the host's resolver.
- Sign-in from inside Aegis, `session/load` and collapsible tool-call rows are planned
  for after 0.12.0.
