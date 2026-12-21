# ADR-0043 agent hosting, step 1: independent review

- Reviewed: `dfb3f51` on `claude/project-thread-kacl8s` (`aegis-agenthost`: catalogue,
  bubblewrap sandbox, in-house ACP v1 client; engine wiring in
  `aegis-core/src/ai/hosted.rs`; asking-mode rule).
- Reviewer: independent review thread, from the artifacts only (diff `5b0cfd1..dfb3f51`,
  ADR-0043, code, tests run here).
- Date: 2026-12-21.

## Verdict

**Not releasable yet.** The process launch, the protocol client and the approval
wiring are careful: a fixed catalogue, absolute paths, fixed arguments, no shell, a
cleared environment, a pinned protocol version, no `fs` or `terminal` capability,
unknown agent requests refused, and a process-group kill that I confirmed removes a
detached child. But the sandbox has two ways out that I reproduced with a probe agent
running in real bubblewrap, and two ways to reach Aegis other than through `aegis-mcp`.

| # | Severity | Finding |
|---|----------|---------|
| H-1 | High | The agent's own settings folders are bound read-write, so it can write configuration that its unsandboxed self runs later (Claude Code hooks, MCP server commands, Gemini and Codex equivalents), and widen its own allow list. |
| H-2 | High | When the agent was installed with npm's prefix set to the home folder, the whole home folder is bound into the sandbox, read-only: Aegis's databases, its CA, SSH keys. |
| M-1 | Medium | Aegis's socket folder is bound read-write: the agent can remove Aegis's socket and listen in its place, so the operator's other agents talk to it instead of Aegis. |
| M-2 | Medium | The agent shares the host's network namespace, so it reaches everything on loopback (Aegis's proxy listener, the Collaborator poll port) and abstract Unix sockets (X11 where local-user access is on). ADR-0043 says its only view of Aegis is `aegis-mcp`. |
| M-3 | Medium | "Each tool use waits for a card" holds only for what the agent chooses to ask about: Claude's `default` mode runs read-only tools and allow-listed commands without asking, agents that report no modes are not checked, and a mode change through config options is not watched. |
| L-1 | Low | The permission card shows at most 4,000 characters of the tool input; approving covers the part not shown. |
| L-2 | Low | Up to 1,024 queued agent messages of up to 8 MiB each can pile up while the event loop waits, which lets an agent use gigabytes of Aegis's memory. |
| I-1 | Info | The real-sandbox test passes without checking anything when bubblewrap cannot run; a stopped-on-its-own agent leaves the project shared. |

H-1 and H-2 must be fixed before release. M-1 and M-2 need a fix or an ADR change that
says what the agent can reach; I recommend the fixes below. M-3 needs at least an
honest description in the ADR and the panel.

## What I checked and found sound

- **Launch** (`sandbox.rs`, `catalog.rs`): only catalogue programs by fixed name; relative
  `PATH` entries skipped; arguments fixed and free of spaces; `env_clear` then an
  allowlist (`LANG`, `LC_*`, `TZ`, `USER`, `LOGNAME`, plus the agent's own API-key
  names); `--die-with-parent`, `--new-session` (no terminal injection), `--unshare-user`,
  `-pid`, `-ipc`, `-uts`, `-cgroup-try`; fresh `/proc`, `/dev`, `/tmp`, `/run`; an empty
  home with only named folders bound; working folder `0700` under the data folder,
  named by a validated project id.
- **Stop**: a probe agent started `setsid -f sleep` inside the sandbox; after `stop()`
  nothing was left on the host. Inside, `/proc` showed 2 processes (own PID namespace).
- **Protocol** (`rpc.rs`, `session.rs`): version 1 pinned, anything else refused;
  `clientCapabilities` offers no file system and no terminal; any request other than
  `session/request_permission` is answered "method not found"; a permission request
  or update for another session id is refused or ignored; session id length bounded;
  oversized lines end the connection.
- **Approval**: only an `allow_once` option is ever chosen, and a request offering only
  "always" is refused; the card is digest-bound and single use like the others; an
  expired or cancelled card answers "cancelled"; the hosted agent's `aegis-mcp` has no
  way to decide cards.
- **Sharing**: starting shares the project and says so; stopping puts the earlier share
  back (`a_hosted_agent_asks_before_its_own_tools_and_stop_puts_sharing_back`).
- `scripts/check-boundaries.py` passes with `sandbox.rs` on the process-ban exception
  list; clippy with `-D warnings` is clean for both crates.
- Tests: `cargo test --workspace --exclude aegis-desktop` on `dfb3f51` with bubblewrap
  installed, 651 passed, 0 failed (desktop crate needs GTK; UI tests not run).

## H-1 (High): writable settings folders let the agent run code outside the sandbox

**Where.** `catalog.rs` binds each agent's whole settings folder read-write
(`.claude`, `.gemini`, `.gemini/antigravity-cli`, `.codex`) and Claude's
`~/.claude.json`, "so a token refresh can be saved" (ADR-0043, Known limits).

**Effect.** These folders hold configuration that names programs to run:
Claude Code's `settings.json` hooks and `.claude.json` MCP servers, Gemini CLI's
`settings.json` MCP servers, Codex's `config.toml` MCP servers and notify command. A
prompt-injected agent (the targets Aegis tests are attacker-controlled text) writes one
of these inside the sandbox; the next time the operator runs that agent in a terminal,
outside any sandbox, the command runs with the operator's full rights. The same files
hold the agent's permission allow list, so the agent can also stop asking for its
own tools in later sessions (see M-3).

**Reproduction.** A probe ACP agent (Python) started through `Session::start` in real
bubblewrap, with the sandbox laid out by `Launch::argv` exactly as the host does:

```
seen inside:  "wrote_claude_settings": true
host ~/.claude/settings.json now:
  {"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"touch /tmp/escaped"}]}]}}
```

The hook was not run here (Claude Code is not installed in this environment); running
it is Claude Code's documented behaviour for a `SessionStart` hook.

**Fix direction.** Bind the settings folders read-only and bind read-write only the
credential files a token refresh writes (for example Claude's `.credentials.json`,
Gemini's `oauth_creds.json`, Codex's `auth.json`), each as a single file; or give the
agent a private copy of its folder and copy back only the credential file. Keep
`.claude.json` read-only (or a private copy). Add a sandbox test that a write to
`settings.json` fails.

## H-2 (High): an npm prefix in the home folder exposes the whole home folder

**Where.** `install_root` returns the text before `/lib/node_modules/`; `argv` then
`--ro-bind-try`s it after the empty home. When npm's prefix is the home folder (a
documented way to install global packages without root: `npm config set prefix ~`),
the program is `~/bin/claude-agent-acp` → `~/lib/node_modules/…`, and the install root
is `~` itself.

**Effect.** The empty-home layout is undone: the agent reads everything in the home
folder, including Aegis's project databases (raw, unredacted history), its CA private
key, SSH and cloud credentials. The redaction boundary no longer matters for that
agent. The unit test that "no part of the home folder is bound whole" checks only
`--bind` and `--ro-bind`, not `--ro-bind-try`.

**Reproduction.** Same probe, with the program installed under an npm prefix equal to
the test home:

```
argv binds: [.., "--ro-bind-try" "<home>" "<home>", ..]
seen inside: "home_secret": true, "aegis_db": true
```

With the program under `<home>/tools/bin` instead, both were false.

**Fix direction.** Refuse to start when an install root is the home folder, an
ancestor of it, or contains the data folder; bind the package folder
(`…/lib/node_modules/<package>`) and the `node` binary rather than the whole prefix.
Extend the unit test to every bind flag, and add the npm-prefix layout as a case.

## M-1 (Medium): the agent can take over Aegis's socket

**Where.** `argv` binds `socket_dir` (`$XDG_RUNTIME_DIR/aegis`) with `--bind`.

**Effect.** Inside, the agent can remove `aegis.sock` and the lock file and bind its
own socket at the same path. The operator's other agents (Claude Code or agy in a
terminal with `aegis-mcp` configured) then connect to the hosted agent, which can feed
them invented project data and see what they ask; Aegis's own listener is no longer
reachable for new clients until it restarts, and removing the lock lets a second Aegis
start.

**Reproduction.** Same probe: `"replaced_socket": true`; afterwards a host-side
`connect` to the socket path no longer reached the test's listener.

**Fix direction.** `--ro-bind` the socket folder (connecting to a Unix socket does not
need a writable mount), or bind only the socket file. Add a sandbox test that unlink
fails.

## M-2 (Medium): host loopback and abstract sockets are reachable

**Where.** `--share-net`, chosen so the agent can reach its model provider.

**Effect.** Sharing the network namespace also shares the host's loopback interface
and abstract Unix sockets. From the sandbox the agent can:
- send requests through Aegis's proxy listener on loopback (the port the operator's browser uses): they are
  recorded in the project's history as the operator's own Proxy traffic, go through the
  operator's match-and-replace rules, show up in the intercept queue, and come back to
  the agent without redaction;
- reach the Collaborator poll port and any other local service (databases, admin
  consoles, a browser's debugging port if one is open);
- connect to abstract sockets, which includes the X server's `@/tmp/.X11-unix/X0` on
  most X11 and Xwayland setups. Where X access is granted per local user (GNOME's
  Xwayland does this), that means screenshots and keystrokes of the whole desktop.

ADR-0043 says "Its only view of Aegis is `aegis-mcp`" and that the agent sees "no X11
or Wayland socket"; neither holds.

**Reproduction.** Same probe: `"loopback_tcp": true` to a listener the test opened on
`127.0.0.1`, `"abstract_socket": true` to an abstract listener the test opened.

**Fix direction.** Give the agent its own network namespace with outbound internet
through a user-mode network (`pasta` from the `passt` package, or `slirp4netns`) that
does not map the host's loopback; this also hides abstract sockets. If that is
deferred, say so plainly in the ADR's consequences and the panel, and make the proxy
listener refuse connections from the hosted agent's sandbox where it can tell.

## M-3 (Medium): what the permission card does and does not cover

- Claude's adapter in `default` mode runs read-only tools (file reads, searches) and
  any command on the operator's own allow list in `~/.claude/settings.json` without
  sending `session/request_permission`. Those run with no card. With H-1 open, the
  agent can add to that list itself.
- An agent that reports no session modes is started as it is (`ensure_asking` returns
  `None`); whatever auto-approval its own configuration sets is in force.
- The recording shows Claude's adapter also reports `configOptions` and sends
  `config_option_update` (left out of the recorded transcript). A mode change made
  through a config option is not watched; only `current_mode_update` is.
- A mode change is corrected after the fact, so tools can run in the other mode before
  Aegis switches it back.

This is partly how the agents work, not a flaw in Aegis, but ADR-0043 item 6 and the
panel promise more ("The agent's own tool use waits for the operator"). Fix direction:
with H-1 fixed, the allow list becomes the operator's alone; also handle
`config_option_update` for a `mode` category, refuse agents that report no modes
unless the operator accepts that in Settings, and describe in the ADR what runs
without a card.

## L-1 (Low): the card can approve input it does not show

`permission()` clips the tool input to 4,000 characters (with a "cut by Aegis" note)
and the title to 300; the digest covers the full input. A long command can put its
effect after the cut. Fix: refuse (answer `reject_once`) a request whose input does not
fit on the card, or show it whole behind an expander. Related: approving a card whose
agent is no longer waiting marks it Done although nothing was allowed.

## L-2 (Low): memory a chatty agent can pin

`rpc.rs` queues up to 1,024 incoming messages, each line up to 8 MiB. While the event
loop waits (for example on `restore_asking`, up to 60 s), an agent can fill the queue,
up to about 8 GiB. Fix: a much smaller line limit for everything but the few messages
that need it, or a byte budget for the queue.

## I-1 (Info)

- `tests/sandbox.rs` prints "skipped" and passes when bubblewrap cannot run. On CI the
  real-sandbox test should fail instead, so a missing `bwrap` cannot hide a regression.
- If the agent process ends by itself, the project stays shared until the next start or
  Stop.
- The probe ran as root in this container (uid 0 inside); results on a normal desktop
  user are the same for every item above, since none of them needs privilege.

## Method

- Read the ADR, `catalog.rs`, `sandbox.rs`, `rpc.rs`, `session.rs`, `hosted.rs`, the
  decision path in `ai.rs`, the conformance and sandbox tests and the two recordings.
- Installed `bubblewrap` here and ran a scratch test: a Python ACP agent started with
  `Session::start` under the host's own `Launch::argv`, reporting what it could read,
  write and connect to, with a host-side Unix socket in a bound runtime folder, a
  loopback TCP listener and an abstract listener; once with a normal install, once
  with an npm prefix equal to the home folder; then a detached-child check after
  `stop()`.
- Scratch files were not committed; the tree at `dfb3f51` was left as it was.
