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

## Re-review of the fixes: `24ee815` and merge `4143db5` (2026-12-21)

- Reviewed: the whole agent host as it stands at `4143db5` on
  `claude/project-thread-kacl8s` (`dfb3f51`, `180a5fd`, `f5a0544`, the fixes in `24ee815`,
  and the engine pieces restored in the merge with `765j5h` `de08663`). Installed here
  for the real-sandbox runs: `bubblewrap` and `passt` (both in the `.deb`'s Depends).

### Verdict

**Releasable.** H-1, H-2, M-1 and M-2 are closed, and I confirmed each by running my
probe agent again in the real sandbox laid out by the host's own `Launch`. M-3 is handled
and described honestly in the ADR. L-1, L-2 and I-1 are fixed. One new Low finding (V-1)
is below; it does not block release.

| Finding | Status | Evidence |
|---------|--------|----------|
| H-1 High | Fixed | Settings folders are private copies under `<data>/agent-state/<project>/<agent>`, filled at start, emptied at start and end, never written back; `CLAUDE_CONFIG_DIR` and `CODEX_HOME` point the agents there. My probe wrote to `~/.claude/settings.json`, `~/.claude.json` and `~/.claude/.claude.json` inside the sandbox; on the host all three were unchanged. Only the sign-in files are real (see V-1). |
| H-2 High | Fixed | The npm-prefix-in-home layout now binds only `…/node_modules/@agentclientprotocol/claude-agent-acp`; the probe could not see `~/secret.txt` in either layout. Any bind that is or holds the home folder, touches Aegis's data folder, or touches `~/.ssh`, `~/.gnupg`, cloud, container, keyring or browser folders is refused with a message; a script's interpreter is bound by its own install folder. `aegis-mcp` is bound as one file. |
| M-1 Medium | Fixed | The socket folder is `--ro-bind`; the probe's unlink failed with "Read-only file system" and the host's socket stayed. The connection itself still works (covered by the crate's sandbox test). |
| M-2 Medium | Fixed | `--unshare-net` plus `pasta --config-net --no-map-gw` with no forwarded ports, the agent held by `--block-fd` until the network is up, and no session if `pasta` fails or is missing. From inside: a host listener on `127.0.0.1` and one on `0.0.0.0` reached through the host's own address both refused; an abstract socket on the host refused; no `/tmp/.X11-unix`, no `DISPLAY`; `/etc/resolv.conf` points at pasta's DNS forwarder only. The agent still reaches the internet, as documented. |
| M-3 Medium | Handled | Modes are set and watched both as session modes and as `configOptions` in the `mode` category (`session/set_config_option`, `config_option_update`), switched back or the agent ended. An agent with no modes starts with a plain notice; ADR-0043 item 5 now says what asking modes are and are not, and that the sandbox and `aegis-mcp` approvals are the controls. |
| L-1 Low | Fixed | The card shows the whole title and input; a request over 64 KiB is refused rather than shown in part. |
| L-2 Low | Fixed | At most 1 MiB per agent message and 32 waiting (a compile-time check keeps the product under 64 MiB); a reply keeps at most 256 KiB in the chat. |
| I-1 Info | Fixed | The real-sandbox test skips only when `bwrap` or `pasta` is not installed and fails when they are installed but cannot run; an agent that ends on its own is tidied up like a Stop (sandbox, `pasta`, private folder, sharing). |

**Restored engine pieces.** `ai_chat_cancel` ends the project's permission cards and
sends `session/cancel`; `ai_agent_stop` and the new "ended on its own" path share one
`end_hosted`, which stops the session (process group, `pasta` by checked name, private
folder), drops waiting cards, puts the earlier sharing back and audits the stop, and
ignores a stale end for a session that has already been replaced. `ai_agents_stop_all`
stops every hosted agent at quit.

### V-1 (Low): the real sign-in files can be replaced

The sign-in files (`.claude/.credentials.json`, `.gemini/oauth_creds.json`,
`.codex/auth.json`) are the operator's real files, bound read-write so a token refresh
is kept. My probe appended to `.claude/.credentials.json` inside the sandbox and the
host file changed. A prompt-injected agent can therefore write another account's
token there; the next time the operator runs that agent in a terminal, outside any
sandbox, it works under that other account, and whatever the operator does with it
goes to an account someone else controls. Nothing in the file runs, so this is not an
escape, and it needs the operator not to notice a changed account.

Fix direction: give the agent a private copy of the sign-in file and copy it back at
the end only when it still names the same account (or only its token fields changed);
otherwise, add it to ADR-0043's Known limits.

Tests: `cargo test --no-fail-fast --workspace --exclude aegis-desktop` at `4143db5`, with
`bubblewrap` and `passt` installed: 730 passed, 0 failed. `cargo clippy -D warnings` on
`aegis-agenthost` and `aegis-core`: clean. `check-boundaries.py`: passed (17 crates). My
probe was a scratch test (not committed).

## Re-check of V-1 (`7c346e2` on `claude/project-thread-kacl8s`, tip `790e4d4`)

Reviewed 21 Dec 2026, read-only. **V-1 is fixed for Claude Code; a narrower form stays
for Codex and Gemini CLI (W-1, Low).** Agent hosting stays releasable.

What changed, checked in the code and in the real sandbox (bubblewrap 0.9.0, pasta):

- No real file under home is bound read-write any more. Each sign-in file is copied
  (regular files of at most 1 MiB, never through a link) into the session folder, 0600,
  and the agent signs in from that copy. The crate's real-sandbox test passed here: the
  agent wrote to its sign-in file inside, and the operator's
  `.claude/.credentials.json` stayed `{}`; `stop()` reported one plain notice. All
  `aegis-agenthost` tests pass (20 + 13 + 1).
- At session end `SignIn::finish` writes the copy back only if the real file is unchanged
  since the start and the copy names the same account, by a new 0600 file created with
  `O_EXCL` and renamed over the real one. Claude Code's file names no account, so it is
  never written back. A changed real file wins. A symlinked real file is never copied in.
- If the agent swaps its copy for a link between the check and the read, Aegis reads some
  other file as the copy, but it only ever writes bytes that parse as the same account,
  which the agent could have written itself. No new reach.

### W-1 (Low): the account check does not cover the tokens that are used

`account()` compares, for Codex, `tokens.account_id`, the `sub` and `email` claims of
`tokens.id_token` (read without checking the signature) and `OPENAI_API_KEY`; for
Google, the `id_token` claims and `refresh_token`. It does not compare the tokens the CLI
actually sends. Scratch test (not committed), calling `SignIn::finish` directly:

- **Codex:** original `account_id` and `id_token` kept, `access_token` and
  `refresh_token` replaced with another account's: **written back with no notice**. The
  operator's next `codex` in a terminal then runs on the substituted tokens, and its next
  refresh makes the file another account's for good. This is V-1 unchanged for Codex.
- **Gemini CLI:** same `refresh_token` and `id_token`, `access_token` replaced and
  `expiry_date` pushed far ahead: **written back with no notice**. The substituted access
  token is used until it is refused; the refresh token is still the operator's, so this
  window is bounded by that token's own life.

Fix: there is little to gain from writing back at all. Google keeps its refresh token, so
the operator's own file keeps working without the copy. For Codex, either never write back
(as for Claude Code, at the cost of signing in again if its refresh token rotates), or
also require the same `refresh_token` and the same account claims inside `access_token`.
I suggest "never write back" for all three in 0.12.0, which removes the comparison code
too. Severity stays Low: it needs a prompt-injected agent, Codex and Gemini are marked
"not yet verified with Aegis", and nothing runs from the file.

Info: because Claude Code's refreshed sign-in is always dropped, an operator whose
refresh token was rotated inside the session will be asked to sign in again in a
terminal; the notice says so.

## Re-check of W-1 (`79817bd` on `claude/project-thread-kacl8s`)

Reviewed 21 Dec 2026, read-only. **W-1 is fixed; agent hosting is releasable with no
open finding from these reviews.**

- `signin.rs` now only compares: at session end, if the agent's private copy differs from
  the bytes copied in (or is gone), the operator is told that their own sign-in file is as
  it was and to sign in again in a terminal if the agent asks. No code path in
  `aegis-agenthost` writes to the real file any more (searched: no `rename`, `write` or
  `copy` aimed at `SignIn::real` outside tests). The catalog lists plain paths for all
  three agents; the account parsing is gone.
- Test `a_changed_sign_in_is_never_written_back` covers both a refresh and a token swap
  under the same account id (my W-1 case). The real-sandbox test passed here (bubblewrap
  and pasta installed; nothing skipped).
- `aegis-core`, `aegis-agenthost`, `aegis-redact` and `aegis-model` at `79817bd`:
  257 passed, 0 failed, 0 ignored.
- Cost, as accepted by the coordinator: when an agent refreshes a rotating sign-in inside
  Aegis, the operator signs in again in a terminal. The notice says so.

`790e4d4` is a one-line VALIDATION status change and changes no code.

## Sandbox check in "Your agents" (`58591a3` on `claude/project-thread-kacl8s`)

Reviewed 21 Dec 2026, read-only. **Releasable, with one Low (C-1) on the advice text.**

- **Runs only on the operator's press.** `SandboxCheck` calls `ai_agent_sandbox_check`
  from the button's `onClick` only, never on mount; the button is disabled while a check
  runs. The command is declared, registered and granted like the others.
- **No escalation.** It runs the fixed binaries `/usr/bin/bwrap` and `/usr/bin/pasta`
  with fixed arguments and a cleared environment: `--unshare-user --unshare-pid
  --unshare-net --die-with-parent --new-session`, `/usr` read-only, its own `/proc` and
  `/dev`, and only `/usr/bin/true` or `/usr/bin/cat /proc/net/route` inside. Nothing from
  the page or a project reaches the argument list. Processes are `kill_on_drop`, so a
  timeout (10 s per step) leaves nothing running, and pasta is ended in every case. It
  reads three `/proc/sys` files to explain a failure and writes none: it never changes a
  system setting.
- **Writes only to its own folder.** The scratch folder is
  `<data>/agent-state/check` (0700), wiped before and after; it holds only pasta's pid
  file. Project ids are UUIDs and agent session folders are
  `agent-state/<uuid>/<agent>`, so `check` can never be a session's folder. The sandbox
  itself has no writable bind.
- **Audited** as `agent_sandbox_check`, Ok only when every step passed.
- Tests run here, with bubblewrap and pasta installed (nothing skipped):
  `aegis-agenthost` 20 + 13 + 1, `aegis-core` lib 71 and `hosted` 4, Aelo UI 21. All
  pass; the crate's real check passed on this machine.

### C-1 (Low): the AppArmor fix suggests switching off a system-wide protection

When `kernel.apparmor_restrict_unprivileged_userns` is 1 (Ubuntu 24.04 and later), the
fix text offers `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, and
`/etc/sysctl.d/` to keep it. That turns the restriction off for every program on the
machine, not only for bubblewrap, and the text does not say so. A security tool should
not steer its user towards weakening the whole host. Fix: give only the narrow route, an
AppArmor profile that lets `/usr/bin/bwrap` make user namespaces, or, if the global switch
stays, say plainly that it affects every program. The `unprivileged_userns_clone` and
`max_user_namespaces` fixes are the Debian and Kali defaults and are fine.

Info: two checks started at once (only possible from a script, since the button is
disabled while running) share the scratch folder, and one can wipe it while the other
runs; that only makes the second report a failed network step.

## Re-check of C-1 (`3ac0954` on `claude/project-thread-kacl8s`)

Reviewed 21 Dec 2026, read-only. **C-1 is fixed; the sandbox check is releasable** (for
0.12.1).

- Where `kernel.apparmor_restrict_unprivileged_userns` is 1, the fix now leads with an
  AppArmor profile for `/usr/bin/bwrap` (`userns,` in an unconfined profile, plus a
  `local/bwrap` include) and the command to load it. The sysctl comes second and says it
  "removes this protection for every program on this computer, not only bubblewrap".
  The one-line profile as printed parses: `apparmor_parser -Q -T -K` accepted it here,
  and so did the same profile on several lines (AppArmor 4 parser installed on the review
  machine for this check).
- Checks now run one at a time (`SANDBOX_CHECK`, an async mutex in the engine), so two
  presses or two scripted calls no longer share the scratch folder at once; test "two
  checks at once both pass".
- Tests run here: `aegis-agenthost` 20 + 13 + 1 (real sandbox, nothing skipped),
  `aegis-core` `hosted` 4; all pass.

Info: an unconfined profile that grants `userns` to bubblewrap lets any local program get
a user namespace by starting it through bubblewrap. That is narrower than the sysctl, but
wider than "bubblewrap alone" suggests. Saying so in one clause would make the trade-off
plain.
