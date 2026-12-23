# Claude Code integration (MCP)

A core deliverable: channel in WP-1, full tool set in WP-5. Implemented so far:
the transport (§1) and contract v1 ("Built so far" at the end): status, reads of
the shared project and request proposals. The rest of §2 onward is still design.

## 1. Transport

```
Claude Code ──stdio──► aegis-mcp ──Unix socket──► Aegis desktop app
```

```sh
claude mcp add --scope user aegis -- /usr/bin/aegis-mcp
```

- Protocol: MCP `2026-07-28` (stateless, `server/discover`), with `2025-11-25`
  (`initialize`) for older clients. Both are supported by `rmcp` 3.12.
- `aegis-mcp` holds no state, opens no TCP port, reads no project file.
- The socket is `$XDG_RUNTIME_DIR/aegis/agent.sock`, directory 0700, socket
  0600, peer UID checked with `SO_PEERCRED`.
- If `$XDG_RUNTIME_DIR` is unset, the agent channel stays disabled; there is no
  `/tmp` fallback. Directory owner and mode are checked without following
  symlinks. A lock file stops a second instance replacing a live socket; a stale
  socket is reported as `app_not_running`.
- Logging goes to stderr and never includes tool arguments or results.

Rationale: [ADR-0005](adr/0005-mcp-transport.md).

## 2. Permission model

Per project, set only in the Aegis window:

| Level | Agent can |
|---|---|
| `off` (default) | see that Aegis is running, and that no project is shared |
| `read` | inspect scope, history, findings, reports |
| `read_draft` | the above, plus create drafts and request their execution |

There is no level that permits execution without approval.

**The agent cannot**, because no tool or socket message exists for it: approve,
change scope, change access level or limits, add TLS exceptions, read or export
CA material, reveal redacted values, delete data, control the proxy, or open or
switch projects.

Only the project currently open **and** shared is reachable. Only in-scope
exchanges are returned unless the operator enables otherwise, judged against the
**current** scope, not the scope at capture time.

Every string sent to the agent passes through one redaction exit in `aegis-core`:
URLs, headers, bodies, analysis output, finding text, evidence notes and reports.
Structured search filters match redacted values only.

## 3. Tools (contract v0)

| Tool | Level | Result |
|---|---|---|
| `aegis_status` | any | app version, contract version, shared project or none |
| `aegis_get_scope` | read | rules and scope revision |
| `aegis_search_history` | read | summaries; filters + redacted full-text; cursor |
| `aegis_get_exchange` | read | redacted request/response; body by byte range |
| `aegis_compare` | read | diff of two redacted messages |
| `aegis_analyze` | read | passive checks over selected exchanges; sends nothing |
| `aegis_list_findings`, `aegis_get_finding` | read | findings and evidence IDs |
| `aegis_get_report` | read | redacted report |
| `aegis_create_repeater_draft` | read_draft | draft ID (from an exchange plus edits, or raw) |
| `aegis_create_operation_draft` | read_draft | bounded request set |
| `aegis_create_finding_draft` | read_draft | finding with status `draft` |
| `aegis_request_execution` | read_draft | moves a draft to `pending_approval` |
| `aegis_get_operation` | read_draft | state, and result exchange IDs when done |
| `aegis_cancel_operation` | read_draft | cancels an agent-created operation |

WP-1 ships only `aegis_status`.

Contract rules:

- Inputs and outputs have JSON Schemas; unknown input fields are rejected.
- A response stays under about 8 000 tokens (Claude Code's default ceiling is
  25 000); longer data is paged with `cursor` or byte ranges.
- Errors carry a stable code: `app_not_running`, `no_shared_project`,
  `permission_denied`, `out_of_scope`, `limit_exceeded`, `not_found`,
  `approval_required`, `invalid_input`.
- Read tools are annotated `readOnlyHint`. Annotations are hints for the client;
  Aegis enforces permissions itself.
- `tools/list` is in a fixed order.

## 4. Approval

```
draft ─► pending_approval ─► approved ─► running ─► completed | failed | cancelled
                 └─► rejected | expired
```

`aegis_request_execution` returns immediately; the agent polls.

The operator approves **only in the Aegis window**, which shows the exact bytes,
resolved destination, request count, rate, method warnings and the agent's
rationale (labelled as agent-written).

An approval is:

- bound to a SHA-256 of the final request bytes (secrets substituted) and to the
  scope revision;
- single use, expiring after 15 minutes if not started;
- not sufficient by itself: scope, DNS and rate checks still run at send time.

Opening a project cancels every `approved` or `running` operation; nothing
resumes by itself. Lowering the access level cancels the agent's pending,
approved and running operations at once.

MCP elicitation is **not** used for approval. The client answers it, and Claude
Code hooks can answer it automatically.

## 5. Untrusted content and redaction

Captured traffic is attacker-controlled and may contain instructions aimed at a
model.

- Captured text is returned inside a field marked `untrusted_content`, and server
  instructions tell the model to treat it as data. This lowers risk but does not
  remove it. The approval gate is the actual control.
- Cookies, `Authorization`, API-key headers, known token formats and password
  fields are replaced with placeholders such as `{{secret:7}}`.
- Search for agents runs on the redacted index, so it cannot probe hidden values.
- Placeholder handles are random, not sequential.
- A placeholder may appear only in header values, query values and the body,
  never in the method, path, `Host` or `:authority`.
- It resolves only if the destination origin equals the origin the secret was
  captured from. A value containing CR, LF, NUL, or a delimiter of the position
  it fills is refused.
- Substitution happens **before** approval. The approval window shows each
  secret's source exchange and field (value masked, revealable), and the approval
  hash covers the final bytes, with `Content-Length` already computed. The agent
  never sees the resolved form.
- Redaction is pattern-based and **will miss some secrets**.

## 6. Data egress

Whatever a tool returns is sent to the model provider. That is why access is per
project and starts `off`. Check that the engagement's rules permit it. Every
agent call is written to the audit log (tool, object IDs, sizes; no content).

## 7. Limit of this boundary

The permission model governs the **MCP channel**. It is not a sandbox. A process
running as your user, including a Claude Code session with shell access, can
bypass Aegis: read project databases, send requests with `curl`, or on X11
synthesise clicks. See [Threat model §6](THREAT_MODEL.md). Reduce this with
Claude Code permission rules that deny access to `~/.local/share/aegis`, and
review shell commands during engagements.

## Built so far (contract v1, gap G-1)

| Tool | Result |
|---|---|
| `aegis_status` | app version, contract version, shared project name or none |
| `aegis_project` | shared project: name, scope rules, exchange count, proxy state |
| `aegis_search_history` | one line per exchange; text, host, method, status filters; at most 50 |
| `aegis_get_exchange` | one exchange, bodies cut, secrets replaced with placeholders |
| `aegis_check_scope` | whether a URL is in scope; sends nothing |
| `aegis_propose_request` | queues a request as a card in the Aelo panel; sends nothing |
| `aegis_action_status` | waiting, approved and being sent, sent (with exchange id), failed, rejected, or expired with the reason: not decided in time, the scope changed, or the upstream proxy settings would send it another way. It names no proxy |

- **Sharing.** Agents see one project, and only after the operator chooses
  **Share with agents** in the Aelo panel. Sharing is held in memory and ends
  when the app closes. With nothing shared every read answers
  `no_shared_project`. An agent that Aelo runs itself (ADR-0043) sees the project
  it was started in, whatever is shared: its bridge sends a token with every
  request (`granted`), valid while that session runs. It gets a socket of its own
  (`aegis/hosted/aegis/agent.sock`) that refuses requests without the token; the
  outside agents' socket is not in its sandbox and takes no token.
- **Redaction (ADR-0042).** Everything an agent reads passes one boundary:
  secrets in headers, cookies, URLs, form, JSON, multipart and XML bodies, and
  known token shapes, become references such as `{{secret:k3f9a2c1mp}}`, bound
  to the origin they came from. A proposal may carry a reference in a header
  value, query or body; Aegis fills it in before the card is shown, for that
  origin only, and refuses it anywhere else. Search matches only what the agent
  could read. Pattern matching can miss a secret with an ordinary name.
- **Approval.** A proposal for an out-of-scope target is refused at once. An
  in-scope one becomes a card showing the exact request and the hidden values
  Aegis will fill in; approval is bound to a SHA-256 digest of the bytes to be
  sent, the project, the scope revision and an expiry 15 minutes out, given
  only in the Aegis window, single use, and the send still passes the scope
  gate and the project's policy. A scope change expires the card. At most 10
  cards wait at once per project. No socket message can approve, send, change scope or share a project.
- **Audit.** Every call is recorded (actor `agent`, action, outcome, time),
  without its content.
- Answers are cut to fit one 64 KiB frame. The app answers within 25 seconds, or
  says that it is still working; the bridge waits 35. While a project's older
  traffic is prepared for redaction a read waits 10 seconds, then says how far
  that is.
