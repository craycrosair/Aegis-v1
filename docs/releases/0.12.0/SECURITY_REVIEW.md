# Aegis 0.12.0: trust, agent boundary and Kiro (security review)

> Note, 21 December 2026: the assistant and mascot this record calls Kiro is now named **Aelo**. The owner renamed it because AWS ships an AI agent called Kiro. The record keeps its original wording.

Owner of this record: the Trust and Kiro agent, branch `claude/project-thread-kacl8s`.
Scope: findings F-01 (redaction), F-06 (scope wording), F-12 (reactive approvals),
F-13 (Kiro chat) and the approval integrity items of the 0.12.0 brief. An independent
review of the redaction boundary is requested in `VALIDATION.md`.

## 1. Data flow to models and agents

```
captured exchange ──► aegis-store (raw, unchanged)
                          │
                          ▼
         aegis-core/src/ai.rs  Tools::{exchange_text, search, repeater_list}
                          │      context_text (editor request, selected exchange)
                          │      converse (operator message), decide (result report)
                          ▼
              aegis-redact  ◄── one boundary, per-project Vault (in memory)
                          │
          ┌───────────────┴────────────────┐
          ▼                                ▼
  Kiro model (local or cloud)      agent socket (Response::Text)
  via aegis-net service path        ──► aegis-mcp ──► Claude Code / agy
```

Every string that leaves for a model or an agent is produced by a tool in `ai.rs` and
passes `aegis-redact` twice: once structurally where its origin is known (a message with
its exchange's origin), once more as free text over the whole answer (`Tools::shown`)
before it is cut to fit an IPC frame. Nothing else in the engine writes to the agent
socket or a model request.

Not agent-facing, and unchanged on purpose: the operator's own views (History, Repeater,
Intercept), stored evidence, HAR and Burp exports and reports (operator evidence; a
redacted export is a follow-up for the export owner), the audit log (records actor,
action and outcome, never content). `tracing` calls in the Kiro and agent paths log no
request or response content.

## 2. Redaction (F-01)

Design: ADR-0042. References are bound to the origin a value was captured from and
resolve only in a header value, a query or a body, never in the method, path, version, a
header name, `Host` or framing headers, and never when the value holds CR, LF, NUL or a
delimiter of its place. A reference from text with no origin never resolves.

### Tests

| What it proves | Test |
|---|---|
| The owner's body (`user=admin&pass=password123`) never reaches an agent; `user=admin` stays | `aegis-redact/tests/adversarial.rs` `the_reported_case`; `aegis-core/tests/ai.rs` `request_bodies_and_response_secrets_never_reach_the_agent` |
| 21 message shapes (form with and without content type, query, fragment, Bearer, Basic, Cookie with several pairs, duplicate Cookie, Set-Cookie with attributes, X-Api-Key, session headers, nested JSON, `+json`, JSON without a content type, cut JSON, multipart, SOAP, HTML hidden input, Location, Referer fragment, text pairs, URL password), random secrets, header names in three casings | `no_shape_leaks` (256 cases per run; run at 4,000) |
| JWTs and GitHub tokens never leak from a query, JSON, prose or a header | `known_token_shapes_never_leak` |
| Redaction is stable, and resolving gives back the original bytes for the same origin | `redaction_is_stable_and_round_trips` |
| No input makes any function panic | `arbitrary_input_never_panics` |
| Same origin fills; another in-scope host, or the same host on another port, is refused; path and Host refused | `references_are_filled_in_only_for_their_own_origin`; `resolve.rs` unit tests |
| CR/LF, `;` in a cookie and `&` in a query cannot inject | `resolve.rs` `values_that_would_split_a_request_are_refused` |
| Search cannot confirm a hidden value; ordinary words still find the exchange | `request_bodies_and_response_secrets_never_reach_the_agent` |
| The serialized IPC frame holds no secret | same test, JSON frame check |
| Stored evidence is unchanged; the operator can preview what agents see | same test, `exchange` and `ai_preview_exchange` |
| A local model sees references too | `kiro_reads_the_project_and_sends_only_what_the_operator_approves` |
| Binary bodies are withheld; folded and duplicate headers, `%`-encoded names | `message.rs` unit tests |
| A hidden cookie is not hidden twice | `patterns.rs` `a_hidden_cookie_is_not_hidden_twice` |

### Response to the independent review (21 Dec 2026)

`docs/evidence/reviews/ADR-0042-redaction-review.md` found one High, two Medium, three
Low and one Info. All seven are fixed, each with a test that fails on the code reviewed
(checked against 3f05291 before the fix):

| Finding | Fix | Test |
|---|---|---|
| R-1 High: a hidden value read back after it is moved to a plainly named place, or echoed | Hiding by value (ADR-0042 item 8): every value the vault holds, and its encoded forms, hidden wherever it appears; the vault learns the newest 500 exchanges first; `open_in_repeater` keeps references, filled only on the operator's Repeater send for the tab's origin | `aegis-core/tests/ai.rs` `a_hidden_value_moved_into_repeater_cannot_be_read_back` (the reviewer's B1), `an_echoed_secret_is_hidden_even_from_an_exchange_never_read`; `lib.rs` `known_values_are_hidden_wherever_they_appear`; `known.rs` unit tests |
| R-2 Medium: missed names and formats | ADR-0042 item 9 | `aegis-redact/tests/corpus.rs` `no_shape_in_the_review_corpus_leaks`: the review's 74 shapes less the two documented limits; 16 leak before the fix, none after; unit tests in `keys.rs`, `json.rs`, `markup.rs`, `message.rs` |
| R-3 Medium: hidden characters on the approval card | The card's title, request, filled fields, origins and outcome, and every chat entry, go through `visibleText` | `aelo.test.tsx` `shows direction and invisible characters in a card as visible escapes` |
| R-4 Low: search limit before the visibility filter | The limit counts visible rows; up to 1,000 rows are read to fill it | `a_search_limit_does_not_confirm_a_hidden_value` (B2) |
| R-5 Low: strings that skipped the last pass | Tool errors, agent error frames, action status and the approved-send report pass it | `errors_for_agents_hide_known_values` |
| R-6 Low: the ten-card limit under two locks | Counted and queued under one lock | `the_card_limit_holds_under_concurrent_proposals` (a guard: the race was too narrow to fail reliably before) |
| R-7 Info: forwarding headers and absolute-form targets | References refused there (ADR-0042 item 10) | `resolve.rs` `forbidden_places_are_refused` |

### Response to the re-review (21 Dec 2026)

`docs/evidence/reviews/ADR-0042-redaction-rereview.md` confirmed R-1 to R-7 fixed and
found N-1 to N-5. All are addressed:

| Finding | Fix | Test |
|---|---|---|
| N-1 High: a secret first seen percent-encoded was matched only encoded | Its decoded form (with `+` as a space or not), and every encoding of that, is looked for under the same handle as an encoded copy | `a_secret_first_seen_encoded_stays_hidden_when_echoed_decoded` (the reviewer's reproduction; fails without the decoded forms); `known.rs` `a_value_written_percent_encoded_is_found_decoded_and_re_encoded` |
| N-2 Medium: eviction past 4,096 brought old values back | The vault never forgets; at 16,384 every redaction withholds and the chat tells the operator to restart | `many_new_values_do_not_bring_an_old_one_back` (the reviewer's reproduction); `a_full_vault_withholds_everything_and_says_so`; `lib.rs` `a_full_vault_forgets_nothing_and_withholds_everything` |
| N-3 Low: serializer and template encodings | `\u` escapes (Go and Python style), numeric HTML entities, `&apos;`, double percent-encoding | `known.rs` `serializer_and_template_encodings_are_found` |
| N-4 Low: ADR overstated the guarantee | ADR-0042 item 8 and Known limits now say exactly what is looked for and what is not | ADR text |
| N-5 Info: Repeater fill had no list; some invisible characters | Repeater lists, before Send, each hidden value a tab will fill (reference, field, origin), or why Send would be refused (`ai_references_describe`); `visibleText` also shows soft hyphen, Hangul fillers, variation selectors and other characters fonts draw as nothing | `tools.test.tsx` `lists the hidden values a tab's Send will fill in, by reference only` and `visibleText`; the N-1 test checks the engine list |
| N-6 Low (second re-check): one response fills the vault; restart does not clear it | One message may add at most 512 new values; a larger one is withheld on its own with a labelled marker and adds nothing, however often it is read; priming takes the newest exchanges first and stops at 8,192 values, so a restart clears a full vault; the marker, chat notice and ADR say so | `one_oversized_response_is_withheld_alone_and_survives_a_restart` (the reviewer's 16,500-field case, then a restart on the same data); `one_message_with_too_many_values_is_withheld_alone`; `learning_ahead_of_reads_stops_at_half_the_vault` |
| N-6 follow-up (reviewer, eaa92d2) and W-2: priming covers only the newest 500 exchanges; a read in the moments after could leak an older value | After the first priming, the rest of the history is learned in the background, newest first, until it is read or the vault holds 8,192 values; until then, model and agent reads wait (up to 15 seconds, then are told to ask again) and the panel shows "Aelo is preparing this project's redaction" with progress | `older_history_is_learned_in_the_background` (a cookie only in the oldest of 602 exchanges, echoed by the newest: hidden on the very first read; fails without the hold); `aelo.test.tsx` "shows how far Aegis has got"; the first priming marks the project as preparing before it reads anything, under the same lock as its start mark, and the learned mark and the background start move together (reviewer info item, 5be96a8): `a_read_while_the_first_priming_runs_waits`, `first_reads_arriving_together_all_wait_for_the_older_history` |

### Limits (also in ADR-0042)

Pattern matching misses a secret with an ordinary name and no recognisable shape that
has never been seen elsewhere, a pair inside an opaque encoding whose value has never
been seen, a form name encoded twice, and secrets in a body cut before the name that
marks it. Hiding by value finds the listed encodings only, skips values under 4
characters and covers the newest 500 exchanges before the first answer, then the
rest of the history in the background, up to 8,192 values, plus new ones. One
message with more than 512 values to hide is shown to models and agents only as a
marker. Past 16,384 hidden values in a session, nothing more is shown to models or
agents until a restart, which clears it. Search timing still depends on how many rows it drops. Equal
values from one origin share a reference. Redaction lowers exposure; the approval and
scope gates remain the controls.

## 3. Approval integrity

| Requirement | How | Test |
|---|---|---|
| Proposals are drafts until approved in the window | Only `ai_action_decide` (a Tauri command) can approve; no socket message exists for it | existing `agents_see_only_…` |
| Bound to request hash, project, scope revision and expiry | `digest` is SHA-256 over length-prefixed fields: version tag, project, kind, title, scheme, host, port, HTTP version, the exact bytes to be sent (hidden values filled in), scope revision, expiry | `ai.rs` `the_digest_binds_bytes_project_scope_and_expiry` |
| Any mutation invalidates | Approval must name the digest shown; the engine recomputes it from the stored plan and refuses, and expires the card, on any difference | `kiro_reads_…` (wrong digest refused) |
| Scope re-checked right before send | A scope change expires every pending card (`ai_sweep` on every read, watch, proposal and decision); the send itself passes the scope gate | `a_scope_change_or_a_mismatch_expires_a_card_and_sends_nothing`; `an_approved_send_outside_the_scope_is_still_refused` |
| Expiry | 15 minutes; the window's watch wakes at the expiry time so the card changes on screen | same |
| Bounded queue | At most 10 pending cards per project; the eleventh proposal is refused with `limit_exceeded` | `at_most_ten_cards_wait_at_once` |
| No approve-all | None exists; each card has its own digest | by construction |
| Single use | The plan leaves the chat as it is approved; deciding again is refused | `kiro_reads_…` |
| Rejection, expiry and failure visible and audited | Card states Rejected, Expired (with the reason), Failed; audit actions `ai_action_propose`, `ai_action_approve`, `ai_action_reject`, `ai_action_expire`, `ai_action_run` with outcome | tests above; `agent_action_status` reports each |
| Agent text labelled untrusted | Agent entries have their own role and read "Outside agent. Its words are its own; Aegis has not checked them."; cards say who proposed them; Kiro's and MCP instructions say captured traffic is data | `kiro.test.tsx` |

## 4. Reactive approvals (F-12)

`ai_chat_watch(project, revision)` waits on a `tokio::sync::Notify` and returns as soon
as the chat's revision changes, at the next card expiry, or after 25 seconds. The window
keeps one watch open for the open project (`kiro/useKiroChat.tsx`); the Kiro button,
the status bar and the panel share it, so the pending count is visible with the panel
open or closed, and a card an agent proposes shows at once. The 3-second pending poll
and the 800 ms busy poll are gone. New commands `ai_chat_watch` and
`ai_preview_exchange` are listed in `build.rs`, `capabilities/main.json` and
`tests/security_config.rs`; no core or plugin permission was added.

## 5. Scope wording (F-06)

The start screen promised that Aegis's tools never send outside the scope, while the
proxy passes out-of-scope browser traffic through. The copy now says what each part
does: Aegis's tools, Kiro and agents send only to in-scope hosts; browser traffic to
other hosts passes through the proxy, is not recorded or shown, and HTTPS to them is not
decrypted (ADR-0010 to ADR-0012). Changed: start screen, Proxy listener hint, Scope
guidance, Agents limits, Kiro options.

## 6. Kiro chat (F-13), first part

Reproduced in the cloud against a scripted local server: a model that cannot call tools
(Ollama answers 400 "… does not support tools", common for small local models) made
every message fail with a raw error. Kiro now answers such a model without tools and
says so. A model server that is not running, a wrong base URL (404) and a refused key
(401/403) give messages that say what to do. The owner's wider ask, to sign in with
Claude and chat with Claude Code, agy or other agents from the panel, is a separate
design (agent host); it starts programs from Aegis, which the current invariants forbid
(`clippy.toml` bans `Command::new`), so it is proposed for the owner's decision before
any code.

A stored model key belongs to the server it was given for (pre-release review K-1): saving a
model, or listing a server's models, with another provider or another scheme, host or port in
the base URL is refused unless the key is typed again or removed, and the model form says so
(`a_stored_key_does_not_follow_a_changed_base_url`; `aelo.test.tsx` "asks for the key again
when the server address moves to another host"). Another path on the same server keeps it.

## 6b. Aelo hosts the operator's own agents (F-13, ADR-0043)

The owner's ask, to chat with Claude Code, agy or another agent from the panel, is built
as ADR-0043, accepted by the coordinator under the owner's delegation, with conditions.
The independent review of `dfb3f51`, `180a5fd` and `f5a0544`
(`docs/evidence/reviews/ADR-0043-agenthost-review.md`) found the host not releasable;
the response follows the table. Re-review of all three commits and the fixes is due.

| Control | Where | Test |
|---|---|---|
| Only catalogue agents start, by absolute path, fixed arguments, no shell, no `npx`, no installs | `aegis-agenthost/src/catalog.rs`, `sandbox.rs` | `catalog.rs` unit tests; `check-boundaries.py` allows starting an agent only in `sandbox.rs` and `session.rs` |
| bubblewrap sandbox: the agent sees private copies of its settings and its sign-in files, its narrowed install, a private working folder and the socket folder (read-only), not the rest of home, not Aegis's data, not `/run/user`; own network namespace with outbound access only (pasta); environment rebuilt from an allowlist; process group, network helper and private folder ended on Stop, on quit and when the agent exits; no unsandboxed fallback | `sandbox.rs`; `session.rs` `stop`; engine shutdown | `tests/sandbox.rs` and `aegis-core/tests/hosted.rs` in the real sandbox |
| ACP v1 pinned; no file system or terminal offered; unknown requests refused | `session.rs` | `tests/conformance.rs` |
| The agent's own tool use waits for an "Allow once" card showing the whole input; "always allow" is never offered; an agent that decides on its own is moved to a mode that asks (session modes or a mode session option), or not started; an agent without modes is named as such in the panel | `session.rs` `ensure_asking`; `aegis-core/src/ai/hosted.rs` | `recorded_claude_adapter_is_moved_out_of_its_deciding_mode` (the real adapter starts in "auto"), `an_agent_whose_modes_are_a_session_option_is_moved_to_asking`, `an_agent_that_cannot_be_made_to_ask_is_not_started`, `hosted.rs` |
| The agent reads the project only through `aegis-mcp`, through the redaction boundary, and proposes only through cards | `hosted.rs` (bridge given in `session/new`) | ADR-0042 tests |
| The operator's message to the agent passes the same redaction as for models | `converse_hosted` | engine wiring; same pass as `converse` |

Response to the review (each test fails on the code that was reviewed; the probes were
run on `92eeebf` with the new stand-in agent to show it):

| Finding | Fix | Test |
|---|---|---|
| H-1 writable settings folders | Settings folders are private folders Aegis owns, emptied at start and end; settings files are copied in, never written back; only sign-in files are real and read-write; links not followed | `tests/sandbox.rs` (on the reviewed code a write to `settings.json` and a new `hooks.json` reached the real folder; now neither does, and the sign-in file is still written); `private_state_copies_settings_and_leaves_links_out`; `hosted.rs` (`state_marker` now false) |
| H-2 npm prefix in home exposes home | Install narrowed to the program file or npm package folder, interpreter by its own install; binds at or above home, around Aegis's data or the operator's keys refused with a message | `an_npm_prefix_of_home_binds_only_the_package`, `an_install_that_cannot_be_narrowed_is_refused`, `the_install_is_narrowed_to_the_package`; `tests/sandbox.rs` reads `~/.ssh`, the CA key, `aegis.db` and another home file: all unreachable |
| M-1 writable socket folder | Socket folder and `aegis-mcp` bound read-only (the file, not its folder) | `tests/sandbox.rs`: connect works, unlink and a new file fail (both succeeded on the reviewed code) |
| M-2 host network | `--unshare-net` plus pasta, outbound and DNS only, no gateway mapping, no ports; `passt` in Depends; fails closed | `tests/sandbox.rs`: host loopback TCP, the gateway and an abstract socket unreachable (loopback and abstract were reachable on the reviewed code) |
| M-3 modes | Mode session options handled like modes, changes watched both ways; ADR says the sandbox contains the agent's own tools and `aegis-mcp` approvals guard Aegis; panel names an agent without modes | `a_mode_change_reported_as_a_session_option_is_reported` (re-recorded Claude adapter transcript), `an_agent_whose_modes_are_a_session_option_is_moved_to_asking`, `an_agent_without_modes_says_so`, `hosted.rs` |
| L-1 card cut at 4,000 characters | Whole title and input shown, scrollable; over 64 KiB refused | `the_card_shows_the_whole_tool_input_and_refuses_one_too_large_to_show` |
| L-2 unbounded queue | 1 MiB lines, 32 queued, 32 events; a reply keeps 256 KiB | a compile-time bound in `rpc.rs` (64 MiB at most waiting); `requests_get_their_own_answers_and_overlong_lines_close` |
| I-1 test passes without bubblewrap; exit leaves sharing | Tests skip with a reason only without `bwrap` or `pasta` installed, fail otherwise; an agent that exits is tidied up and sharing goes back | `an_agent_that_ends_on_its_own_gives_sharing_back` |
| V-1, W-1 (re-reviews) sign-in files writable from inside; tokens swappable past an account check | Sign-in files are private copies and, in 0.12.0, never written back; when an agent changed its copy, the panel tells the operator to sign in again in a terminal if needed | `signin.rs` (a refresh and a token swap under the same account id are both kept out); `tests/sandbox.rs` (the write inside does not reach the real file); `hosted.rs` (the panel says so) |

Limits: the agent reaches the internet (it must reach its provider), so whatever it
reads, already redacted, reaches its provider; settings changed inside Aegis last one
session; Antigravity and Codex are labelled "not yet verified with Aegis" until a real
handshake is recorded (`VALIDATION.md`).

## 7. Not verified in a real window

Everything above ran in the cloud: Rust tests, the UI test suite (jsdom) and a
production web build. Not yet seen on Kali in the WebKitGTK window: the card appearing
while the panel is open, the pending count with the panel open, the preview, and the
wording. The owner's hand test of 0.12.0 is the check.
