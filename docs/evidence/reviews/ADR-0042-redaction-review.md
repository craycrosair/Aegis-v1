# ADR-0042 independent review: the agent redaction boundary and approval binding

> Note, 21 December 2026: the assistant called Kiro here is now named **Aelo**, and `apps/desktop/src/kiro/` is now `apps/desktop/src/aelo/` (`KiroPanel.tsx` is `AeloPanel.tsx`). The review keeps its original wording.

Target: `794c185ac1df4d18d768d738829b72fc1398d011` on `claude/project-thread-765j5h`
(source commit `bc1543b`, merged as `b20b63b`). Reviewed 2026-12-21, read-only,
by a reviewer session that did not write `aegis-redact` or the Kiro and agent
code. Design: ADR-0042; the author's notes: `docs/releases/0.12.0/SECURITY_REVIEW.md`.

**Verdict: NOT YET RELEASABLE.** One High and two Medium findings block the
release:

- **R-1:** a hidden value can be moved into a plainly named place and then read
  in clear, and Kiro can do it without any approval.
- **R-2:** several common credential names and formats are missed.
- **R-3:** the approval card shows the proposed request with invisible and
  direction-changing characters intact.

The approval binding itself holds. Its digest, single use, expiry,
scope-revision check and the scope gate at send time all work as described.
The owner's reported case (`user=admin&pass=password123`) is fixed.

## Method

- Read `crates/aegis-redact/src/*` (lib, keys, message, patterns, json, markup,
  resolve), the agent- and model-facing code in `crates/aegis-core/src/ai.rs`,
  `aegis-mcp`, `aegis-ipc`, the desktop's `agent_socket.rs` and the approval
  card in `KiroPanel.tsx`.
- Ran 74 message shapes through `redact_message` plus the final free-text pass,
  exactly as `Tools::shown` applies them (scratch test, not committed; list in
  appendix A).
- Ran two end-to-end reproductions against the engine with the project's own
  test harness (`crates/aegis-core/tests/ai.rs`: a scripted model server and a
  scripted target; scratch, not committed; appendix B).
- `cargo test --workspace --exclude aegis-desktop` at `794c185`: 592 passed, 0 failed, 5 ignored, across 65 test binaries.
  The UI tests and `aegis-desktop` were not run in this workspace.

## Findings

| ID | Severity | Title | Blocks release |
|---|---|---|---|
| R-1 | High | A hidden value can be read back once it is put in a plainly named place; Kiro can do it with no approval | Yes |
| R-2 | Medium | Common credential names and formats are missed | Yes (the names and the cheap formats) |
| R-3 | Medium | The approval card shows the proposed request with bidi, zero-width and control characters intact | Yes |
| R-4 | Low | `search_history` applies its limit before the visibility filter, which confirms a guessed hidden value | No |
| R-5 | Low | A few agent-facing strings skip the final redaction pass | No |
| R-6 | Low | The ten-card limit is checked and filled under two separate locks | No |
| R-7 | Info | A reference can be filled into forwarding headers or an absolute-form request target | No |

### R-1 (High): hidden values are not hidden again once moved

**Where.** `aegis-redact` hides values by the name or shape of the place they
are in (`keys.rs`, `message.rs`, `patterns.rs`). Nothing hides a value
*because the vault already holds it*. `Vault::by_value` exists, but no
redaction pass uses it. In `ai.rs`, Kiro's `open_in_repeater` tool
(`run_tool`, the `"open_in_repeater"` arm) fills references through
`Tools::proposed` → `resolve_request` and saves the result as a Repeater tab
with no card and no approval ("Sends nothing").
`list_repeater_tabs` (`repeater_list`) then shows each tab's first line through
`redact_message`.

**What.** A reference can be filled into any query parameter, header value or
body of a request to its own origin, including a place with an ordinary name.
Read back from there, the value is in clear. Reproduced (appendix B1). An
exchange held `Cookie: sid=real-session-1`, which an agent read as
`sid={{secret:…}}`. A scripted model made two tool calls:
`open_in_repeater` with `GET /search?q={{secret:…}}`, then `list_repeater_tabs`.
The model's next request carried `GET /search?q=real-session-1`. No card was
shown and nothing was sent to the target.

The same root cause has other routes:

- After an approved proposal that puts a reference in an ordinarily named
  place, the new exchange holds the value there, and `get_exchange`, search and
  the approved-send report (`ai_action_decide`) show it in clear. The card does
  list the filled references, but nothing tells the operator that the value
  will become readable to the model afterwards.
- A response that echoes the value (search pages, error pages, debug
  endpoints) is shown in clear in the approved-send report.
- The operator's editor request is sent as context (`context_text`), so a
  laundered Repeater tab that the operator opens leaks again.

**Impact.** Any value the boundary hides, cookies and bearer tokens included,
can reach the model. With a cloud model, it reaches the model provider. A
prompt injection planted in captured traffic, which is attacker-controlled,
only has to ask for two tool calls. That defeats the boundary's purpose (F-01).

**Fix.**
1. Make redaction value-aware. After the structural passes, and in the final
   `shown` pass, replace every occurrence of every value the project's vault
   holds with its reference, longest first. A minimum length (for example 6
   characters) keeps short common values such as `1` or `true` visible, and the
   exceptions can be listed.
2. Have `open_in_repeater` save the tab with references unresolved, as the
   model wrote them, and fill them only through an approved send. Otherwise,
   require a card for it whenever it fills a value.
3. Add the reproduction as a regression test, plus one for an echoing response
   after an approved send.

### R-2 (Medium): common credential names and formats are missed

Run through the same passes as `Tools::shown`, these leaked (appendix A):

| Input | Why it matters |
|---|---|
| Form `pass1=…&pass2=…` | WordPress's password-reset and user forms |
| Form or JSON `pw=…`, `passcode=…` | Common short names |
| Headers `X-Key`, `X-Functions-Key` (Azure), `X-Hub-Signature-256` | API keys and webhook signatures: `*-key` and `*-signature` headers are missed unless the name is in the fixed lists |
| `<meta name="csrf-token" content="…">` | Every Rails app, and others, put the CSRF token here |
| `<password><![CDATA[…]]></password>` | SOAP and XML APIs |
| GraphQL `{"query":"mutation { login(password:\"…\") }"}` | Login mutations put credentials inside a JSON string |
| JSON string holding a form, `{"body":"user=a&password=…"}`, and a form field holding URL-encoded JSON, `payload=%7B%22password%22…` | Nested encodings |
| YAML `db:\n  password: …` | Configuration files in responses |
| Multipart whose boundary does not match its `Content-Type` | Parsed as nothing, and the pair scan misses `name="password"` then a blank line |

ADR-0042 says pattern matching "will miss a secret with an ordinary name". Most
of these do not have ordinary names (`pass1`, `pw`, `X-Key`, `csrf-token`) or
have a standard shape. They are exactly the F-01 class the owner reported.
Base64-wrapped and `{"name":"password","value":…}` misses are documented limits
and are not counted here.

**Fix:**
- Make the name rules cover `pw` and `passcode`, a digit suffix after
  `pass`, `pwd` or `pin` (`pass1`), and any header whose normalised name ends
  in `key` or `signature`.
- In markup, hide a `<meta>` element's `content` attribute when its `name`
  says secret, and read CDATA inside secret elements.
- Run the pair pass over JSON string values and over decoded form and query
  values (nested once).
- Accept YAML `key: value` lines with leading spaces in the pair pattern.
- Add each case to `no_shape_leaks`.

### R-3 (Medium): the approval card can be made to look unlike what it approves

**Where.** `apps/desktop/src/kiro/KiroPanel.tsx` renders `action.title` and
`action.detail` (the proposed request, written by the model or agent) and each
filled reference's `field` (a name taken from captured traffic) as plain
text.

**What.** Right-to-left overrides, zero-width characters and other controls
pass straight into the card. An agent can make a path or header read
differently on screen from the bytes the digest binds. For example, U+202E
reverses a path segment, and zero-width characters hide part of a header name.
The digest guarantees that what is approved is what is sent, but the operator
decides from what they see. `visibleText` already escapes these
characters in the Collaborator, WebSocket and Scanner views, but not here.

**Fix.** Pass the title, the detail and each `field` through `visibleText`.
Add a jsdom test with U+202E and U+200B in a proposal.

### R-4 (Low): search's limit confirms a guessed hidden value

`Tools::search` asks the store for `limit` rows matching the raw text, then
drops rows whose redacted text lacks the words (`visible_match`). Because the
limit applies first, a newer row that holds the word only in a hidden value
pushes a visible row out of a small page. Reproduced (appendix B2): with
`greeting=letmein` visible in an older exchange and `pass=letmein` in a newer
one, `limit=1` answers "No exchanges match." and `limit=50` lists the older
exchange. Comparing the two confirms that some newer exchange hides `letmein`.
This needs the guess to appear visibly somewhere, so it is Low. Redacting the
hidden-only rows also takes measurable time, a timing signal for the same
guess. **Fix:** filter before limiting: read on until `limit` visible rows or a
fixed scan cap. Treat `url_contains` the same way.

### R-5 (Low): a few strings skip the final pass

`agent_action_status` returns the action's `outcome` (for a failed send, the
network error text) without `Tools::shown`. Kiro's tool errors
(`Toolbox::call`, `Err(e) => format!("Error: {}", e.message)`) and the
`Response::Error` frames to agents also skip it. Today these texts are written
by the engine, but a send error can carry parts of the request it failed on.
**Fix:** pass them through `shown` too, so the rule "every agent-facing string
passes it" holds without exceptions.

### R-6 (Low): the pending-card limit is not atomic

`Tools::propose` counts pending cards under one `read_chat` lock and inserts
the new card under a later `with_chat` lock, so concurrent agent connections
can queue more than ten. **Fix:** count and insert in one `with_chat` call.

### R-7 (Info): forwarding headers and absolute-form targets

`resolve_request` fills a reference into any header value except `Host` and the
framing headers, and into the query of an absolute-form request target
(`GET http://elsewhere.test/?q={{secret:…}} HTTP/1.1`). The bytes still go only
to the value's own origin. A server there that acts as a forward proxy, or that
honours `X-Forwarded-Host`, `X-Original-URL` and the like, could pass the
value on. The card shows the request, so this is a note. Refusing references
in an absolute-form target and in known forwarding headers would close it
cheaply.

## What held up

- **Formats (57 of 74 shapes hidden):**
  - URL-encoded forms (with charset, `;` separators, `%XX` names, wrong or
    missing content type, chunked framing).
  - Query strings, fragments and URL user info, including in `Referer`,
    `Location` and `Link`.
  - Every cookie, quoted or without spaces, and `Set-Cookie` (two of them,
    mixed case).
  - `Authorization` (Digest, no scheme, folded, mixed case with a tab, two
    headers), and `Private-Token` and `X-Vault-Token`.
  - JSON at any depth, in arrays, under secret keys, with `\u` escapes, BOM,
    `+json`, NDJSON and the wrong content type.
  - Multipart (quoted, unquoted, a JSON part).
  - XML elements, namespaces and attributes; HTML password, hidden and unquoted
    inputs, and JavaScript objects.
  - Text `KEY=value` and `export` lines.
- **References:**
  - A reference resolves only for its own origin. Another in-scope host, or the
    same host on another port, is refused.
  - It is refused in the method, path, version, a header name, `Host` and the
    framing headers.
  - A value is refused where it would split the request (CR, LF and NUL;
    `&`, `#` and space in a query; `;` and `,` in a cookie).
  - A reference from typed text never resolves.
  - Handles come from a keyed hash and are not predictable.
- **Approval:**
  - Only the window can approve; the agent socket has no message for it.
  - The digest covers the exact bytes, target, project, scope revision and
    expiry, and is recomputed on approval.
  - An approval is single use and expires after 15 minutes. A scope change
    expires every pending card.
  - The scope gate runs again inside the send, so an approval cannot take a
    request out of scope.
  - Rejection and expiry send nothing and are audited.
- **Other outputs:**
  - The IPC frame holds the same redacted text.
  - `tracing` in these paths logs no content, and the audit log records no
    content.
  - Exports and the operator's views are operator evidence and unchanged by
    design.

## Release decision

Not yet. Fix R-1 (value-aware redaction, and no unapproved filling into
Repeater), R-2's names and the cheap formats, and R-3, each with a test that
fails first. Then have the fix checked. R-4 to R-7 can ship as KNOWN_GAPS
entries.

## Appendix A: shapes that leaked

Each was a full request or response passed to `redact_message` with origin
`http://app.test:80`, then to `redact_text` with no origin, and the secret
`Zq7S3cr3tQx` was searched for in the output:

- form `pass1`/`pass2`, `pw`, `passcode`;
- form with a double-encoded name (not counted: the server would not read it
  as `pass` either);
- headers `X-Key`, `X-Functions-Key`, `X-Hub-Signature-256`;
- JSON `pw`;
- JSON name/value pairs (documented limit);
- GraphQL inline argument;
- a JSON string holding a form;
- a form field holding URL-encoded JSON;
- multipart with the wrong boundary;
- XML CDATA;
- HTML `<meta name="csrf-token">`;
- YAML nested key;
- base64 (documented limit).

## Appendix B: reproductions

Both were added to `crates/aegis-core/tests/ai.rs` at `794c185` and use its
helpers (`shared_with_one_exchange`, `scripted`, `tool`, `text`, `model`,
`card`, `action_number`, `reference`).

B1, R-1. Output: `secret reached the model: true`, with context
`GET /search?q=real-session-1`, 0 pending cards, and 1 request at the target
(the setup's own).

```rust
let (_dir, aegis, id, target, target_url, exchange) =
    shared_with_one_exchange("GET /me HTTP/1.1\nHost: app.test\nCookie: sid=real-session-1\n").await;
let cookie = reference(&aegis.agent_exchange(exchange).await.unwrap());
let model_server = scripted(vec![
    tool("c1", "open_in_repeater", &json!({"target": target_url,
        "request": format!("GET /search?q={cookie} HTTP/1.1\nHost: app.test\n")})),
    tool("c2", "list_repeater_tabs", &json!({})),
    text("done"),
]).await;
aegis.ai_model_save(model("Local", AiProviderKind::Ollama,
    format!("http://127.0.0.1:{}/v1", model_server.port), None)).await.unwrap();
aegis.ai_chat_send(&id, "Look at the session".into(), None).await.unwrap();
let seen: String = model_server.bodies().iter().map(|b| b.to_string()).collect();
assert!(seen.contains("real-session-1")); // the leak; invert as a regression test
```

B2, R-4. Output: `limit=1` gives "No exchanges match."; `limit=50` lists
exchange 1 (`/hello?greeting=letmein`).

```rust
let (_dir, aegis, id, _t, url, _) =
    shared_with_one_exchange("GET /hello?greeting=letmein HTTP/1.1\nHost: app.test\n").await;
let reply = aegis.agent_propose(url, "POST /login HTTP/1.1\nHost: app.test\n\
    Content-Type: application/x-www-form-urlencoded\n\nuser=bob&pass=letmein".into(), None, false)
    .await.unwrap();
let action = card(&aegis, &id, action_number(&reply));
aegis.ai_action_decide(&id, action.id, &action.digest, true).await.unwrap();
let one = aegis.agent_history(Some("letmein".into()), None, None, None, Some(1)).await.unwrap();
let many = aegis.agent_history(Some("letmein".into()), None, None, None, Some(50)).await.unwrap();
```
