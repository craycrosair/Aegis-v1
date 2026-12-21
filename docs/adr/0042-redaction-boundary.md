# ADR-0042: One redaction boundary for Kiro and outside agents

> Note, 21 December 2026: the assistant and mascot this record calls Kiro is now named **Aelo**. The owner renamed it because AWS ships an AI agent called Kiro. The record keeps its original wording.

Status: **Accepted** (21 December 2026). Supersedes the header masking of ADR-0036
(its `[masked by Aegis]` marker and the cloud-only rule).

## Context

The owner's 0.11.0 test (F-01) sent `user=admin&pass=password123` through Aegis and
read the exchange from Claude Code over the MCP bridge: the body arrived in clear.
Masking covered ten header names only, and only for cloud models and agents. Query
strings, form, JSON, multipart and XML bodies, `Set-Cookie` attribute order, tokens in
`Referer` or `Location`, and anything a local model read all passed unchanged. The
reference was not bound to an origin: a cookie masked on one in-scope host could be
filled into a request to another. A history search for a hidden value told the agent
whether it was there. `docs/MCP_INTEGRATION.md` §5 already specified the intended
design; this ADR records how it is built.

## Decision

1. **A crate of its own, `aegis-redact`.** Pure text in, text out: no I/O, no internal
   dependencies, `forbid(unsafe_code)`. External dependency: `regex` (already in the
   workspace for match-and-replace; linear time, no backtracking). The boundary checker
   lists it with no internal dependencies; only `aegis-core` uses it. Since the review
   fix, also `aho-corasick` (already in the tree as a dependency of `regex`) for hiding
   by value (item 8).
2. **Every agent- and model-facing string passes it**, in `aegis-core/src/ai.rs`, for
   every model, local or cloud: exchange reads, history search rows, Repeater tab
   titles and first lines, the request in the operator's editor, the selected exchange
   sent as context, the operator's typed message, and the response reported back after
   an approved send. A last free-text pass runs over every tool answer and every agent
   answer before it is cut to fit the IPC frame.
3. **What is hidden.** Credential headers (`Authorization` and `Proxy-Authorization`
   keep the scheme word; each cookie value in `Cookie`; the value in `Set-Cookie`,
   attributes kept; any header whose name says key, token, secret, session, CSRF),
   folded continuation lines of those headers, values of query parameters and
   fragments, URL-encoded form fields, multipart fields, JSON keys at any depth
   (and every value under a secret key), XML and HTML elements and attributes, and HTML
   inputs whose name is secret or whose type is `password`, all judged by name after
   decoding `%XX`, `+` and JSON `\u` escapes. By shape anywhere: JWTs, bearer and
   basic credentials, PEM private keys, URL passwords, and AWS, GitHub, GitLab, Slack,
   Google, Stripe, npm and `sk-` style API keys. A body that is not text is withheld
   whole. If the patterns cannot be compiled, the text is withheld whole.
4. **References.** `{{secret:` + 10 characters + `}}`. Handles come from a randomly
   keyed hash, so they are neither sequential nor predictable. The same value from the
   same origin keeps its reference, so an agent can see that two exchanges share a
   session. Values live in a per-project vault in memory (at most 4,096, oldest first
   out), kept across a chat clear, lost on restart.
5. **Putting values back** (`resolve_request`) happens when a proposal is made, before
   the card is shown, so the approval covers the bytes that will be sent. A reference
   resolves only for the origin (scheme, host, port) it was captured from, and only in a
   header value, a query or the body. It is refused in the method, path, version, a
   header name, `Host`, `Content-Length` or `Transfer-Encoding`, and when the value holds
   CR, LF, NUL or a delimiter of its place (`&`, `#`, space in a query; `;`, `,` in a
   cookie). A reference from text with no origin (the operator's typed message) never
   resolves. Any refusal refuses the whole proposal, with a reason the agent can act on.
6. **Search judges what the agent may read.** Results of a full-text or URL search are
   kept only when every search word appears in the redacted exchange. Dropped rows are
   not counted or mentioned, and the limit counts only rows the agent may see, so a
   search cannot confirm a hidden value.
7. **The operator's evidence is never changed.** Storage, History, exports and the
   operator's own views keep raw bytes. Kiro's panel can show any exchange exactly as
   Kiro and agents read it (`ai_preview_exchange`), and an approval card lists each
   hidden value it will fill in, by reference, field and origin, never by value.
8. **Hiding by value** (added after the independent review, finding R-1). Hiding by
   place alone let a value hidden in a cookie be read back once a proposal put its
   reference in an ordinarily named place, or once a response echoed it. So after the
   passes by name and shape, every value the vault holds is hidden wherever it appears
   in agent-facing text, as written and in its percent-, form-, HTML-, JSON- and
   base64-encoded forms (base64 at each alignment inside a longer run). An encoded copy
   gets a reference of its own that fills in the encoded bytes. Values of fewer than 4
   characters, and a few common words (`true`, `null`, …), are not looked for; values
   of 4 to 7 characters only as written and as a whole word. Before any answer leaves,
   the vault learns the secrets of the project's newest 500 exchanges, then of each new
   one, so a value is hidden even in an exchange read before the one it came from.
   **Repeater keeps references.** `open_in_repeater` saves the tab as the model wrote
   it; references are filled in only when the operator sends the tab, for the tab's own
   origin, under the same rules as item 5.
9. **Names, formats and nesting** (review R-2). Names are judged after trailing digits
   are dropped (`pass1`, `pin2`), with `pw`, `passcode` and `passw…`/`passc…`/`pwd…`
   prefixes added; any header whose name ends in `key` or `signature` is secret
   (`X-Key`, `X-Functions-Key`, `X-Hub-Signature-256`). Markup: `<meta>` `content` under
   a secret `name`, and CDATA in a secret element. JSON: a `{"name":"password",
   "value":…}` list hides the named value; a string value that holds a document (JSON,
   a form, markup, `name: value` text) is redacted one level deep, as is a
   percent-encoded form or query value. The pair scan keeps looking inside a value whose
   name is not secret, takes escaped-quote values (`password:\"…\"` in a GraphQL
   string) and never pairs a key with the line below it (YAML). A multipart body is
   split on the boundary it actually uses when its header names another.
10. **Forwarding.** A reference is also refused in a header that says where to forward
    the request (`Forwarded`, `Via`, `X-Forwarded-*`, `X-Original-*` and the like) and
    anywhere in a request line whose target is an absolute URL (review R-7).

## Known limits (documented, not hidden)

- Pattern matching **will miss** a secret with an ordinary name and no recognisable
  shape (`{"value": "hunter2"}`) that the vault has never seen elsewhere, a pair
  inside an opaque encoding (a base64 blob) whose value has never been seen, a form name
  encoded twice (`pass%2577ord`), and secrets in a body cut short before the name that
  marks them. Once a value has been seen in a recognised place, it is hidden everywhere.
- Hiding by value skips values of fewer than 4 characters, and finds 4 to 7 character
  values only as whole words and only as written. It covers the newest 500 exchanges
  plus each new one and every exchange an agent reads; an older value seen nowhere since
  is found by place and shape only. A value that happens to equal ordinary text is
  hidden there too.
- A search reads up to 1,000 rows to fill a page of visible matches; how long it takes
  still depends on how many rows it had to drop.
- Short ordinary-looking names that are often secret but often not (`code`, `state`,
  `hash`, `nonce`) are not treated as secret, to keep exchanges useful.
- Equal values from one origin share a reference, which reveals equality.
- Redaction lowers what reaches a model; it does not make a model trustworthy. The
  approval gate and the scope gate remain the controls.

## Consequences

- Kiro with a local model no longer sees raw secrets either. It can still use them in
  proposals through references. Token internals (a JWT's claims) are not visible to
  models.
- The `{{secret:…}}` form cannot collide with Repeater environment markers: a name with
  a colon is not a variable name, approved sends never expand variables, and an
  operator's Repeater send fills references after the environment's variables, for the
  tab's origin, or refuses the send with the reason.
- `aegis-redact` is a natural fuzz target; its property tests run 256 cases by default
  and were run at 4,000.
