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
   inputs (and the text of `<textarea>`s, T-19) whose name is secret or whose type is
   `password`, all judged by name after
   decoding `%XX`, `+` and JSON `\u` escapes. A body is read as JSON when it is JSON,
   whatever its `Content-Type` says, behind a guard prefix (`)]}'`), in a callback, on the
   `data:` lines of an event stream and in a multipart part (T-3, 0.12.1). By shape anywhere: JWTs, bearer and
   basic credentials, PEM private keys, URL passwords, and AWS, GitHub, GitLab, Slack,
   Google, Stripe, npm and `sk-` style API keys. A body that is not text is withheld
   whole. If the patterns cannot be compiled, the text is withheld whole.
4. **References.** `{{secret:` + 10 characters + `}}`. Handles come from a randomly
   keyed hash, so they are neither sequential nor predictable. The same value from the
   same origin keeps its reference, so an agent can see that two exchanges share a
   session. Values live in a per-project vault in memory, kept across a chat clear, lost
   on restart. A vault never forgets a value: it holds at most 16,384, and once a value
   arrives beyond that, every redaction for that project withholds its whole text and
   the chat tells the operator to restart Aegis (re-review N-2). Nothing is evicted.
   One message (a request, a response, a URL or a piece of text) may add at most 512 new
   values: a message that holds more is replaced, on its own, by a marker that says so,
   and adds nothing, however often it is read (re-check N-6). Learning ahead of reads
   stops at 8,192 values and takes the newest exchanges first, so a restart starts well
   below the limit and does clear a full vault. The first answer of a session waits
   only for the newest 500 exchanges; after it, the rest of the history is learned in
   the background, newest first. That background pass has finished when it has read
   every older exchange or the vault holds 8,192 values, whichever comes first. Until
   then nothing goes to a model or agent for that project (re-check W-2): their reads
   wait up to 15 seconds and are then told to ask again, and the panel shows "Aelo is
   preparing this project's redaction" with how many older exchanges it has read.
5. **Putting values back** (`resolve_request`) happens when a proposal is made, before
   the card is shown, so the approval covers the bytes that will be sent. A reference
   resolves only for the origin (scheme, host, port) it was captured from, and only in a
   header value, a query or the body. It is refused in the method, path, version, a
   header name, `Host`, `Content-Length` or `Transfer-Encoding`, and when the value holds
   CR, LF, NUL or a delimiter of its place (`&`, `#`, space in a query; `;`, `,` in a
   cookie). A reference from text with no origin (the operator's typed message) never
   resolves. Any refusal refuses the whole proposal, with a reason the agent can act on.
   The card's text is the request in the form it goes out (T7-1, 0.12.1): the
   Content-Length is that of the body with its values filled in, for HTTP/2 the headers
   it has no place for are left out, and nothing is changed between approval and send.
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
   in agent-facing text, as written and in these forms: percent-encoded (upper- and
   lower-case hex, once and twice), form-encoded, HTML-escaped (named entities with
   `&#39;`, `&#x27;` or `&apos;`; decimal and hex numeric entities), JSON-escaped (with
   and without `\/`, and with `\u` escapes for `<`, `>` and `&` or for every
   non-ASCII character, as Go and Python write them), and base64 (standard and URL
   alphabets, on its own and at each alignment inside a longer run). A value written
   percent-encoded (a form field, a query value, a cookie), with JSON escapes or with
   HTML entities is also looked for decoded, percent escapes with `+` as a space or not,
   and in all of the forms above of its decoded text, because the server sees and echoes
   it decoded (re-review N-1; JSON and HTML since T-4, 0.12.1). An encoded or decoded
   copy gets a reference of its own that fills in the bytes as they were found. Values
   of fewer than 4 characters, and a few common words (`true`, `null`, …), are not
   looked for; values of 4 to 7 characters only as written (or decoded) and only as a
   whole word. Before any answer leaves, the vault learns the secrets of the project's
   newest 500 exchanges, then of each newer one (when more than 500 arrive between two
   reads, the rest are learned in the background while reads wait; T-2, 0.12.1), so a value is hidden even in an
   exchange read before the one it came from.
   **Repeater keeps references.** `open_in_repeater` saves the tab as the model wrote
   it; references are filled in only when the operator sends the tab, for the tab's own
   origin, under the same rules as item 5.
   **Written for where it goes** (T-5, 0.12.1). The vault keeps the bytes as captured
   and knows how the place they came from writes values. A reference moved to another
   kind of place is decoded and written for it: a JSON token's `Zm9v\/` goes into a
   header as `Zm9v/`, a form's `p%40ss` into a JSON string as `p@ss`. Moved to the same
   kind of place, the captured bytes are used unchanged. A cookie's value is its bytes,
   percent escapes included. A value found only by its shape or as an encoded copy is
   used as it was found, because how it was written is not known. The checks for line
   breaks and delimiters apply to the value as written in the new place, and the
   approval covers those bytes.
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
  marks them.
- Hiding by value finds a value seen in a recognised place in the forms listed in item
  8 only. A target can still return it transformed in another way (changed case, hex,
  reversed, every character percent-encoded, split up, inside a longer base64 or
  compressed run): those are not found, and the approval gate is the control there.
  Values of fewer than 4 characters are hidden by place and shape only; 4 to 7
  character values are found only as written or decoded and only as whole words (not
  next to a letter, digit or `_`). The vault learns the newest 500 exchanges plus each
  newer one and every exchange an agent reads; an older value seen nowhere since is
  found by place and shape only. A value that happens to equal ordinary text is hidden
  there too.
- One message with more than 512 different values to hide is shown to models and
  agents only as a marker; the operator still sees it in Aegis. A hostile target can
  cause this on purpose for its own responses; it withholds, it does not leak.
- A project whose traffic holds more than 16,384 different hidden values in one
  session, across many messages, stops showing anything to models and agents until
  Aegis restarts. A restart clears it, because a new session learns at most 8,192
  values ahead of reads. In a history that holds more than that, the oldest exchanges
  are not learned ahead of reads; their values are found by place and shape until those
  exchanges are read. While the background pass runs, at the start of a session,
  nothing is shown to models or agents for that project.
- A search reads up to 1,000 rows to fill a page of visible matches; how long it takes
  still depends on how many rows it had to drop.
- Short ordinary-looking names that are often secret but often not (`code`, `state`,
  `hash`, `nonce`) are not treated as secret, to keep exchanges useful.
- An unquoted value typed in plain text (`password=Sup3r(Secret)99`) is hidden with the
  brackets in it. One that starts with a bracket is not recognised, and after a colon
  one is cut at a `}` or `]` that nothing in it opened, where an object may end.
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
