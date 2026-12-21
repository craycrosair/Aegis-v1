# ADR-0042 redaction boundary: independent re-review of the fixes

- Reviewed: `5b0cfd1` on `claude/project-thread-kacl8s` (fixes for review `d7cc27a`,
  findings R-1 to R-7; includes the Kiro to Aelo rename).
- Reviewer: independent review thread. Reviewed from the artifacts only: the diff
  `794c185..5b0cfd1`, ADR-0042 as amended, the code, and tests run here.
- Date: 2026-12-21.

## Verdict

**Not releasable yet.** The reported paths are closed: reproduction B1 (read-back
through `open_in_repeater` and `list_repeater_tabs`) no longer reaches the model, the
search limit no longer confirms a hidden value (B2), and 72 of the 74 shapes in my
probe are hidden, the two misses being documented limits. R-2 to R-7 are fixed.

But the new value-based pass, which is what now closes the read-back class, has two
gaps that I reproduced end to end through the engine:

| # | Severity | Finding |
|---|----------|---------|
| N-1 | High | A secret first seen percent-encoded (a form field, a query value) is looked for only in its encoded form. Its decoded form, which is what the target sees and echoes, reaches the model. |
| N-2 | Medium | The vault forgets its oldest values first (4,096 cap, first in first out), and the value pass forgets them with it. One response with many token-named values is enough to make an earlier session cookie visible again. |
| N-3 | Low | Common serializer and template encodings are not among the forms looked for: `\u0026`-style JSON escapes (Go, Python), numeric HTML entities, `&apos;`, double percent-encoding, case changes. |
| N-4 | Low | ADR-0042 overstates the guarantee: "Once a value has been seen in a recognised place, it is hidden everywhere" is not true for N-1 and N-2, and neither gap is in Known limits. |
| N-5 | Info | A Repeater send now fills references with no list of what it will fill, unlike the approval card; and the hidden-character set misses a few invisible code points. |

N-1 is the same class as R-1 (a hidden value read back by the model) and needs a fix
before release. N-2 needs a fix or, at minimum, a fail-closed rule and a documented
limit. N-3 to N-5 can be fixed or documented.

## Status of the original findings

| Finding | Status | Evidence |
|---------|--------|----------|
| R-1 High, read-back via Repeater | Fixed for the reported path. Class partly open (N-1, N-2). | B1 re-run: secret did not reach the model, nothing sent. Tab keeps the reference; send fills it for the tab's origin only and refuses another origin (`a_hidden_value_moved_into_repeater_cannot_be_read_back`). |
| R-2 Medium, missed names and formats | Fixed. | My 74-shape probe: 2 leaks, both documented (form name encoded twice; never-seen value inside base64). Matches `tests/corpus.rs`. |
| R-3 Medium, bidi and zero-width on the card | Fixed. | `visibleText` escapes C0/C1 controls, bidi overrides and isolates, zero-width characters and tags on the card title, detail, filled fields, outcome and chat text. Residual: N-5. |
| R-4 Low, search limit oracle | Fixed. | B2 re-run: limit 1 and limit 50 both answer "No exchanges match." (the value is now hidden everywhere). Limit counts visible rows after hiding; up to 1,000 rows are read. Timing left as a documented limit. |
| R-5 Low, strings skip the final pass | Fixed. | Tool errors, propose errors and `agent_action_status` go through `shown`/`shown_error`. |
| R-6 Low, non-atomic card limit | Fixed. | Count and queue under one lock; test for concurrent proposals. |
| R-7 Info, forwarding headers and absolute-form target | Fixed. | `resolve.rs` refuses a reference in `Forwarded`, `Via`, `X-Forwarded-*`, `X-Original-*` and anywhere in an absolute-form request line, for approvals and Repeater sends alike. |

New dependency: `aho-corasick` 1.1.5, already in the lock file through `regex`. The
automaton failing to build sets `broken`, and `mask` then returns the withheld marker
(fails closed). I found no issue there.

Tests: `cargo test --workspace --exclude aegis-desktop` on `5b0cfd1`, 632 passed,
0 failed (the desktop crate needs GTK, not installed here; UI tests not run).

## N-1 (High): decoded copies of percent-encoded secrets are not looked for

**Where.** `message.rs` hides a form or query value as written
(`vault.hide(value, …)` with the raw `p%40ss…` bytes), which is right for filling the
reference back in. `Vault::hide` then calls `known.add(&handle, value)` with the same
written bytes, and `known::variants` builds the forms to look for from those bytes:
the written text, its percent, HTML, JSON and base64 forms. The decoded value is never
added.

**Effect.** A login form posts `pass=p%40ss%26W0rd%3C9%3E`. The server sees
`p@ss&W0rd<9>`, and that is what it echoes in a page, an error message or a JSON
answer. The decoded text is not in the vault, its place is ordinary, and it goes to
the model. Passwords with symbols are the norm under password policies, so this is the
common case, not an edge case. The same holds for query values (`?token=…%2F…`) and
percent-encoded cookie values.

It also reopens the R-1 route through Repeater: Aelo puts the form password's
reference in a reflected parameter, the operator sends the tab (the tab shows only
`{{secret:…}}`), the target echoes the decoded value, and Aelo reads the exchange.

**Reproduction (engine, `crates/aegis-core/tests/ai.rs` helpers).**

```rust
let (_dir, aegis, id, target, target_url, exchange) = shared_with_target(
    "POST /login HTTP/1.1\nHost: app.test\nContent-Type: application/x-www-form-urlencoded\n\nuser=bob&pass=p%40ss%26W0rd%3C9%3E",
    vec![
        (200, "ok".to_owned(), "text/plain"),
        (200, "<h1>Results for p@ss&W0rd<9></h1>".to_owned(), "text/html"),
    ],
).await;
let pass = reference(&aegis.agent_exchange(exchange).await.unwrap());
let model_server = scripted(vec![
    tool("c1", "open_in_repeater", &json!({"target": target_url,
        "request": format!("GET /search?q={pass} HTTP/1.1\nHost: app.test\n")})),
    text("done"),
]).await;
// model saved, chat sent; then the operator sends the tab:
let tab = aegis.repeater_tabs(&id).unwrap().into_iter()
    .find(|t| t.request.contains(&pass)).unwrap();
let result = aegis.repeater_send(&id, tab).await.unwrap();
let read = aegis.agent_exchange(result.exchange_id).await.unwrap();
assert!(read.contains("p@ss&W0rd<9>")); // holds on 5b0cfd1
```

Observed: the request sent was `GET /search?q=p%40ss%26W0rd%3C9%3E`, and the
exchange text read by the agent contains `Results for p@ss&W0rd<9>`.

At the crate level, with the value learned from the form field, the raw decoded value,
its lowercase-hex percent form and its base64 inside `user:…` were all shown; learned
from a JSON field instead, all three were hidden. That isolates the cause to the
written-bytes vault entry.

**Fix direction.** When a value is hidden from a percent-encoded place (form field,
query value, cookie), also add its decoded value (form decoding, `+` as space) and the
decoded value's variants to the known set, owned by the same handle as an encoded copy,
so the reference still fills the bytes as written. Turn the reproduction above into a
test, plus a crate test for a form-learned value seen raw, percent-lowercase and
base64.

## N-2 (Medium): eviction removes values from the value pass

**Where.** `Vault::hide` evicts the oldest handle once `MAX_SECRETS` (4,096) is reached
and calls `known.remove(&old)`. Eviction is first in, first out: finding an existing
value (`by_value` hit) returns its reference without moving it to the back, so a cookie
used on every request is still the first to go. `ai_learn` reads only exchanges newer
than the last one learned, so an evicted value is not learned again until an exchange
that holds it in a recognised place is read.

**Effect.** After 4,096 newer distinct values, an earlier value is hidden by place only
again, and any echo of it in an ordinary place reaches the model. One response is
enough: a JSON list with more than 4,096 `token` fields (a hostile target, or an
ordinary bulk endpoint). Priming makes it worse, since learning processes the newest
500 exchanges oldest first, so a large response in that window evicts what came before
it before the agent reads anything. A long session with per-page CSRF tokens and
nonces reaches the cap the same way over time.

**Reproduction (engine).**

```rust
let mut body = String::from("[");
for i in 0..4200 { body.push_str(&format!("{{\"token\":\"tok-{i:06}-abcdef\"}},")); }
body.push_str("{}]");
let (_dir, aegis, id, _target, target_url, _first) = shared_with_target(
    "GET /me HTTP/1.1\nHost: app.test\nCookie: sid=real-session-1\n",
    vec![
        (200, body, "application/json"),
        (200, "welcome back, session real-session-1".to_owned(), "text/plain"),
    ],
).await;
// approve one more proposal (GET /hello); its response is the second answer
let read = aegis.agent_exchange(second).await.unwrap();
assert!(read.contains("real-session-1")); // holds on 5b0cfd1
```

Crate level: after `learn_message` of the cookie, `redact_text("welcome
real-session-1")` shows the reference; after `redact_message` of the 4,200-token
response it shows the value, with the vault at 4,096.

**Fix direction.** Any of these closes it; the first is the simplest:
- Keep the value patterns after a reference is evicted, and mask an evicted value with
  the withheld marker (the patterns are cheap; the reference map is what needs a cap).
- Refresh a value's place on every sighting (least recently used), and bound how many
  new values one message may add, withholding the message beyond that.
- At the least, fail closed: once the vault has evicted anything, say so in agent
  answers and document the limit.

## N-3 (Low): encodings not looked for

With the value learned from a JSON field (so N-1 is not involved), these forms were
shown, for the value `p@ss&W0rd<9>` unless noted:

- JSON `\u` escapes: `p@ss\u0026W0rd\u003c9\u003e` (Go's `json.Marshal` default), and
  `p\u00e4ssw\u00f6rd-77` for a non-ASCII value (Python's `json.dumps` default).
- Numeric HTML entities: `&#38;`, `&#60;`, `&#x26;`, `&#x3C;` (OWASP-style encoders);
  `&apos;` for an apostrophe.
- Double percent-encoding: `p%2540ss%2526…`.
- Case changes, hex, a fully percent-encoded copy (`%70%40%73…`), reversal.
- Values of 4 to 7 characters in any encoded form (documented), and inside an
  identifier next to `_` (by design, whole word).

The first three come from mainstream serializers and template engines and are worth
adding as variants. The rest are transforms a target can apply on request; they
belong in Known limits, with the note that the approval gate is the control there.

## N-4 (Low): the ADR overstates the guarantee

ADR-0042 item 8 and Known limits say a value seen once in a recognised place is hidden
everywhere, and that the pass covers the newest 500 exchanges plus every new one and
every exchange read. N-1 and N-2 contradict both. Update the text with the fixes, and
list in Known limits whatever stays (eviction behaviour, encodings from N-3).

## N-5 (Info)

- **Repeater fill has no summary.** The approval card lists each hidden value it will
  fill, by reference, field and origin. A Repeater send of an Aelo-made tab fills
  references silently. The origin binding holds, so this is not a leak, but the
  operator cannot see that `q={{secret:…}}` will put a password into a search
  parameter. Consider the same list on send for a tab holding references.
- **Hidden-character set.** `visibleText` does not cover U+00AD (soft hyphen),
  U+034F, U+115F, U+1160, U+3164, U+FFA0 (Hangul fillers) or U+FE00 to U+FE0F
  (variation selectors), which most fonts draw as nothing. Low risk on the card, since
  the origin is parsed, but cheap to add.
- The Repeater editor itself shows an agent-made tab as plain text, with no escaping of
  hidden characters. With the origin binding in place this affects only how the
  operator reads the tab.

## Method

- Read `known.rs`, the `lib.rs`, `message.rs` and `ai.rs` changes, the Repeater send
  path in `live.rs` (`ai_fill_references`), the AeloPanel card and `tools/text.ts`.
- Re-ran my 74-shape probe (`aegis-redact`, scratch test), and B1 and B2 (scratch tests
  in `aegis-core/tests/ai.rs`).
- New crate-level probes: 25 encodings of a learned value, learned once from a form
  field and once from a JSON field; one eviction probe.
- New engine-level tests: N-1 and N-2 above.
- Scratch tests were not committed; the tree at `5b0cfd1` was restored after the runs.
