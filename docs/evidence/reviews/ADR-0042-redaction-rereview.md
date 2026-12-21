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

## Re-check of N-1 to N-5 at `92eeebf` (2026-12-21)

- Reviewed: `92eeebf` on `claude/project-thread-kacl8s` ("decoded forms of encoded
  secrets, no eviction (fail closed when full), more encodings, Repeater fill list").
  The branch also carries the agent-host commits `dfb3f51`, `180a5fd` and `f5a0544`,
  which are under their own review (ADR-0043) and are not covered here.

### Verdict

**Releasable.** N-1 to N-5 are fixed, and both reproductions from this document now
come out hidden through the engine. One new Low finding is below; it withholds rather
than leaks.

| Finding | Status | Evidence |
|---------|--------|----------|
| N-1 High | Fixed | A value written percent-encoded is now also looked for decoded (with and without `+` as a space) and in every form of the decoded text. Engine reproduction (form password `p%40ss%26W0rd%3C9%3E`, Aelo's Repeater tab, operator send, target echoes `p@ss&W0rd<9>`): the echo is hidden. Crate probe learned from a form field: raw, lower-case percent and base64 inside `user:…` all hidden. |
| N-2 Medium | Fixed (fail closed) | Nothing is evicted. The cap is 16,384; past it, `hide` and `mask` return the withheld marker for the project's whole text. Engine reproduction with 16,500 token fields in one response: the echoed session cookie does not appear; the exchange reads as the withheld marker. |
| N-3 Low | Fixed for the serializer forms | Hidden now: Go `\u0026`/`\u003c`/`\u003e`, Python `\u00e4`, `&#38;`, `&#x26;`/`&#x3C;`, `&apos;`, double percent-encoding. Still shown, as the amended Known limits now say: case changes, hex, reversed, every character percent-encoded, and 4 to 7 character values in encoded forms. |
| N-4 Low | Fixed | ADR-0042 item 8 lists the forms; Known limits lists the transforms not found and the full-vault behaviour; the "hidden everywhere" sentence is gone. One inaccuracy remains, see N-6. |
| N-5 Info | Fixed | Repeater lists, under the editor, each hidden value a send would fill in (reference, field, origin; never the value) through `ai_references_describe`; `visibleText` now also escapes U+00AD, U+034F, U+115F, U+1160, U+3164, U+FFA0, variation selectors and more. |

The 74-shape probe still misses only the 2 documented limits, and B1 and B2 stay closed.
`cargo test --no-fail-fast --workspace --exclude aegis-desktop` at `92eeebf`: 657 passed,
0 failed.

### N-6 (Low): restarting does not clear a full vault

The withheld marker, the chat notice and ADR-0042's Known limits tell the operator to
restart Aegis. But on the first agent-facing answer after a restart, the vault is primed
again from the project's newest 500 exchanges, so the response that filled it fills it
again. In the engine reproduction above, a new engine on the same data folder answered
`agent_exchange` with the same withheld marker. Aelo and every outside agent stay off
for that project until more than 500 newer exchanges push the large one out of the
priming window, and a hostile target can cause this with one response.

Fix direction: either bound what one message may add to the vault (withhold that one
message's text, beyond a few hundred values, rather than learning them all), or let
priming skip a message that alone would fill the vault and keep it withheld when read.
Then make the marker, the notice and the ADR say what actually clears the state.

## Re-check of N-6 at `b0729db` (2026-12-21)

- Reviewed: `b0729db` on `claude/project-thread-kacl8s` ("one oversized message is
  withheld on its own"): at most 512 new values per message, a message over that shown to
  models and agents only as a marker and none of its values kept, and priming that takes
  the newest exchanges first and stops at 8,192 values (half the vault).

**N-6: fixed.** My engine reproduction (16,500 token fields in one response, then an echo
of the session cookie in a later response, then a new engine on the same data folder):
the large response's body reads as the "more than 512 different values" marker, the
request above it still shows the cookie's reference, the echo is hidden before and after
the restart, and the rest of the project stays readable. The per-message bound wraps every
entry point (`redact_message`, `redact_text`, `redact_url`, `learn_message` and the final
`mask`), the oversized message's references are removed again so nothing half-learned
stays, and the compile-time check keeps 8,192 plus a few messages' worth below 16,384.
`aegis-redact` 69 tests and `aegis-core`'s `ai` tests pass at `b0729db`.

**The stated trade-off.** Priming learns the newest 500 exchanges (up to 8,192 values), so
a secret that appears in a recognised place only in an older exchange is hidden by place
and shape alone until that exchange is read. If a newer response echoes it in an ordinary
place, the model sees it. ADR-0042's Known limits say so.

My judgement: **acceptable for 0.12.0, with a follow-up.** It needs three things at once: the
secret's only recognised sighting is older than the newest 500 exchanges, it was never seen
again in a recognised place (a session cookie or API key in use appears in every recent
request, so it is learned), and the target echoes it in an ordinary place. Learning
secret-named values from every exchange at startup, as suggested, would make startup
time grow with the whole history and still stop at the cap; I would not block on it. The
follow-up I recommend instead: keep learning in the background after the first answer,
newest first, through the rest of the history until the 8,192-value budget is used,
off the path of any answer, and say in the ADR when it has finished. That closes most of
the gap without slowing anything the operator waits for.

## Re-check of the N-6 follow-up: background learning (`3b6ad28` on `claude/project-thread-kacl8s`)

Reviewed 21 Dec 2026, read-only. **Does what was recommended; releasable.**

- After the first priming (newest 500 exchanges), when there were more, one blocking task
  walks the rest of the history newest first, 100 rows a page, learning only exchanges
  older than the oldest primed one, and stops when `may_learn()` says the vault is at its
  learning limit (8,192). It starts once per project per run (`learning_older`), off the
  path of any answer, and ends quietly if the project is closed or the history cannot be
  read.
- `learn_exchange` is the same code the priming uses, so each message keeps the
  512-new-values cap from `b0729db`.
- The 602-exchange cookie case passed here (`older_history_is_learned_in_the_background`;
  all 21 `aegis-core` `ai` tests pass). Instrumented once (scratch, not committed): the
  **first** agent read of the newest exchange, 100 ms after sharing, still showed the old
  cookie; the next read, 200 ms after sharing, showed `{{secret:…}}`. So the old secret is
  exposed only to reads made before the background pass reaches it, and that window grows
  with the size of the history. This is the trade-off accepted in the N-6 re-check.
- Info: to close even that window, the first agent read of a project could wait for the
  background pass (with a short bound) or Aegis could say in the Agents screen that older
  history is still being learned. Not needed for 0.12.0.

## Re-check of W-2: reads wait for background learning (`79817bd` on `claude/project-thread-kacl8s`)

Reviewed 21 Dec 2026, read-only. **Fixed; releasable.**

- `ai_learn` sets `preparing = (0, older exchanges)` when it starts the background pass;
  the pass updates progress every 50 exchanges and clears it however it ends (whole
  history read, learning limit reached, or the history unreadable). `ai_prepared` primes,
  then waits in 50 ms steps while `preparing` is set, up to 15 s, and then answers with
  "Aelo is preparing this project's redaction: n of N older exchanges read".
- Every path that hands project data to a model or an agent waits first: Aelo chat
  (`converse`, before the message's final `redact_text` pass, so context built before the
  wait is redacted again with the full vault), the agent socket (`agent_tool` for project,
  history, exchange and scope reads, and `agent_propose`), and hosted agents
  (`hosted.rs`). Results of approved actions are redacted after the project has already
  been prepared by the read that proposed them.
- The 602-exchange case now asserts the **first** agent read hides the old cookie. I made
  `ai_prepared` return at once (scratch, reverted) and that test failed, so it catches the
  leak I measured in the earlier re-check. Eight concurrent first reads on a
  multi-threaded runtime, six runs (scratch, not committed): no leak, no timeout.
- Aelo panel shows the preparation with its progress (`aelo` UI tests, 19, pass).

Info, not blocking: `ai_learn` marks `learning_older` and sets `preparing` in two separate
locks, after it has already raised `learned`. A second first read that runs `ai_learn` in
that gap finds nothing new to prime and no `preparing` yet, and goes ahead. The gap is a
few instructions with no I/O, and the concurrent probe above never hit it. Setting
`preparing` in the same lock as `learning_older`, before `learned` moves, would close it.

## Re-check of the priming race (`8240dd8` on `claude/project-thread-kacl8s`)

Reviewed 21 Dec 2026, read-only. **Fixed; releasable.**

- `begin_learning` now sets `learning_older` and `preparing` in one lock, **before** any
  exchange is read, and only for the session's first priming. When the priming ends, one
  lock raises `learned` and either hands `preparing` to the background pass or clears it.
  A second read that arrives during the first priming finds `preparing` set and waits in
  `ai_prepared`. A first priming of an empty project clears both, so a later read primes
  as a first one again. The gap described in my W-2 re-check is closed.
- Tests run here: `aegis-core` `ai` integration tests 22 passed (including eight first
  reads at once on four threads), the new unit tests (`a_read_while_the_first_priming_
  runs_waits`, empty project) passed, `hosted` 3 passed. My own probe, eight concurrent
  first reads on an eight-thread runtime, six runs: no leak, no timeout.
