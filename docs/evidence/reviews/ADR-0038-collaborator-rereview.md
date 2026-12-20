# ADR-0038 independent re-review: the Collaborator client fixes

Target: `18588d2978abf068862a3038e963fb6f6827e31e` (head of
`claude/project-thread-765j5h`), reviewed 2026-12-20, read-only. It covers the
fixes for the first review ([ADR-0038-collaborator-review.md](ADR-0038-collaborator-review.md),
on `30d835b`), the ADR-0038 and ADR-0037 amendments, and the scanner's
out-of-band payloads (`37ff8eb`, C4 part 2). Commits in range: `f52fba7`,
`37ff8eb`, `8a00ca9`, `5c04a29`, `18588d2`.

**Outcome: NOT YET RELEASABLE, one Medium left.** Three of the four first-round
Mediums (F-1, F-3, F-4) are fixed and their regression tests are sound. F-2 is
fixed in the client but reopened by the server: `aegis-oob` sizes a page by
raw bytes while the answer is JSON, so callbacks full of characters that JSON
escapes still push an answer past the client's 256 KiB cap and stop polling
for good (RR-1, reproduced: 1,133,038 bytes). After RR-1 is fixed with a
regression test that fails first, C4 including the scanner's payloads can ship.
The Low items below can ship as entries in `KNOWN_GAPS.md` if the owner accepts
them. RR-1's fix is small and local to `aegis-oob`, so a targeted check of that
fix and its test is enough; a full third review is not needed.

## Method and independence

- Same reviewer session as the first review, which did not write C4 or its
  fixes, and did not read the implementing thread's conversation or notes.
- Read the full diff `30d835b..18588d2` for `aegis-core/src/oob.rs`,
  `aegis-core/src/scan.rs`, `aegis-store/src/oob.rs` and migration 13,
  `aegis-net/src/service.rs`, `aegis-scope/src/{lib,rules}.rs`,
  `aegis-oob/src/{server,store}.rs`, `aegis-proxy/src/active.rs`,
  `CollaboratorView.tsx`, `WsMessages.tsx`, `text.ts`, the finding exports in
  `report.rs` and `interop.rs`, and the ADR, KNOWN_GAPS and tracker changes.
- Ran: the ten OOB tests in `aegis-core/tests/live.rs` (all pass at the target),
  the whole `aegis-core` suite, `cargo test --workspace --exclude aegis-desktop`
  (result below), four mutation runs that remove one fix each (table below), and
  two new reproductions (appendix). Scratch edits were reverted; nothing but
  this document is committed.
- Not run: the UI tests (`node_modules` is not installed in this workspace and
  was not installed for the review), `aegis-desktop` (needs GTK development
  libraries), a real window, a real Secret Service, a real `aegis-oob` on a
  network, `scripts/test-netns.sh`.

## Do the regression tests fail without their fixes?

Each mutation removed one fix from the source at `18588d2` and ran only the
matching test. All four fail, so each test really depends on its fix.

| First-round finding | Test | Mutation | Result |
|---|---|---|---|
| F-1 (port, scheme, path) | `a_poll_host_named_by_any_include_rule_is_refused_whatever_its_port_scheme_or_path` | `poll_url_outside` no longer calls `Scope::names_host` | FAILED |
| F-1 (name into an in-scope range) | `a_poll_name_resolving_into_an_in_scope_range_is_refused_before_it_is_dialled` | `ServiceCall::refuse` set to `None` | FAILED |
| F-6 (payload domain) | `a_payload_domain_under_a_port_limited_subdomains_rule_is_refused` | `Scope::names_below` check removed | FAILED |
| F-2 (client paging) | `a_flood_of_large_callbacks_does_not_stop_a_real_one_being_stored` | `MAX_PAGES` set to 1 | FAILED |

Two limits on that evidence:

- The F-2 test runs against `FakeOob`, a test double whose page budget
  (`live.rs`, `FakeOob::page`) measures serialised JSON. The real server
  measures something else, which is why RR-1 is not caught. The server's own
  paging test (`server.rs`, `pages_stay_under_the_size_a_client_reads_and_say_what_was_dropped`)
  uses `B` characters, which JSON does not escape.
- No test covers the dial-time loopback refusal. With the `!ip.is_loopback()`
  branch of `refuse_for` removed, the whole `aegis-core` suite still passes
  (RR-3).

## Status of the first-round findings

| ID | First-round finding | Status | Evidence |
|---|---|---|---|
| F-1 | Poll-address scope check exact and lexical | **Fixed**, one narrow residual (RR-2) | Poll address must be loopback: literal checked on save (`oob.rs:171-175`), every dialled address checked in `service_call` on the addresses it connects to (`service.rs`, `refuse` hook; `oob.rs:203-214`); host refused when any include rule names it (`Scope::names_host`); dialled addresses refused inside include addresses and ranges, carried IPv4 included (`Scope::included_addresses`) |
| F-2 | Backlog over 256 KiB stops polling | **Not fixed (reopened as RR-1)** | Client pages correctly (`oob.rs:700-768`); server page budget wrong |
| F-3 | Callbacks lost silently on restart or eviction | **Fixed** | Server `instance` and `oldest`; client cursor per poll address and instance (`oob_cursor`); warnings in `store_page` (`oob.rs:441-468`); test `callbacks_lost_to_a_restart_or_a_full_server_are_reported`. Note RR-7 on the first poll |
| F-4 | Every project stores every callback | **Fixed** | `add_oob_interaction` keeps a callback only when its token is this project's payload (`Stored::NotOurs`); others counted as `ignored`; test `two_projects_on_one_callback_server_keep_only_their_own_callbacks` asserts both the kept detail and the ignored count |
| F-5 | Scope checked before the waits; no cancel in flight | **Fixed in part; residual accepted** | Secret fetched first, scope read again before every page (`oob.rs:683-701`); a page already in flight (at most 5 s) is not cancelled, recorded in KNOWN_GAPS. Acceptable: the dial-time check runs on the scope read just before that page |
| F-6 | Payload-domain check misses qualified rules | **Fixed** | `Scope::names_below` ignores scheme, port and path (`rules.rs`, `covers_names_below`) |
| F-7 | Secret hygiene | **Fixed; two residuals accepted** | Visible ASCII only (`checked_secret`); "Forget secret" removes it; deleted project's secret removed (`lib.rs:382-385`, test `deleting_a_project_removes_its_callback_secret_from_the_keyring`); locked keyring reported; plain HTTP on the LAN impossible now that the poll is loopback only. Residuals in KNOWN_GAPS: header copy not zeroed; orphan if the keyring refuses removal |
| F-8 | Hidden characters shown as-is | **Fixed in Collaborator and WebSocket views; not in Scanner (RR-5)** | `visibleText` in `text.ts` |
| F-9 | No cap on stored callbacks | **Fixed** | `MAX_OOB_INTERACTIONS` 100,000 with a warning; see RR-6 on the warning's wording |
| F-10 | UI and server notes | **Fixed** | Load errors shown; server takes the secret from the header only and compares in constant time (the length still decides early, which only reveals the secret's length) |

## New findings

| ID | Severity | Title | Blocks release |
|---|---|---|---|
| RR-1 | Medium | Server sizes pages by raw bytes, so escaped characters push an answer past 256 KiB and stop polling for good | Yes |
| RR-2 | Low | An in-scope name that resolves to this machine does not stop a poll to the same loopback address | No |
| RR-3 | Low | The dial-time loopback refusal has no test | No |
| RR-4 | Low | DNS-only callbacks become High findings at Firm confidence, though the payload host is written literally | No |
| RR-5 | Low | Callback text reaches Scanner findings without the hidden-character escapes | No |
| RR-6 | Low | The "full" warning asks for a clear that does not exist, and each later poll skips one more callback | No |
| RR-7 | Info | Notes: first-poll gap, migration 13 edited in place, count per insert, escape list gaps | No |

### RR-1 (Medium, blocker): pages are sized by raw bytes, not by the JSON sent

**Where.** `crates/aegis-oob/src/store.rs:115-143` (`Interactions::page`):
`size = entry.detail.len() + entry.source.len() + 128`, against
`POLL_PAGE_BYTES` = 192 KiB (`server.rs:260`); the answer is
`serde_json::to_string(&page)` (`server.rs:250-254`). The HTTP listener keeps
the raw request head as text (`http.rs:20-21`, `from_utf8_lossy`), so control
characters survive into `detail`.

**What.** JSON writes each control character as a six-byte `\u00XX` escape and
each `"` or `\` as two bytes. A request head of 8 KiB (the listener's
`MAX_HEAD`) made of such characters counts as about 8 KiB in the budget but
serialises to up to 48 KiB. About six such requests to the public HTTP listener
make one page larger than the client's 256 KiB cap. The client then gets
`ResponseTooLarge` on every poll, its cursor never moves, and detection for the
project stops: the original F-2 again. Reproduced (appendix, `review_rr1`): 40
callbacks of 8 KiB of U+0001 give a 1,133,038-byte answer to a client asking
for `limit=200`. Requests need no token, so anyone who can reach the listener
can do this, including a target that has seen one payload host. The client's
error text then tells the operator to "update aegis-oob to a version that
pages its answers", which is wrong for a current server.

**Fix.** Measure each entry as it will be sent, `serde_json::to_string(&entry)?.len()`,
against the budget. Optionally also replace control characters in `detail`
with U+FFFD on the server, as the Burp XML export already does. Add a server
test with escape-heavy details (control characters and `"`), asserting the
whole HTTP answer stays under 256 KiB, and make the client's `FakeOob` measure
the same way. In the client, reword the `ResponseTooLarge` message so it does
not blame the server's version.

### RR-2 (Low): an in-scope name on this machine does not stop a loopback poll

**Where.** `oob.rs:183-199` and `oob.rs:203-214`. Name rules are compared with
names and address rules with addresses; a name rule is never resolved.

**What.** When the project tests a local lab application by name (scope
`juice.test`, with `/etc/hosts` mapping it to 127.0.0.1) and the operator types
the poll address as `http://127.0.0.1:<that application's port>`, the secret is
sent to the target. Reproduced (appendix, `review_rr2`; the test resolver maps
every name to 127.0.0.1). The loopback-only rule makes this the only remaining
way for the secret to reach a target, and it needs the operator to type the
target's own port, so the risk is small. The amendment's wording, that the
host "must not be named by any include rule" and "no dialled address may fall
in an include rule's address or range", is accurate, but it does not cover
this case, so "the secret never reaches a target" still holds only with that
caveat.

**Fix, either of:** stop sending the secret at all: the server sends a nonce
and the client answers with `HMAC(secret, nonce)` (also closes F-7's
zeroisation residual, since the secret never goes into a header); or, at save
and before each page, resolve the project's exact-name include rules and refuse
a dialled loopback address and port that one of them resolves to and allows.
The first removes the whole class "secret sent to the wrong listener" and is the
one I'd recommend. Otherwise record the case in KNOWN_GAPS.

### RR-3 (Low): the dial-time loopback refusal has no test

With the `!ip.is_loopback()` branch of `refuse_for` (`oob.rs:207-209`) removed,
every `aegis-core` test still passes. The literal check on save is tested
(`192.0.2.10`), but not a name that resolves off this machine, which is the
case the hook exists for (rebinding). Add a test with a resolver that answers a
public or private address for the poll name and assert the poll is refused with
no connection made.

### RR-4 (Low): DNS-only callbacks become High findings at Firm confidence

**Where.** `crates/aegis-proxy/src/active.rs:258-265` (`oob_values`) and
`oob.rs:350-372` (`scanner_finding`).

**What.** Both payloads carry the payload host literally:
`http://<host>/` and `$(nslookup <host>)`. Web application firewalls, log
pipelines, mail and link scanners resolve host names they find in request
values without executing anything. Such a DNS lookup alone yields a High
"blind command injection" at Firm confidence, or a High blind SSRF at Firm.
The token being unique proves which probe carried the value, not that the
value was executed or fetched. Against the project rule that nothing may
mislead, the confidence is too high.

**Fix.** Build the queried name in the shell so it never appears literally, for
example split the token: `$(nslookup t1$(echo t2).<domain>)`, where only a shell
produces `t1t2.<domain>`; a DNS callback for the joined name is then strong
evidence. For SSRF, rate a DNS-only callback Tentative (or report it as a
separate "external DNS interaction" kind at lower severity) and keep Certain
for an HTTP(S) request.

### RR-5 (Low): hidden characters reach Scanner findings unescaped

`scanner_finding` copies up to 500 characters of the callback's `detail` into
the finding's evidence (`oob.rs:387`). That text is written by whoever made the
callback. `ScannerView.tsx:398` shows evidence as plain text without
`visibleText`, so the bidi and zero-width tricks fixed in F-8 come back on the
Scanner screen and in the HTML report. Exports are otherwise safe:
`report.rs` escapes HTML and XML, and `interop.rs` handles `]]>` in CDATA.
Use `visibleText` for evidence too. The `HIDDEN` set also misses U+2028 and
U+2029 (line and paragraph separators), U+180E, U+FFF9 to U+FFFB and the tag
characters U+E0000 to U+E007F.

### RR-6 (Low): the "full" warning is not actionable

`oob.rs:513-520` tells the operator "Clear old ones to keep collecting", but no
command clears stored callbacks (searched the engine, store and UI). Also,
`after` is moved past the callback that did not fit before `break`
(`oob.rs:473`), so each later poll skips one more callback while the project
is full. Add a clear (or a per-payload delete), or change the warning to say
plainly that new callbacks are not kept, and do not advance the cursor past the
one that was refused.

### RR-7 (Info)

- The gap warning needs a cursor (`oob.rs:463`, `after > 0`), so callbacks the
  server dropped before a project's very first poll are not reported. This
  matters for scanner payloads planted while nobody had the Collaborator screen
  open. A warning when the first poll finds `oldest > 1` would cover it.
- Migration `project_0013.sql` was edited in place. It was never in a released
  package (the 0.10.0 package predates it), so this is fine for users, but any developer
  database opened by a build of `30d835b` or `37ff8eb` has the old schema 13 and
  needs recreating.
- `add_oob_interaction` runs `SELECT COUNT(*)` on every insert; near the
  100,000 cap that is a full count per callback. A counter in `oob_cursor` or a
  `MAX(id)`-based check would be cheaper.

## The scanner's payloads (37ff8eb), under ADR-0038

| Question | Answer |
|---|---|
| Where do planted payloads go? | Only into requests the active scanner already sends, through `Egress::send` and the scope gate, counted against `MAX_ACTIVE_REQUESTS` (`scan.rs:296-333`). Planting adds no new destination. The payload domain passes rule 4 before a scan uses it (`oob_scan_domain` runs the full `oob_ready` checks) |
| Is each callback tied to the right request? | Yes, by a 100-bit token unique to one probe of one parameter, stored with the base exchange id, the check and the parameter (`plant`, `PayloadOrigin`). The finding names the base exchange, as every other active-scan finding does; the probe request itself is not linked, which matches the project's convention |
| Can a callback cross projects? | No. Tokens are looked up only in the polling project's database, and callbacks with other tokens are not stored (F-4 fix), so neither the callback nor a finding can land in another project |
| Is the finding's evidence sound? | The detail states the exchange, parameter, payload host, protocol, source and time; the evidence is the callback's own text (up to 500 characters), escaped in every export. Confidence for DNS-only callbacks is too high (RR-4), and hidden characters are not escaped on screen (RR-5) |
| When do findings appear? | Only when the Collaborator screen polls; the Scanner summary says so. With RR-7's first-poll gap, a scan whose callbacks were evicted before the first poll would show nothing and no warning |

## Do the amendments weaken ADR-0038?

No. They tighten it:

- Rule 3 now restricts the poll to this machine and checks the addresses
  actually dialled, which is stronger than the original "not admitted by the
  scope". The one gap (RR-2) existed before and is narrower now.
- Rule 4 now ignores scheme, port and path, which is stricter.
- Rule 2's "one GET" becomes up to ten paged GETs per poll. Each page reads the
  scope again and has the same 5 s and 256 KiB limits, so the change adds no
  exposure; it is what F-2 needed.
- Rule 6 stops storing callbacks of other projects. That narrows "every
  interaction pulled is stored" to this project's interactions, which is the
  intent of R-10 (survive a restart) and fixes F-4.
- The review bar's "scope revocation stops the poll" is now met at page
  boundaries, not for a page in flight. That residual is stated openly in the
  amendment and in KNOWN_GAPS, and the dial-time check makes it hard to exploit.
  I accept it.
- One wording point: the amendment says a page "stays under 192 KiB". It does
  not, until RR-1 is fixed.

## Conformance with ADR-0038 as amended

| Rule | Requirement (amended) | Status |
|---|---|---|
| 1 | Operator-only settings; off by default | **Met** |
| 2 | `service_call` GETs, 5 s, 256 KiB, paged under 192 KiB, up to ten pages | **Not met**: client met; server page budget wrong (RR-1) |
| 3 | Poll on this machine only; host not named by any include rule; dialled addresses outside include addresses and ranges | **Met**, residual RR-2; dial-time loopback branch untested (RR-3) |
| 4 | Payload domain a DNS name, not a public suffix, not named by any include rule | **Met** |
| 5 | Polling only while the project is open and OOB on; scope read right before each call | **Met**, in-flight residual accepted |
| 6 | Tokens stored with exchange, probe and parameter; only this project's callbacks kept; restart and loss reported; cap | **Met**, notes RR-6 and RR-7 |
| 7 | Secret in the keyring, visible ASCII, forgettable, removed with the project; header only on the server | **Met**, zeroisation and orphan residuals accepted |
| Review | Endpoint cannot be steered to a target or third party | **Met**, apart from RR-2's local-name case |
| Review | Scope revocation and project close stop the poll | **Met at page boundaries** (accepted residual) |
| Review | The secret never reaches a target | **Met**, apart from RR-2 |

## Test run

`cargo test --workspace --exclude aegis-desktop` at `18588d2`: 499 passed, 0 failed, 5 ignored, across 60 test binaries. `aegis-desktop` and the UI tests were not run (see Method).

## Release decision

Not yet. Fix RR-1 with an escape-heavy server test that fails first, align
`FakeOob`, and correct the client's error text. Once a reviewer confirms that
fix and test, C4 (client and scanner payloads) can ship in a release. Before
or with that release, either fix RR-2 to RR-6 or list them in
`docs/security/KNOWN_GAPS.md`. RR-3's test and RR-5's escape are a few lines
each, and RR-2's HMAC handshake would also retire F-7's zeroisation residual.

## Appendix: reproductions

`review_rr1`, added to the test module of `crates/aegis-oob/src/server.rs` and
run with `cargo test -p aegis-oob --lib review_rr1 -- --nocapture`. Output:
`RR1 reply bytes: 1133038`, test passes (the problem is present).

```rust
#[test]
fn review_rr1_escaped_control_bytes_push_a_page_past_256_kib() {
    let log = Interactions::new(100);
    for _ in 0..40 {
        log.record(Protocol::Http, "203.0.113.9".into(), None, "\u{1}".repeat(8 * 1024));
    }
    let reply = poll_reply(&head("/interactions?after=0&limit=200", "X-Aegis-Secret: s3cret"), &config(), &log);
    eprintln!("RR1 reply bytes: {}", reply.len());
    assert!(reply.len() > 256 * 1024);
}
```

`review_rr2`, appended to `crates/aegis-core/tests/live.rs` at `18588d2` (uses
its helpers `engine`, `lab`, `FakeOob`, `poll_api`, `oob_input`). Output:
`RR2 connections to the poll port: 1`, test passes (the problem is present).
As regression tests, invert both assertions.

```rust
/// RR2: an in-scope name that resolves to this machine does not stop a poll
/// to the same loopback address (the test resolver maps every name to 127.0.0.1).
#[tokio::test(flavor = "multi_thread")]
async fn review_rr2_in_scope_name_on_loopback_still_receives_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let oob = Arc::new(FakeOob::default());
    let port = poll_api("s3cret", oob.clone()).await;
    let id = aegis.create_project("rr2").unwrap().id;
    aegis.add_rule(&id, &lab("juice.test")).unwrap();
    aegis
        .oob_settings_set(&id, oob_input(true, &format!("http://127.0.0.1:{port}"), "cb.example.org", Some("s3cret")))
        .await
        .unwrap();
    aegis.oob_poll(&id).await.unwrap();
    eprintln!("RR2 connections to the poll port: {}", oob.connections());
    assert_eq!(oob.connections(), 1);
}
```
