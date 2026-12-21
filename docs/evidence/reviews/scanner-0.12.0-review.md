# Scanner 0.12.0: independent review of merged work

- Reviewed: `claude/project-thread-765j5h` at `6035d3f`, the Scanner work merged
  there that had no independent review: `772e91f` ("Not found in last scan", dismiss
  and reopen, migration 16 and its down migration), `23d7e6e` (Burp issues export),
  and the insertion points of `fd922e7` and `e617959` (multipart and XML in
  particular: boundary handling, DOCTYPE refusal, escaping).
- Reviewer: independent review thread, from the artifacts only. Date: 2026-12-21.

## Verdict

**Releasable after one Medium fix.** The migration, dismissal, Burp export and the
escaping of payloads into JSON, XML, multipart, headers and cookies are sound, and the
parsers fail safe on everything malformed I tried. One finding matters for the
product's honesty rule: "Not found in last scan" is set when a WAF, a rate limit or an
outage answered every probe, which tells the tester a weakness is gone when the check
never reached it.

| # | Severity | Finding |
|---|----------|---------|
| S-1 | Medium | Any HTTP answer counts as "answered". A re-scan whose every probe got 403, 429 or 503 marks the issue "Not found in last scan" (reproduced for all three). |
| S-2 | Low | Body insertion points ignore `Transfer-Encoding: chunked`: a chunked multipart body yields points, and a probe changes the value's length without the chunk size, so the request is malformed. (A chunked JSON body yields none, so the behaviour is also inconsistent.) A rejected malformed probe then feeds S-1. |
| S-3 | Low | A multipart part named only with `filename*=` (RFC 5987) is treated as a field, so probes overwrite the uploaded file's bytes; a quoted field name holding `;` (`name="a;b"`) is recorded as `a`, which is the wrong issue identity. |
| S-4 | Info | XML namespace declarations (`xmlns:s="…"`) become insertion points; a probe there changes the namespace, so it mostly yields a parse error and wastes probes. |

## "Not found in last scan", dismiss and reopen (`772e91f`)

**Migration 16** adds two nullable columns (`retest_clean_at`, `dismissed_at`); it is
additive and rewrites nothing. The down migration drops both inside `BEGIN IMMEDIATE`
and sets `user_version` to 15; no index or view uses the columns, and `DROP COLUMN`
needs SQLite 3.35 or later, which Debian 12 (3.40) and current Kali meet. Covered by
`down_migration_to_15_keeps_every_issue`.

**The mark.** `scan_record_active` writes the findings and the marks in one immediate
transaction; a place is marked only when the scan built probes for it, every probe of
that check at that place got an HTTP answer, and the same scan raised no finding with
that identity. Out-of-band checks are never marked, passive scans never mark, a
cancelled scan marks only places it finished, a later sighting clears the mark, and a
probe with no answer leaves it unmarked (`an_unanswered_probe_leaves_an_issue_unmarked`).

**S-1.** "Answered" means any HTTP response (`scan.rs`, `tally.answered += 1` right after
`got.response` is `Ok`). The existing test covers a dropped connection, not a refusal.
Reproduction: the switchable-origin pattern from `tests/live.rs`, with an origin that
reflects `q` until told to answer every request with a fixed status and a "Request
blocked" page:

```
REVIEW every probe answered 403: answered=6 failed=0 marked_not_found=true
REVIEW every probe answered 429: answered=6 failed=0 marked_not_found=true
REVIEW every probe answered 503: answered=6 failed=0 marked_not_found=true
```

The export then writes "every probe was answered without a sign of it" into the Burp
issue. Fix direction: count a probe as answered for the mark only when its status is in
the same class as the base exchange's answer (and never 401, 403, 407, 429 or 5xx when
the base was not), or keep a per-place "blocked" count and leave the place unmarked when
any probe was refused; add the reproduction above as a test.

**Dismiss and reopen** set and clear `dismissed_at` (reopen also clears the mark),
answer `NotFound` for an unknown id, keep every issue and occurrence, and are audited.
A later sighting does not undo a dismissal, as documented.

## Burp issues export (`23d7e6e`)

Dismissed issues are left out unless `include_dismissed`; the HTML and XML reports list
them, marked. The state goes as the first line of `issueDetail` because Burp's format has
no field for it. All text goes through the existing `cdata()`, which splits `]]>` and
replaces control characters, so target-controlled evidence cannot break the XML. Covered
by `the_burp_export_leaves_dismissed_issues_out_and_states_not_found`. Note that a tool
importing the file still sees a "not found" issue at its original severity; the line in
the detail is the only signal, which is the honest limit of the format.

## Insertion points (`fd922e7`, `e617959`)

Checked by reading `aegis-proxy/src/active.rs` and with a scratch test calling
`insertion_points_for` and `with_value` on 14 crafted requests, placing the payload
`PAY<"'` + CR LF + `--XyZ` into the first point.

**Escaping, by place:** query, form, cookie and path values are percent-encoded; headers
percent-encode control bytes; JSON escapes quotes, backslashes and control characters (a
JSON number becomes a string holding the payload, as documented); XML turns the five
special characters into entities and control characters into character references;
multipart percent-encodes CR and LF only. In every case the payload could not end its
value, add a header line or start a boundary line (the probe body kept
`PAY<"'%0D%0A--XyZ` on one line inside the part). `Host`, `Cookie`, framing and routing
headers and an absolute-form target's authority are never points.

**Multipart boundary:** taken from the first `Content-Type` only when it is
`multipart/form-data`, quotes stripped, at most 200 bytes; a delimiter counts only at
the start of a line, so the same text inside a value is part of the value; the closing
`--` ends the walk; parts with a `filename` are skipped; a request with two
`Content-Type` headers or a body that does not follow its boundary gives no points
(fails safe). S-2 and S-3 are the gaps.

**XML:** any `<!doctype` anywhere in the body (even inside a comment) gives no points,
and so does any other `<!` declaration outside CDATA or a comment, so the scanner never
sends or edits entity definitions. Bodies that are not UTF-8, not well nested, deeper
than 32 levels, or with a `>` inside an attribute value give none. Byte offsets stay
correct with multi-byte names and values. Comments, processing instructions and CDATA
are skipped, not edited.

## Tests and method

- `cargo test --no-fail-fast --workspace --exclude aegis-desktop` at `6035d3f`: 656
  passed, 0 failed.
- Scratch tests (not committed; tree restored): the S-1 reproduction in
  `aegis-core/tests/live.rs`, and the insertion-point probes in an `aegis-proxy` test.

## Re-check of S-1 to S-4 at `7baf58b` (2026-12-21)

- Reviewed: `7baf58b` on `claude/project-thread-48re2n` ("scanner: fix review findings
  S-1 to S-4").

**Verdict: releasable.** All four are fixed; one residual limit for S-1 is noted below.

| Finding | Status | Evidence |
|---------|--------|----------|
| S-1 Medium | Fixed | A probe counts toward "Not found in last scan" only when its status is in the same class as the recorded exchange's, and never when it is 401, 403, 407, 429 or 5xx unless the recorded exchange got that same status; an exchange with no recorded response never counts. Each refused re-test is noted in the scan's errors. My reproduction now leaves the issue unmarked for 403, 429 and 503. |
| S-2 Low | Fixed | A body with `Transfer-Encoding` other than `identity` offers no body, multipart, JSON or XML points; query and other points stay. |
| S-3 Low | Fixed | Disposition parameters are parsed with quoted strings and backslash escapes; `filename` and `filename*` both mark a file part; `name="a;b"` and `name="q\"x"` are read whole. |
| S-4 Info | Fixed | `xmlns` and `xmlns:*` attributes are no longer points. |

**Residual (Info).** A WAF that answers a blocked probe with status 200 and a block page
still passes the status test: with every probe answered "200 Request blocked", my
reproduction marked the issue "Not found in last scan". Comparing the response to the
recorded one (length, or the absence of the recorded page's distinctive text) would
close it; until then, the export's sentence "every probe was answered without a sign of
it" is true but can mislead, and the case belongs in the Scanner's known limits.

Tests: `cargo test --no-fail-fast --workspace --exclude aegis-desktop` at `7baf58b`: 666
passed, 0 failed. Scratch test not committed.

## Scan setup out-of-band line (`ad5d763` on `claude/project-thread-48re2n`)

Reviewed 21 Dec 2026, read-only. **Releasable; nothing to fix.**

- New command `scan_oob_state` calls `oob_ready`, the same check an active scan makes
  before it plants payloads: the project's out-of-band client is on, the poll URL is
  outside scope, and the payload domain passes `checked_domain`. It only reads the
  project database: no network, no keyring, no payload made. It returns on or off, the
  payload domain when on, and the engine's reason when off. Because it is the scan's own
  check, the line cannot say "on" when a scan would plant nothing, or the reverse.
- The command is declared in `build.rs`, registered and granted in `main.json`; checked by
  script at `ad5d763`: 128 declared, 128 registered, 128 granted, the same set.
- The Scanner reads the state every 5 s and clears the timer when the view goes; the text
  is rendered as React text.
- `live.rs` `an_active_scan_plants_collaborator_payloads_and_a_callback_becomes_a_finding`
  passes here (it checks the state off and then on).
- Info: the command runs its database reads on the async thread instead of through the
  blocking pool that most commands use (`run`). They are two small reads every 5 s, so
  this does not matter now.
