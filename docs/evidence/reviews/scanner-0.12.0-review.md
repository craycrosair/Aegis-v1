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
