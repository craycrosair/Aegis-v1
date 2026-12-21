# Scanner: live progress and new passive checks, independent review

- Reviewed: `claude/project-thread-48re2n` at `eb5b259`: `e2b8c78` (live progress for
  running active scans) and `eb5b259` (passive checks for passwords in URLs, private IP
  addresses, cacheable authenticated responses; mixed-content stylesheets).
- Asked: false positives, and values copied into findings that should be hidden.
- Reviewer: independent review thread, from the artifacts only. Date: 2026-12-21.

## Verdict

**Releasable after two fixes (one Medium, one Low).** The new checks copy no secret into a
finding's own fields, but the reports print the request line of each occurrence, so the
password-in-URL finding hands the password itself to everyone who reads the report.
The cacheable-response check fires on anonymous pages of every Django, Laravel or
Angular site.

| # | Severity | Finding |
|---|----------|---------|
| P-1 | Medium | The HTML, XML and Burp reports list each occurrence's full request target, so a "Password in the URL" issue prints the password (reproduced in all three formats). The same applies to any other secret in a query string, but this check makes it certain. |
| P-2 | Low | "Authenticated response may be cached" treats any cookie whose name contains `token` as a session cookie, so the anonymous CSRF cookies `csrftoken` (Django) and `XSRF-TOKEN` (Laravel, Angular) make every public page a finding. |
| P-3 | Low | "Password in the URL" is High/Firm. Burp rates the same thing Low, and a value is not checked to be a secret (`/forgot?password=reset` fires). |
| P-4 | Info | The body check for private addresses fires on JavaScript that lists private ranges (`"10.0.0.0/8"`) and on version strings after a letter (`v10.2.3.4`). It is Info/Tentative, which fits; skipping a match followed by `/` or preceded by a letter would remove the common cases. |
| P-5 | Low | Live progress is cleared only on the normal end of a scan. If the scan returns early with an error (for example the out-of-band plant at `scan.rs` line 516), the window keeps showing a running scan until the next one starts. |

## What I checked

**Values in findings.** `password-in-url` records only the parameter name
(``query parameter `password` ``) and the issue's path without the query (`/login`).
`private-ip-disclosure` records the header name and the address; `cacheable-authenticated-response`
records the `Cache-Control` value; mixed content records which kind of link. None copies
a cookie, an Authorization value or a password. Findings are not exposed to Aelo or to
`aegis-mcp`.

**P-1 reproduction** (scratch test in `aegis-core/tests/live.rs`): a proxied
`GET /login?user=a&password=Hunter2SecretXyz`, a passive scan, then `scan_report`:

```
finding path="/login" evidence=Some("query parameter `password`")
html:        <td class="where">/login?user=a&amp;password=Hunter2SecretXyz</td>
xml:         <request>/login?user=a&amp;password=Hunter2SecretXyz</request>
burp-issues: Seen 1 time: - /login?user=a&password=Hunter2SecretXyz (exchange 1)
```

Fix direction: in the occurrence lines of all three reports, replace the values of
query parameters with secret names (the same name list `aegis-redact` uses, at least
`password`, `passwd`, `passphrase`, `token`, `api_key`, `secret`) with a fixed marker;
the raw exchange stays in the project for the operator.

**False positives** (scratch test calling `passive::scan` on crafted exchanges):

| Exchange | New finding raised |
|---|---|
| anonymous page with `Cookie: csrftoken=…` | cacheable-authenticated-response (P-2) |
| anonymous page with `Cookie: XSRF-TOKEN=…` | cacheable-authenticated-response (P-2) |
| session cookie, `Pragma: no-cache`, `Expires: 0`, no Cache-Control | cacheable-authenticated-response (debatable; legacy headers are ignored) |
| session cookie, `Cache-Control: NO-STORE` | none (case handled) |
| session cookie, `Cache-Control: max-age=0 , no-store` | none |
| JavaScript with `"10.0.0.0/8","192.168.0.0/16"` | private-ip-disclosure, Info (P-4) |
| page text `Release v10.2.3.4` | private-ip-disclosure, Info (P-4) |
| `GET /forgot?password=reset` | password-in-url, High (P-3) |
| `GET /x?show_password=1` | none |

P-2 fix direction: drop `token` from the name parts, or exclude names containing
`csrf` or `xsrf`; consider treating `Vary: Cookie` or `Vary: Authorization` with
`private` semantics as kept private.

**Private-address check.** Correctly skips hosts that are themselves local, rejects
octets over 255 and leading zeros, ignores addresses inside longer dotted numbers and
inside `<pre>`, `<code>`, `<kbd>`, `<samp>` and `<textarea>`, and rates header
disclosures Low/Firm and body text Info/Tentative.

**Live progress.** The window polls `scan_progress`, which returns counts and the base
request's method and URL; the URL can hold a query string but goes only to the
operator's own window, where it is rendered through `visibleText`. Counts are copied
from the same tally the final report uses.

## Tests

`cargo test --no-fail-fast --workspace --exclude aegis-desktop` at `eb5b259`: 661 passed,
0 failed. Scratch tests were not committed; the tree was restored.

## Re-check of P-1 to P-5 (`2e9d1e4`) and migration 18 (`c2a7b66`), 2026-12-21

**Verdict: releasable.** All five are fixed, and migration 18 is sound.

| Finding | Status | Evidence |
|---------|--------|----------|
| P-1 Medium | Fixed | `mask_target` runs each occurrence's target through `aegis-redact`'s URL pass and shows secret values as `[hidden]`: the HTML report's "where" column, the XML report's `<request>`, the Burp detail's occurrence list and the request line in the Burp export, and the occurrences the window reads. Test: `/login?user=a&password=Hunter2SecretXyz` becomes `/login?user=a&password=[hidden]`; `api_key` too; plain queries unchanged. The raw exchange stays in the project for the operator. |
| P-2 Low | Fixed | Cookies named with `csrf` or `xsrf` no longer count as a sign-in; tests cover `csrftoken`, `XSRF-TOKEN`, `_csrf`, `csrf_token`. |
| P-3 Low | Fixed | Medium instead of High, and values such as `reset`, `forgot`, `true`, `1` or `null` do not count as a password. |
| P-4 Info | Fixed | No match right after a letter (`v10.2.3.4`) or when followed by `/` and digits (`10.0.0.0/8`). |
| P-5 Low | Fixed | `ScanRun`'s `Drop` clears the scan's cancel, pause and progress state however the scan ends, early errors included; covered by a unit test. |

**Migration 18** adds `evidence_exchange_id` and `evidence_gone` to issues and
occurrences, with indexes, and an `AFTER DELETE ON exchange` trigger that clears the id
and sets the flag, so no id points at a deleted exchange (exchange ids are AUTOINCREMENT,
so an id is never reused). The only place that deletes exchanges deletes them one row at a
time, so the trigger always runs. The upsert keeps the probe exchange with the evidence it
belongs to and clears the flag when newer evidence replaces it. The down migration drops
the trigger, both indexes and the four columns inside one transaction and keeps every
issue, occurrence and exchange (tested by `down_migration_to_17_keeps_every_issue`).
Archive import still compares the whole schema, triggers included, with this build's own,
so an archive cannot bring a different trigger. The probe exchange is shown through the
same text-only views as every other exchange.

Tests: `cargo test --no-fail-fast --workspace --exclude aegis-desktop` at `c2a7b66`: 706
passed, 0 failed.
