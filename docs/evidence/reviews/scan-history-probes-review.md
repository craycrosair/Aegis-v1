# Review of `d336885`: Scan history leaves out what the active scanner sent

Independent review, 23 December 2026, of `d336885` on `claude/project-thread-y27e24`, on top of
`0679390`. It is for the release after 0.12.1.

**Verdict: pass, with three Low findings.**

Checked with:

- `aegis-core --test engine_tools`: 19 passed, the 2 new tests included;
- `aegis-proxy` passive tests: 27 passed;
- a scratch test of `scan_probe`.

## No real finding is lost

Scan history now reads these sources only:

- `Proxy`, `Repeater`, `Operation` and `Import`, stored with no tool;
- `Intruder`, `Sequencer` and `Crawler`, stored by their tool.

The store filter (`project_db.rs`) leaves out only rows whose tool is `scanner`. Still read:

- Aelo's and agents' approved sends, session macro steps, WebSocket replays and Follow redirect,
  because all of them are Repeater rows without a tool;
- the crawler and Intruder.

Extensions send nothing in this build. With the filter removed,
`scan_history_leaves_out_what_the_scanner_sent` fails, so the test holds the change.

**E-1, Low: the filter is a list of what to read.** A row with a source or tool that the list does
not name drops out of Scan history without a word. That could be a later tool, or an archive from
a build with another tool. Read everything except `tool = 'scanner'` instead.

**Info.** Intruder and Sequencer rows still count each request. An Intruder attack on
`?password=` adds a sighting for every payload, which is the counting this commit removes for the
scanner. They are meant to count, so this only needs naming.

## Fixed issues and retests

- **Scan history.** It can no longer reopen a fixed issue through a probe; the new test proves it.
- **The active scan.** It now records what only a probe's answer shows, with `observed_at: None`,
  so such a sighting opens an issue marked as fixed. That is a current sighting, from an answer
  the scan just received, so it is right. The text of an "Open again" issue could say that a
  probe found it.
- **Retests and Mark as fixed.** They are unchanged: `retests.record` is untouched, and the
  passive findings of a probe do not write retest results.

## The scanner's own values

`scan_probe` makes sure of three things:

- it leaves out `password-in-url` and `session-token-in-url`, whose values the scanner wrote;
- it leaves out what the recorded answer already showed, by kind, place and evidence;
- it reports each kind and place once for the request, not once for each probe.

**E-2, Low: a reflected Collaborator payload can make an issue.** With Collaborator on, the SSRF
payload is `http://<token>.<domain>/`. A page that puts a parameter into an `src` on an HTTPS page
then shows the scanner's own address, and `scan_probe` reports **mixed content** with evidence
"an src of http://". The scratch test of `scan_probe` confirmed it: recorded `<img
src="https://cdn.test/a.png">`, probe `<img src="http://tok123.oob.test/">`. Fix: leave out a
probe finding whose evidence holds the value the probe placed. The probe knows that value.

**Info.** An SQL payload that brings up an SQL error now also gives an `error-disclosure` issue,
beside the active SQL error issue: one cause, two issues.

**Scope and dismissed issues.** Probes go out only in scope, and their findings attach to the
recorded request's host and path. A dismissed issue stays dismissed when it is seen again, as
before.

## KNOWN_GAPS

The note is accurate:

- older sightings stay, with the reason;
- an issue that such a sighting reopened stays open;
- new scans add none;
- "Clear findings" and a new Scan history count from the start, and the note says that this also
  drops dismissals and Mark as fixed.

## Evidence in the window, the reports and the export

- **The window.** It shows the probe as the evidence (`evidence_exchange_id`) beside the recorded
  exchange, as for active findings.
- **The HTML and XML reports.** They give the recorded exchange's number with the probe's evidence
  text.
- **The Burp issues export.** It attaches the recorded request and response (`issue.exchange_id`),
  which do not hold the evidence, for example the stack trace.

**E-3, Low.** Active findings already had the export gap. It now covers these issues too. Export
the evidence exchange where there is one, and number it in the reports.

## Merges

- `d336885` merges with `765j5h` at `8ae5e5d` without a conflict.
- The result also merges with `5f494be` without a conflict.
- On the tree with all three:
  - `aegis-core --test ai` passes 36 and `--test engine_tools` passes 19;
  - the `aegis-model` tests pass;
  - `tsc` is clean and vitest passes 733.

## Delta: `d47b2c2` (follow-up to E-1, E-2 and E-3)

**Pass, with one Low finding (F-1).** The author sent no report, so I checked each claim in the
commit message myself.

Tests:

- **`d47b2c2` alone:** `cargo test --workspace --exclude aegis-desktop` passes 853, fails 0
  (7 ignored).
- **Merged with `8ae5e5d` and `5d467b5`:** the merge is clean, and 903 pass, 0 fail.

### E-1: fixed

- Scan history now uses the store's new `not_source` rule. For the scanner this is
  `e.tool IS NOT 'scanner'`, so no list of sources remains to fall out of date.
- The new store test builds one row of each of the eight sources and leaves each one out in
  turn. Each time the other seven come back.
- **Info.** A row whose `tool` this build doesn't know makes the history read fail as corrupt,
  so Scan history stops with an error. It doesn't skip the row without a word. Such a row can
  only come from a later build that adds a tool without a schema change: a newer schema, or a
  newer archive, is refused on open.

### E-2: fixed

An issue that the probe's answer shows only because the page repeats the probe's value is
dropped. I checked the opposite error too, with probes that put the value inside a real issue.
Each real issue is kept with its own evidence:

| Real issue | How the value appears | Kept as |
|---|---|---|
| Traceback | the SQL value, raw and HTML-encoded | `error-disclosure` |
| `include(` warning | the traversal path | `error-disclosure` |
| HTTP script | the Collaborator address, percent-encoded in its query | `mixed-content` |

A real issue can't be lost because its evidence holds a short, common value, for two reasons:

- Every value the scanner places is its own long string, so no short, common value is ever
  placed. The values are `aegis'"`, `aegis\`, `aegis')`, a run-unique marker with its suffixes,
  the traversal paths, the redirect address and the Collaborator values.
- What is kept is decided by the issue's kind and place in the answer read again without the
  value, not by matching its evidence text.

The author's tests also show these cases:

- the value in other encodings, including double percent-encoding, `&amp;` entities and JSON and
  `\x` escapes;
- an Origin that comes back with credentials is still reported.

### E-3: fixed

The Burp, HTML and XML exports were checked from a scratch engine test, while the probe was kept
and after it was deleted:

- **Burp issues XML, probe kept:** the issue carries the probe's request and response, so the
  answer holds the evidence. The detail says "Evidence (exchange N)", and each occurrence line
  says "exchange R, evidence in exchange N".
- **Burp issues XML, probe deleted:** the trigger from migration 0018 clears the probe id and
  marks the evidence gone. The issue then carries the recorded request and response, and the
  detail says so in a sentence.
- **HTML report:** shows "Evidence in #N" and "#R, evidence in #N", or "whose exchange was
  deleted" and "evidence deleted".
- **XML report:** marks the evidence with `exchange="N"`, or `exchange_deleted="true"`.
- **Valid XML:** both XML files, and the Burp file, parse with Python's ElementTree in both
  states. This held with a project name holding `<&>"`.
- **Still imports:** each Burp request and response decodes from base64. The layout of the
  issues element is unchanged. Aegis itself imports Burp saved items, not issues XML, so I could
  not check an import into DefectDojo here.
- **Redaction: no change.** Occurrence targets are still masked (SEC-9). The raw request in the
  Burp issues export was never redacted, as in Burp itself, so the probe's request carries the
  recorded request's cookie and `Authorization` header as before (Info).

### F-1 (Low): an SQL error is still two issues on an ordinary site

The commit drops `error-disclosure` only from the answer to the SQL probe itself. A site that
breaks on any quote also breaks on the reflected-HTML probe, whose value carries `"'<>`. That
probe comes first and reports the same database error as `error-disclosure`.

I reproduced this with a scratch lab page that answers "You have an error in your SQL syntax"
whenever `q` holds a quote. One scan gave:

- `sql-error` in probe 3;
- `error-disclosure` in probe 2, at the same place, with the same evidence
  ("you have an error in your sql syntax").

The author's test site errors only on the exact value `aegis'"`, so the test cannot see this.

**Suggested fix:** when the scan reports `sql-error` at a place, drop an `error-disclosure` at
the same place whose evidence is a database signature, whichever probe's answer it came from.
Then test against a site that errors on any quote.

**Info.** A second, unrelated error that shows only in the SQL probe's own answer is folded into
the SQL issue. An error the site shows without a probe is still found in the recorded traffic.
