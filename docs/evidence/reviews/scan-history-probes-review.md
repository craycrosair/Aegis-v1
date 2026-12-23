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
