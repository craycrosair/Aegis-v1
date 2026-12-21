# 0.12.0: general security pass over unreviewed merged work

- Reviewed: `claude/project-thread-765j5h` at `de08663`: the GTK file dialogs and file
  writing (`53adf1a`, `12b3449`; F-02/F-03 import and export), the log file (`53adf1a`),
  the shared message editor (`8b508c7`; F-08), the `window_zoom` and `app_quit` commands
  and capabilities, and the project archive import path (ADR-0041, `f73c090`, as it stands
  now that ADR-0044 adds routing settings to the project database).
- Reviewer: independent review thread, from the artifacts only. Date: 2026-12-21.

## Verdict

**Releasable, with one Medium finding to fix or accept on purpose.** The file handling is
careful (the page never names a path, exports are written privately and atomically,
imports are size-limited), the editor renders hostile text as text, the two window
commands are bounded and scoped, and the archive importer checks the database
thoroughly. The gap is about what a valid archive carries: since ADR-0044, a project
database holds where target traffic goes, and importing one applies those settings
without a word.

| # | Severity | Finding |
|---|----------|---------|
| A-1 | Medium | An imported archive brings its upstream proxies and rules, scope rules and match-and-replace rules into force at once. A hostile archive (a "lab project" passed around, with its passphrase) can route every target connection through an upstream of its choosing (an HTTP or SOCKS5 upstream needs no password), so that upstream sees every target address, timing and all plain-HTTP traffic, and can tamper with plain HTTP. |
| A-2 | Low | `read_limited` opens the chosen file before checking that it is a regular file, so picking a named pipe (FIFO) blocks the import until something writes to it. |
| A-3 | Info | The raw editor is a `<textarea>`, so bidirectional overrides and zero-width characters in a captured message are shown as the browser renders them; the hex view shows the bytes. The Aelo cards already escape them (`visibleText`); a toggle or a marker in the raw view would help an operator spot a spoofed request. |

## File dialogs, exports and imports (`53adf1a`, `12b3449`)

- **No path from the page.** Every export and import command (`history_import_pick`,
  the exports, `project_export_archive`, `project_import_archive`) opens the GTK chooser
  in the Rust process and works on the path the operator picked; no command takes a
  path argument. The page gets back only the written path or a report.
- **The chooser:** modal, local files only (`set_local_only(true)`; a non-local choice is
  refused with a sentence), overwrite confirmation on save, a default name built by
  `file_slug` (letters and digits only, so a project name cannot add `/` or `..`), and a
  30-minute limit after which Aegis stops waiting.
- **Writing (`write_private`):** a `create_new` temporary file with mode 0600 in the same
  folder, written, synced, renamed over the target and the folder synced; on failure
  the temporary file is removed. A pre-existing file or link at the temporary name makes
  the save fail rather than be followed. Exports end up 0600 (they can hold
  credentials).
- **Reading (`read_limited`):** refuses anything that is not a regular file and anything
  over 256 MB, and reads at most limit + 1 bytes even if the file grows. A-2 is the one
  ordering gap.
- **Archive export:** sealed to a `tempfile` (0600) beside the destination and persisted
  over it; the content is encrypted under the passphrase.
- **Log file:** a 0700 folder, `aegis.log` opened with `O_NOFOLLOW`, 0600, capped,
  rotated once; a second instance appends instead of rotating under the running one. I
  found no log line that writes request or response content, headers, cookies or
  credentials.

## Shared message editor (`8b508c7`)

Raw view is a controlled `<textarea>`; pretty and hex views are text inside `<pre>`.
There is no `dangerouslySetInnerHTML` or `innerHTML` anywhere in the window's code, and
the window's CSP allows only its own scripts. Pretty printing is limited to 256 KB and
the hex view to 64 KB; search uses `indexOf` (no regular expression from the operator's
text) and stops at 10,000 matches.

## `window_zoom` and `app_quit`

`window_zoom` refuses NaN and infinity and clamps to the offered range before
`set_zoom`; `app_quit` runs the orderly shutdown and exits. Both are registered in
`build.rs` and allowed only in the `main` window's capability, which grants no plugin or
core permissions; the window has no global Tauri object.

## Archive import (ADR-0041)

The importer decrypts into a 0600 staging file, opens it read-only with
`trusted_schema=OFF`, runs `integrity_check`, requires a known schema version and a
schema identical to what this build's migrations produce at that version (so no extra
triggers, views or tables), exactly one project row, then migrates, gives it a new id,
checks foreign keys and registers it under a name stripped of control characters. A
damaged or foreign file imports nothing. This is sound.

**A-1** is about valid content. `import_project` keeps every settings table as it is, so
an archive's `upstream_proxy` and `upstream_rule` rows (ADR-0044), scope rules and
match-and-replace rules apply to the first request after import. HTTPS targets are still
verified end to end, so the upstream sees addresses and timing, not content; plain HTTP
is exposed. ADR-0044 decision 9 says the importer tells the operator that passwords must
be entered again, but nothing is said about the routing itself.

Fix direction: on import, keep the upstream proxies but set every upstream rule to
direct (or mark the imported routing "not yet confirmed" and refuse it until the operator
confirms it in Settings), and show a one-screen summary of what the archive brought
(scope rules, upstream proxies and rules, match-and-replace rules, session macros).

## Tests

The desktop crate's own tests (including `file_dialog`'s) need GTK, which is not
installed here, and were not run; the review of those parts is from reading. No scratch
code was needed.

## Re-check of A-1 (`c316982` on `claude/project-thread-m3x86k`)

Reviewed 21 Dec 2026, read-only. **A-1 is fixed; archive import is releasable**, on one
merge condition (M-1 below).

What the fix does, checked in the code:

- `aegis-store` `archive.rs`: after the staged database passes `check_staged`, one
  transaction sets `match_rule.enabled = 0`, `upstream_rule.enabled = 0`,
  `upstream_proxy.has_credentials = 0`, `session_rule.enabled = 0` and
  `oob_settings.enabled = 0`. Scope stays as saved (ADR-0041 rule 6, as amended).
- Migration `project_0019` adds `upstream_rule.enabled` (default 1, `CHECK (0, 1)`).
  `aegis-net` `Routes::pick` takes the first rule that is on **and** matches, so a rule
  that is off neither picks an upstream nor stops a later rule (test
  `a_rule_that_is_off_is_skipped_as_if_it_were_not_there`).
- The down migration deletes the rules that are off before dropping the column, so
  schema 18 can never treat an imported rule as on. That is the right direction.
- `import_archive` now returns `ImportedProject` (scope, match rules, upstream proxies
  with host and port, upstream rules, session rule names, Collaborator poll address), read
  back from the database as it now is, and the start screen and Settings, Archives show it
  with an Open project button before the project opens.
- Tests run here: `aegis-store` and `aegis-net` all pass; `aegis-core` `live` archive test
  passes.

Before the fix, the hostile archive in A-1 routed target traffic through its own upstream
the moment the project's proxy started. Now its rule is stored off and is skipped, and
its proxy has no password; the operator sees the upstream's host and port before opening.

**M-1 (merge condition): migration 18 must land before or with 19.** The runner
(`db.rs`, `open_and_migrate`) applies each migration whose number is above the database's
`user_version`. This branch jumps from 17 to 19 (`// 18 is the scanner's, landing
separately`). Any project database opened by a build that has 19 but not 18 is left at
19 and will never get migration 18 later, because `19 < 18` is false. Archives are safe
(the exact-schema check would refuse a mismatch), but project folders are not. So the
integrator must merge Scanner's `c2a7b66` (migration 18) first, or in the same merge, and
no build with 19 and without 18 may reach the owner. The integration test suite can catch
it with a check that the migration numbers have no gaps.

Info, not blocking:

- The summary's scope lines do not say when an include rule allows private addresses
  (`allow_private`); a CIDR include already reads "addresses in 10.0.0.0/8". Adding
  "private addresses allowed" would make a widened scope plain.
- Cookie jar, environments and the project's rate, redirect and timeout settings arrive
  as saved. Cookies go only to their own hosts inside scope and the rest is bounded by the
  schema's checks, so none of them sends traffic somewhere new; noted for completeness.
