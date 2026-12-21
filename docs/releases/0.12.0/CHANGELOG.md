# Aegis 0.12.0: changelog

Kept by the integrator as work is merged into `claude/project-thread-765j5h`. Each entry names
the commit it came from. Nothing here has been opened in a real window until `VALIDATION.md`
says so.

## Since 0.11.0 (`8856ba7`)

### Interface

- Keyboard use on every remaining screen: Start, Set up, Dashboard, Scope, Access, Session,
  Decoder, Comparer (step through changes with N and P), Projects and Agents. The tool bar can
  be reordered and tools hidden. Session handling's sample extractor and example placeholders
  are gone. (`4826e68`, Design)
- Workbench shell: page and workspace layout with splitters that keep their position, and
  `tokens.css` kept as a W3C design-tokens file. (`c377a2e`, `d4791b7`, Design)
- History and Logger columns by priority: Method, Host, Path and Status always show and Path
  can no longer be hidden; the other columns give way when the table is narrow. A column chooser
  on the header row shows, hides, moves and sizes columns, and the layout is kept per table.
  Fixes F-07. (`c563530`, Design)
- One message editor for Repeater, Intercept, Intruder and Sequencer: at least ten lines, Raw,
  Pretty and Hex views, find, wrap, and Enter as a new line (Ctrl+Enter runs the tool). Intruder
  positions and Sequencer's base request are no longer two lines high, and Enter adds a payload
  line. Fixes F-08. (`8b508c7`, Design)

### Scanner

- One issue per root cause: an issue is the check, the origin, the path without its query
  string (left out for site-wide header and cookie weaknesses) and the parameter, cookie or
  header. Every sighting is kept as an occurrence with its own exchange and evidence, up to 1000
  per issue. Reports and the Burp issues export print one issue with its occurrences. Fixes
  F-10. (`da262c0`, Scanner and Collaborator)
- Project schema 14 adds the issue and occurrence tables; existing findings are imported once.
  The 0.11.0 table is still written, so the down migration returns a project to schema 13 with
  nothing lost. (`da262c0`)

### Collaborator

- The poll address is taken in the form `aegis-oob` prints it, and the scope check on it now
  looks at the port, so a poll server on another port of an in-scope host is accepted. ADR-0038
  fourth amendment. Fixes F-05. **Collaborator is not for release** until the independent
  re-check of this change is recorded. (`96b9d35`, Scanner and Collaborator)

### Packaging

- Manual pages for `aegis-desktop`, `aegis-mcp` and `aegis-oob`, and a package description
  wrapped to Debian's line length, which clears the two lintian warnings 0.11.0 had.
  (Integrator)
