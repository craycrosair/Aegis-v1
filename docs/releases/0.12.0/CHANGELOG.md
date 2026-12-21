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

### Packaging

- Manual pages for `aegis-desktop`, `aegis-mcp` and `aegis-oob`, and a package description
  wrapped to Debian's line length, which clears the two lintian warnings 0.11.0 had.
  (Integrator)
