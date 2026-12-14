# SEC-1 evidence: notes

## The missing screenshot

`accept-runtime.txt` is the raw output of `scripts/accept-runtime.sh target/release`
and is kept exactly as it was produced. Its line

    screenshot: docs/evidence/wp2/sec1/aegis-window.png

names a file that **is not in this repository**. It was not committed with the rest
of this directory, appears in no commit of any branch, and is not in the working
tree or under `target/`. It is also in none of the 32 unreferenced working-tree
snapshots in the object store (searched on 2026-12-09, read-only; those taken
after the run do not have it either). It cannot be recovered, and none has been recreated or
substituted: the `aegis-window.png` files under `wp1`, `wp1.1` and `wp2/runtime`
come from other runs of other builds and say nothing about this one.

**Visual evidence of the SEC-1 build's window therefore does not exist.** What
stands in its place is the script's own text output in `accept-runtime.txt`
(window present after 30 s, MCP `aegis_status` open and closed, socket and
directory permissions, no TCP or UDP listener or connection, clean exit) and
`second-instance.png`, which shows the "in use" refusal of a second instance (taken
on a virtual display). Nothing else in SEC-1.md relies on a window screenshot.
