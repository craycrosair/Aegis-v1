# Aegis 0.12.0: validation

What has been checked, how, and with what result. "Cloud" means the automated checks in the
cloud workspace; "Kali" means a run on the owner's Kali machine; "Window" means someone used it
in a real Aegis window.

## Automated gate

The integrator runs the whole gate after every merge into `claude/project-thread-765j5h` and
records the result here.

| Date | Head | Rust tests | UI tests | Other checks | Notes |
|---|---|---|---|---|---|
| 21 Dec 2026 | `4826e68` | 538 passed, 0 failed, 5 ignored | 524 passed | 19 of 20 exit 0 | `test-netns.sh` cannot run in the cloud workspace (no network namespaces); exact commands in `IMPLEMENTATION_PLAN.md` |

## Package checks

| Date | Build | Check | Result |
|---|---|---|---|
| 20 Dec 2026 | 0.11.0 from `8856ba7` | lintian | No errors; warnings: no manual pages for the three programs, first description line too long |
| 21 Dec 2026 | Local test build of `4826e68` plus the packaging change (version still 0.11.0, not kept or distributed) | lintian | Clean: no errors or warnings. The package carries `aegis-desktop.1.gz`, `aegis-mcp.1.gz` and `aegis-oob.1.gz` and a description of six wrapped lines |

## The owner's checks

The owner tested 0.11.0 on Kali (software-rendered WebKitGTK, local lab): 15 passed, 2 failed,
1 partial, 8 not tested. Their findings are F-01 to F-13 in `IMPLEMENTATION_PLAN.md`. Each one
is closed here only when it has a regression test in the cloud and, where it is about the
window, a check on Kali.

| Finding | Cloud test | Kali check | Status |
|---|---|---|---|
| F-01 redaction | | | Open |
| F-02 file dialogs | | | Open |
| F-03 Chromium loopback | | | Open |
| F-04 resize | | | Open |
| F-05 Collaborator ports and schemes | | | Open |
| F-06 scope wording | | | Open |
| F-07 History path | | | Open |
| F-08 payload editors | | | Open |
| F-09 hold time | | | Open |
| F-10 duplicate findings | | | Open |
| F-11 shutdown, command line, logs | | | Open |
| F-12 approvals | | | Open |
| F-13 Kiro chat | | | Open |

## Independent reviews

| Subject | Reviewer | Status |
|---|---|---|
| Redaction boundary (F-01) | To be started when it lands | Not started |
| Collaborator address model (F-05) | To be started when it lands | Not started |
