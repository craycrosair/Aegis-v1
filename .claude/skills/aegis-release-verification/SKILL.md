---
name: aegis-release-verification
description: Use before declaring an Aegis work package, gate or release complete, writing an evidence report, building the .deb, or claiming something is verified on Kali.
---

# Aegis verification before completion

Authority: the acceptance criteria of the work package. Report each feature at the level it
reached, never higher: **implemented**, **tested** (unit), **integration-tested**
(real sockets or processes), **verified on Kali** (seen in the built app).

## Run, and record the output

| Step | Command |
|---|---|
| Everything CI runs | `scripts/check.sh` |
| Fuzzing, if scope or parsing changed | `scripts/fuzz-scope.sh 600` |
| Package | `cd apps/desktop && npm run tauri build` |
| Installed or built app | `scripts/accept-runtime.sh [bin-dir] [evidence-dir]` |
| Delegation jail, if the wrapper changed | `scripts/test-jail.sh` |

- A result produced before the last code change does not count.
- UI claims need a screenshot. Use a virtual display (`Xvfb -nolisten tcp`) and a
  throwaway `XDG_DATA_HOME`; do not inject input into the operator's desktop.
- CI is "not run" until a run on the pushed commit is green.
- Installing the package and pushing need the owner.
- The report lists failures, skipped steps and remaining risks, and ends at the
  authorised work package.
