# ADR-0008: Delegate to `agy` inside a jail, receive patches

Status: accepted, verified 2026-12-08 with `agy` 1.5.26

## Observed behaviour

| Probe | Result |
|---|---|
| `-p` with `--output-format json` | works |
| File create in `--mode accept-edits` | works |
| `--sandbox`, file **read** outside the workspace | **succeeded** (sibling directory under `/tmp`) |
| `--sandbox`, file **write** outside the workspace | **succeeded** (same) |
| Shell command, headless | auto-denied unless allowed by a rule |
| Any denied tool | `status: SUCCESS`, exit 0, **empty response**, `denied_actions` set |
| `--settings` with `permissions.allow` | allowed `uname` for that session only |

The Antigravity CLI settings on the test machine list the user's home directory
as a trusted workspace. Behaviour of unjailed writes under `$HOME` was not probed.

## Decision

Use [`scripts/agy-delegate.sh`](../../scripts/agy-delegate.sh):

- bubblewrap: empty `/home` and `/tmp`; only an export of non-ignored repository
  files, the `agy` binary and its installation ID are present;
- a filtered D-Bus proxy exposing only the Secret Service (the login lives in
  the keyring; the full session bus would permit `systemd-run` escape);
- no terminal permission: `agy` writes, Claude builds and tests;
- `edit` mode returns a patch; Claude reviews it, applies it, runs the checks;
- failure on denial, error or empty response.

## Residual risk

The jail has network access (needed for the model), including loopback. The
Secret Service exposes the whole keyring to any code that can speak D-Bus inside
the jail; this relies on terminal commands staying denied. Never put real
captures or secrets in the repository.
