# Approved project skills

Location: `.claude/skills/`. Anything not listed here is not approved.

## Which skill when

| Work | Skill |
|---|---|
| Scope, URLs, DNS, IP, TLS, redirects, any outbound path | `aegis-egress-review` |
| MCP, agent socket, Tauri commands, capabilities, approvals | `aegis-ipc-mcp-review` |
| Schema, migrations, search, database performance | `aegis-sqlite-review` |
| Any Rust review: async, errors, secrets, dependencies | `aegis-rust-review` |
| Closing a work package or claiming verification | `aegis-release-verification` |
| Reviewing a diff or commit for security | `differential-review` |
| Designing an API, setting or default that affects security | `sharp-edges` |
| Parsers, canonicalisers, invariants | `property-based-testing` |
| Writing or running a fuzz target | `cargo-fuzz` |
| A bug was found: where else is it? | `variant-analysis` |

Use the smallest set that fits. Small edits need none. Security-sensitive changes
(first two rows) get the matching review before they are committed.

## Rules

1. ADRs, the threat model and specification invariants override any skill.
2. No skill authorises parallel agents, work outside the authorised work package,
   testing of third-party hosts, or running the wrapper-less `agy`.
3. Examples in the Trail of Bits skills that install tools or download files are
   not permission to do so.

## With agy

Name the skill file in the brief ("First read `.claude/skills/<name>/SKILL.md`
and apply it"). The delegation export includes `.claude/skills`; global skills
and plugins do not reach the jail. agy cannot run commands, so the "prove it"
steps stay with Claude.

## Source, version and licence inventory

All third-party skills: `github.com/trailofbits/skills` at
`149d7b21f4067765b82e67029730b42d228ef4b4`, by Trail of Bits, **CC BY-SA 4.0**
(`.claude/skills/THIRD_PARTY/trailofbits-LICENSE`), reviewed 2026-12-08.

| Skill | Upstream path under `plugins/` | Local change | Left out |
|---|---|---|---|
| differential-review | `differential-review/skills/differential-review` | override block in `SKILL.md` | icon, UI metadata |
| sharp-edges | `sharp-edges/skills/sharp-edges` | none | other languages and case studies (some links lead nowhere) |
| property-based-testing | `property-based-testing/skills/property-based-testing` | none | README, icon, UI metadata |
| variant-analysis | `variant-analysis/skills/variant-analysis` | override block in `SKILL.md` | CodeQL and Semgrep rules |
| cargo-fuzz | `testing-handbook-skills/skills/cargo-fuzz` | none | icon, UI metadata |

The five `aegis-*` skills are original work of this project.

The override blocks are marked `aegis-override`. Our modified files stay under
CC BY-SA 4.0; if the repository is ever distributed, keep the notices.

## Checking and updating

`python3 -I scripts/check-skills.py` (part of `check.sh`) fails if a vendored file
differs from the reviewed bytes, if an unreviewed, executable or non-Markdown
file appears, or if an Aegis skill names a path that no longer exists.

To update: review the new upstream diff in full, copy the files, record the new
hashes in `THIRD_PARTY/upstream.sha256` and the commit above. Never auto-update.

## Validation, 2026-12-08

| Test | Result |
|---|---|
| Fresh headless Claude Code 2.1.339 session | all 10 listed |
| Trigger prompts: URL parsing, history index, new command, proptest | the intended skill was loaded each time (4 of 4; other skills' triggers not exercised) |
| agy, brief naming two skill files | applied the egress checks with line numbers and restated the override correctly (`b222ea70-0b7b-4363-8e96-f2cd4d8d82c9`) |
| agy automatic discovery of `.claude/skills` | none, as expected |
| Checker against planted tampering | altered file, added script, hidden character and stale path all rejected |
| Hooks, MCP servers, settings | none added; no global file changed |

Not tested: agy's own `.agents/skills` discovery (a second copy would drift).
