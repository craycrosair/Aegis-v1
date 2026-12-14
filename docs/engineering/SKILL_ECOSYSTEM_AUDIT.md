# Skill ecosystem audit

Review date: 2026-12-08. Result: **five third-party skills installed, five written
for Aegis, no plugin, hook, MCP server or script installed.** What is installed:
[APPROVED_SKILLS.md](APPROVED_SKILLS.md). Tools:
[TOOLCHAIN_RECOMMENDATIONS.md](TOOLCHAIN_RECOMMENDATIONS.md).

## How far each thing was checked

1. 13 repositories cloned (shallow, hooks and submodules disabled) outside the
   project. Nothing in them was executed.
2. About 600 `SKILL.md` files inventoried by name, description, size and scripts.
3. All files scanned by pattern for hidden characters, pipe-to-shell, credential
   paths, permission bypass, override phrases and remote instructions; every
   `hooks.json` and `.mcp.json` outside test fixtures was looked at.
4. Every file that was installed was read in full.
5. Other candidates below were read in whole or part where noted **(read)**;
   the rest are judged on description, manifest and scan only.

`skills.sh` and other registries were reached through web search, not browsed
systematically. This is not an exhaustive survey of them.

## Repositories

Stars are not a criterion. "Last commit" is the head reviewed.

| Repository (github.com/…) | Maintainer | Licence | Commit | Last commit |
|---|---|---|---|---|
| trailofbits/skills | Trail of Bits | CC-BY-SA-4.0 | `149d7b2` | 2026-11-12 |
| trailofbits/skills-curated | Trail of Bits | CC-BY-SA-4.0 | `6d05be4` | 2026-07-14 |
| OWASP/secure-agent-playbook | OWASP | CC-BY-4.0 | `65d4efd` | 2026-10-15 |
| obra/superpowers | individual | MIT | `22f0b46` | 2026-11-03 |
| vercel-labs/agent-skills | Vercel | no repo licence file; skills say MIT | `5a37a63` | 2026-11-20 |
| pinkpixel-dev/tauri-skills | small org | Apache-2.0 | `99697aa` | 2026-08-08 |
| mulosbron/db-architecture-skills | individual | **none** | `423939a` | 2026-11-15 |
| howardhsieh/agent-security-skills | individual | Apache-2.0 | `12dd0d9` | 2026-10-12 |
| anthropics/skills | Anthropic | per skill | `c82f95b` | 2026-12-04 |
| existential-birds/beagle | small org | Apache-2.0 | `cd36e37` | 2026-11-30 |
| wshobson/agents | individual | MIT | `9d52e66` | 2026-12-08 |
| apollographql/skills | Apollo GraphQL | MIT | `02e1fc5` | 2026-12-03 |
| actionbook/rust-skills | small org | **none** | `5c40d3a` | 2026-08-23 |

## Candidate matrix

Classes: **1** recommended, **2** recommended after modification, **3** useful but
optional, **4** not suitable, **5** rejected for security or quality.
"agy" means usable by naming the file in a brief; none is auto-discovered by agy
from `.claude/skills`. Scope "project" means copied into this repository.

| Skill (source) | Domain | Relevance | Risk | Claude | agy | Scope | Class |
|---|---|---|---|---|---|---|---|
| property-based-testing (ToB) **(read)** | testing | high: scope and WP-3 parser | low | yes | yes | project | 1 |
| cargo-fuzz (ToB) **(read)** | fuzzing | high: already fuzzing | low; suggests `cargo install` | yes | reading only | project | 1 |
| sharp-edges (ToB) **(read)** | API design, defaults | high: CA, proxy, config APIs | low | yes | yes | project, Rust and config references only | 1 |
| differential-review (ToB) **(read)** | security review of diffs | high | **medium as written**: `git checkout` of a baseline; spawns an agent; writes to Desktop | yes | yes | project, with override | 2 |
| variant-analysis (ToB) **(read)** | after finding a bug | medium-high | low; offers parallel agents | yes | yes | project, with override | 2 |
| tokio-async-code-review (beagle) **(read)** | Tokio | medium | low; depends on a second skill | yes | yes | not installed: points folded into `aegis-rust-review` | 3 |
| rust-review (ToB) | Rust security audit | medium: for a whole-codebase audit (WP-8) | runs many agents | yes | no | none | 3 |
| rust-best-practices (Apollo) | Rust style | low-medium | low | yes | yes | none | 3 |
| systematic-debugging, test-driven-development, verification-before-completion (superpowers) **(read, TDD not)** | process | medium; overlaps existing habits and `aegis-release-verification` | emphatic always-on wording | yes | yes | none | 3 |
| fp-check (ToB) | triage | medium | plugin adds a blocking prompt hook | yes | partly | none | 3 |
| mutation-testing (ToB) **(read in part)** | testing | low: built around `mewt`; see `cargo-mutants` | low | yes | no | none | 3 |
| supply-chain-risk-auditor (ToB) | dependencies | medium; `cargo deny` and `audit` already run | runs scripts, queries the network | yes | no | none | 3 |
| zeroize-audit (ToB) | secret erasure | WP-3 CA keys | **`.mcp.json` runs an unpinned server from a Git URL** | yes | no | none | 5 until pinned |
| mcp-server-review, code-review-security (OWASP) **(read mcp)** | MCP, ASVS mapping | medium as a checklist at WP-5 | low; thin, depends on other files | yes | yes | none: `aegis-ipc-mcp-review` | 3 |
| skill-supply-chain-audit (howardhsieh) | skill vetting | medium | ships scripts; unreviewed | yes | no | none | 3 |
| agentsec-guard (howardhsieh) | runtime guard | low | hook on every tool call, one unproven maintainer | yes | no | would be global | 4 |
| react-best-practices, composition-patterns (Vercel) | React | low: mostly Next.js and server rendering | low | yes | yes | none | 3 |
| web-design-guidelines (Vercel) **(read)** | UI review | medium; already available as an installed plugin | low (rules now bundled and pinned) | yes | yes | none (duplicate) | 3 |
| deploy-to-vercel, vercel-cli-with-tokens | deployment | none | network and tokens | yes | no | none | 4 |
| frontend-design, skill-creator, mcp-builder, webapp-testing (Anthropic) | UI, tooling | frontend-design already available; webapp-testing drives browsers, not Tauri | low | yes | partly | none | 4 |
| tauri-security and 52 others (pinkpixel) **(read two)** | Tauri 2 | topic fits, content does not | low risk, **generic filler** and links to fetch | yes | yes | none | 5 (quality) |
| db-architecture-skills **(read one in part)** | databases | low: Postgres and ORMs | **no licence** | yes | yes | none | 5 |
| actionbook/rust-skills | Rust routing | low | **no licence**, hooks, MCP, claims all Rust questions | yes | no | none | 5 |
| rust-async-patterns (wshobson) | async tutorial | low | low | yes | yes | none | 4 |
| superpowers as a plugin | workflow | conflicts | session-start hook that mandates skill use | yes | n/a | global | 4 |
| second-opinion (ToB) | external review | duplicates delegation; calls agy outside the jail (ADR-0008) | medium | yes | n/a | none | 4 |
| gh-cli, modern-python (ToB) | tooling | none | hooks that shim commands | yes | no | none | 4 |
| ffuf-web-fuzzing, wooyun-legacy (ToB curated) | offensive testing | not an engineering skill | invites active testing | yes | yes | none | 4 |
| smart-contract, blockchain, YARA, mobile and cloud skills | other fields | none | – | – | – | – | 4 |

## Security findings

- No injected instructions or credential theft found in the installed files. Hits
  for "ignore previous instructions", credential paths and pipe-to-shell in the
  repositories were test fixtures, detection rules or documentation of attacks.
- Zero-width characters in two Trail of Bits reference files only escape nested
  code fences. Neither file was installed.
- The one real hazard in a recommended skill was `differential-review` asking for
  `git checkout` on a working tree; overridden.
- A pattern scan cannot prove absence of malice in text that was not read; that
  is why only read files are installed.

## Remaining gaps

| Gap | Plan |
|---|---|
| HTTP/1.1 parser and request smuggling review | no good skill found; write `aegis-http-parser-testing` when WP-3 defines the codec |
| Proxy CA and key storage | write at WP-3 (ADR-0007); revisit zeroize-audit with a pinned server |
| Approval workflow | covered briefly in `aegis-ipc-mcp-review`; expand at WP-5 |
| Tauri 2 security | covered for what Aegis uses; no trustworthy external skill found |
| React accessibility and performance | use the installed `accesslint` and web-design plugins |
| OWASP ASVS | a web-server standard; map selected controls at WP-8 rather than install |
| Plugins already installed globally | `claude-security`, `pr-review-toolkit`, `accesslint` and others were **not audited** here and global configuration was not changed |
