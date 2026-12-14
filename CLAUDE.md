# Aegis

Security-testing desktop app (Tauri 2, Rust, React). Start with
`docs/ARCHITECTURE.md`, the ADRs in `docs/adr/` and `docs/security/KNOWN_GAPS.md`.
Do not start a work package that is not authorised.

## Skills

Before changing code, load the project skill that covers it
(`docs/engineering/APPROVED_SKILLS.md` has the table). Where a skill, a plugin or
a sub-agent disagrees with an ADR, the threat model or a specification invariant,
the project document wins.

## Delegation

`agy` runs only through `scripts/agy-delegate.sh` (ADR-0008). It cannot load
skills itself: name the files in the brief, for example "First read
`.claude/skills/aegis-egress-review/SKILL.md` and apply it". Review its patch and
run the tests yourself.
