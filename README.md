# Aegis

A local-first desktop platform for **authorised** web application security
testing on Debian and Kali Linux, with a Claude Code (MCP) integration that runs
under human approval.

> **Status: early development.** This release is the foundation: projects, scope
> rules, local storage and the scoped network layer. There are no traffic
> features yet: no proxy, repeater or scanner. The MCP channel has one read-only
> tool, `aegis_status`.

Use Aegis only against systems you have explicit permission to test.

## Documents

| | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | processes, crates, interfaces, data model |
| [Threat model](docs/THREAT_MODEL.md) | threats, controls, accepted risks |
| [Known gaps](docs/security/KNOWN_GAPS.md) | open security limitations |
| [MCP integration](docs/MCP_INTEGRATION.md) | tools and permissions |
| [Decision records](docs/adr/) | why |
| [Conventions](docs/CONVENTIONS.md) | errors, logging, configuration, checks |
| [Security policy](SECURITY.md) | how to report a vulnerability |
| [Third-party notices](THIRD_PARTY_NOTICES.md) | licences of included components |

## Build and run (Kali)

```sh
cd apps/desktop && npm ci && npm run tauri build
sudo apt install ./../../target/release/bundle/deb/Aegis_0.1.0_amd64.deb
aegis-desktop
claude mcp add --scope user aegis -- /usr/bin/aegis-mcp
```

Run every check with `scripts/check.sh`.

## Licence

Copyright (c) 2026 craycrosair. All rights reserved.

Aegis is **proprietary software. All rights reserved.** This repository is
public for continuous-integration convenience only. Its visibility grants no
right to use, copy, modify, redistribute or commercially exploit the code. See
[LICENSE](LICENSE). Third-party components keep their own licences, listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Stack

Tauri 2 · React + TypeScript · Rust + Tokio · SQLite (FTS5). Primary platform:
Kali Linux x86_64.
