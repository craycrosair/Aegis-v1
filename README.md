# Aegis

A local-first desktop platform for **authorised** web application security
testing on Debian and Kali Linux, with a Claude Code (MCP) integration that runs
under human approval.

> **Status: 0.10.0+ development (`b2-session-handling`).** Core proxy (HTTP/1.1 and
> HTTP/2), intercept, match-and-replace, history search, Repeater with
> environments, Access testing, Session handling (B2: cookie jar, login macros,
> rules), Intruder, passive/active Scanner, Crawl, Sequencer, Organizer, HAR/Burp
> XML interop, and Kiro / MCP (`aegis_status` & contract v1) are implemented.
> Full Kali operator acceptance (A1 / R-xx) and native `aegis-desktop` packaging
> remain pending.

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

Copyright 2026 The Aegis Authors.

Aegis is open source under the [Apache License 2.0](LICENSE): use it, study
it, change it and share it, at work or at home, with the patent grant the
licence carries. See [NOTICE](NOTICE).

The Aegis name and the Kiro mascot artwork are the project's brand assets and
are not covered by the Apache licence. [BRAND.md](BRAND.md) says how to use
them, and what to change if you ship your own build.

Third-party components keep their own licences, listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Contributions are welcome
under the terms in [CONTRIBUTING.md](CONTRIBUTING.md); report security problems
as [SECURITY.md](SECURITY.md) says.

## Stack

Tauri 2 · React + TypeScript · Rust + Tokio · SQLite (FTS5). Primary platform:
Kali Linux x86_64.
