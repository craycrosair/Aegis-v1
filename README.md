# Aegis

A local-first desktop platform for **authorised** web application security
testing on Debian and Kali Linux, with a Claude Code (MCP) integration that runs
under human approval.

> **Status: 0.12.0 (in preparation).** Core proxy (HTTP/1.1 and HTTP/2) with optional
> upstream proxies, intercept (requests, responses and WebSocket messages),
> match-and-replace, history search, Repeater with environments, WebSocket history and
> replay, Access testing, Session handling (cookie jar, login macros, rules), Intruder,
> passive/active Scanner with insertion points and one issue per root cause, Collaborator
> (out-of-band callbacks with `aegis-oob`), Crawl, Sequencer, Organizer, HAR/Burp XML
> interop, encrypted project archives, and Aelo (your own models, or your own agents
> such as Claude Code in a sandbox) / MCP (`aegis_status` & contract v1) are implemented.
> The package needs glibc 2.39 or later: Kali rolling or Debian 13, not Debian 12.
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

The Aegis name and the Aelo mascot artwork are the project's brand assets and
are not covered by the Apache licence. [BRAND.md](BRAND.md) says how to use
them, and what to change if you ship your own build.

Third-party components keep their own licences, listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Contributions are welcome
under the terms in [CONTRIBUTING.md](CONTRIBUTING.md); report security problems
as [SECURITY.md](SECURITY.md) says.

## Stack

Tauri 2 · React + TypeScript · Rust + Tokio · SQLite (FTS5). Primary platform:
Kali Linux x86_64.
