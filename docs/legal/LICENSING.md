# Licensing and ownership

Decision [ADR-0040](../adr/0040-open-source-licence.md), 20 December 2026: Aegis is open
source under the Apache License 2.0. It supersedes D14 (proprietary, ADR-0031). This page
records what the repository and packages say, and what `scripts/check-licensing.sh`
enforces. It is not legal advice.

## What is Apache-2.0

Everything first-party: every Rust crate, the desktop frontend, the MCP bridge, scripts,
tests, specifications, ADRs, design tokens and packaging, and the plugin SDK when it exists.

## What is not: brand assets

The name "Aegis" and the Aelo mascot artwork are brand assets under
[BRAND.md](../../BRAND.md), identified as `LicenseRef-Aegis-Brand`:

- `apps/desktop/src/aelo/mascot.ts`, the artwork's one source (its SPDX line says
  `LicenseRef-Aegis-Brand`);
- `apps/desktop/src-tauri/icons/`, drawn from it (marked by `BRAND-ASSETS.md` there and by
  its own stanza in `packaging/debian/copyright`).

The code that draws, animates and themes Aelo is Apache-2.0.

## Holder and notices

- **Copyright line:** `Copyright 2026 The Aegis Authors`, in `NOTICE`, `README.md`, the Tauri
  bundle copyright and `/usr/share/doc/aegis/copyright`. Contributors keep the copyright in
  their contributions. The legal name behind the original work is still to be confirmed by
  the owner; if it is added, every notice changes in one commit.
- **Source files** start with two lines:
  - `SPDX-FileCopyrightText: 2026 The Aegis Authors`
  - `SPDX-License-Identifier: Apache-2.0` (or `LicenseRef-Aegis-Brand` for brand artwork)

  Files that ts-rs generates in `apps/desktop/src/bindings/` are left as generated, because
  the bindings drift check compares them byte for byte.

## Manifests

- The workspace `Cargo.toml` sets `license = "Apache-2.0"` and `publish = false`; every
  crate inherits both, and the fuzz crate sets them itself.
- `apps/desktop/package.json` is `"private": true` and `"license": "Apache-2.0"`.
- Nothing is published to crates.io or npm until that is decided separately.

## Contributions

Inbound = outbound under Apache-2.0 section 5. Every commit carries a Developer Certificate of
Origin `Signed-off-by` line; there is no contributor licence agreement
([CONTRIBUTING.md](../../CONTRIBUTING.md)). Security reports go through GitHub's private
vulnerability reporting ([SECURITY.md](../../SECURITY.md)).

## Third-party components

`THIRD_PARTY_NOTICES.md` lists every component compiled into the shipped binaries and
every npm package in the frontend bundle, with licence texts. `scripts/third-party-notices.py
--check` fails CI when it is out of date; it treats the workspace members as Aegis's own
code. `cargo deny` enforces the licence policy in `deny.toml`:

- Permissive licences (MIT, Apache-2.0, BSD-3-Clause, ISC, Zlib, Unicode-3.0) are allowed.
- MPL-2.0 is allowed for crates used unmodified. The notices name each one with its
  source location.
- GPL, AGPL, SSPL, BUSL, Commons Clause, non-commercial licences and undeclared licences are
  denied. A dependency under any other licence needs an ADR before `deny.toml` changes.

All of these are compatible with distributing Aegis as a whole under Apache-2.0.

The `.deb` depends on Debian's WebKitGTK, GTK and libsoup packages and does not redistribute
them. No fonts or AI models are bundled.

## What `check-licensing.sh` checks

1. `LICENSE` is the Apache License 2.0 text; `NOTICE`, `BRAND.md`, `CONTRIBUTING.md` (with
   DCO) and `SECURITY.md` exist; `README.md`, the Tauri bundle copyright and
   `debian/copyright` carry the notice, and `debian/copyright` marks the brand assets.
2. Every Cargo manifest is Apache-2.0 and cannot be published; the npm package is private
   and Apache-2.0.
3. No first-party file still carries a proprietary notice (ADRs keep their history).
4. Every first-party source file carries the two SPDX lines in its first five lines, with
   the brand identifier on the brand artwork.
