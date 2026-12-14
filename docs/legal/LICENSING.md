# Licensing and ownership

Decision D14, final on 14 December 2026: Aegis is proprietary. All rights reserved.
This page records what the repository and packages say, and what `scripts/check-licensing.sh`
enforces. It is not legal advice. The EULA, the plugin distribution agreement and the export
check get a lawyer's review before any commercial release.

## What is proprietary

Everything first-party: every Rust crate, the desktop frontend, the MCP bridge, scripts,
tests, specifications, ADRs, design tokens, icons and packaging. The plugin SDK's licence is
decision D17, which is still open; until it is decided the SDK is not published outside this
repository.

## Holder and notices

- **Holder:** `craycrosair`, the name the repository uses. Before commercial release the owner
  confirms the legal name or business that holds the rights; if it changes, every notice
  changes in one commit.
- **Notice line:** `Copyright (c) 2026 craycrosair. All rights reserved.` It appears in
  `LICENSE`, `README.md`, the Tauri bundle copyright and `/usr/share/doc/aegis/copyright`.
- **Source files** start with two lines:
  - `SPDX-FileCopyrightText: 2026 craycrosair`
  - `SPDX-License-Identifier: LicenseRef-Proprietary`

  Files that ts-rs generates in `apps/desktop/src/bindings/` are left as generated, because
  the bindings drift check compares them byte for byte.

## Manifests

- The workspace `Cargo.toml` sets `license = "LicenseRef-Proprietary"` and `publish = false`;
  every crate inherits both, and the fuzz crate sets them itself.
- `apps/desktop/package.json` is `"private": true` and `"license": "UNLICENSED"`.

## Public repository

The repository is public so that CI runs. GitHub's Terms of Service let GitHub users view
and fork public repositories on GitHub; that grants no right to use, modify or redistribute
Aegis elsewhere. Making the repository private later does not recall forks or clones that
already exist. Outside contributions are not accepted without a signed agreement.

## Third-party components

`THIRD_PARTY_NOTICES.md` lists every component compiled into the shipped binaries and
every npm package in the frontend bundle, with licence texts. `scripts/third-party-notices.py
--check` fails CI when it is out of date. `cargo deny` enforces the licence policy in
`deny.toml`:

- Permissive licences are allowed.
- MPL-2.0 is allowed for crates used unmodified. The notices name each one with its
  source location.
- GPL, AGPL, SSPL, BUSL, Commons Clause, non-commercial licences and undeclared licences are
  denied. A dependency under any other licence needs an ADR before `deny.toml` changes.

The `.deb` depends on Debian's WebKitGTK, GTK and libsoup packages and does not redistribute
them. No fonts or AI models are bundled.

## What `check-licensing.sh` checks

1. `LICENSE`, `README.md` and the Tauri bundle copyright carry the notice line, and `LICENSE`
   says the software is proprietary.
2. Every Cargo manifest uses the proprietary licence and cannot be published; the npm
   package is private and `UNLICENSED`.
3. No first-party file holds open-source licence text. The notices, lock files and this
   folder are excepted.
4. Every first-party source file carries the two SPDX lines in its first five lines.
