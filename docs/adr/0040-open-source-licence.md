# ADR-0040: Aegis is open source under Apache-2.0

> Note, 21 December 2026: the assistant and mascot this record calls Kiro is now named **Aelo**. The owner renamed it because AWS ships an AI agent called Kiro. The record keeps its original wording.

Status: **Accepted** (20 December 2026). Supersedes [ADR-0031](0031-d14-aegis-licence.md)
(D14, proprietary) and [ADR-0034](0034-d17-plugin-sdk-licence.md) (D17, plugin SDK licence).

## Context

D14 made Aegis proprietary on 14 December 2026. On 20 December 2026 the owner decided:
"So i have made this choice that is aegis will be open source", and left the choice of
licence to the project ("Choose any option that is better").

## Decision

1. **Code: Apache License 2.0.** Every first-party file — crates, desktop app, MCP bridge,
   scripts, tests, documentation, packaging and the plugin SDK and WIT interfaces when they
   exist — is `Apache-2.0`. `LICENSE` holds the licence text and `NOTICE` the project notice.
2. **Copyright line:** `Copyright 2026 The Aegis Authors`. Each contributor keeps the
   copyright in their own contribution; the legal name behind the original work stays an
   open question for the owner and does not block the licence.
3. **Brand assets are not Apache-licensed.** The name "Aegis" and the Kiro artwork
   (`apps/desktop/src/kiro/mascot.ts`, marked `LicenseRef-Aegis-Brand`, and the icons drawn
   from it) follow [BRAND.md](../../BRAND.md): unmodified builds may use them; changed builds
   take another name and their own art. Kiro is based on the owner's Elvyn mascot, so its
   art stays under the project's control.
4. **Contributions:** inbound = outbound under Apache-2.0 section 5, with a Developer
   Certificate of Origin sign-off on every commit and no contributor licence agreement
   ([CONTRIBUTING.md](../../CONTRIBUTING.md)). Vulnerabilities go through GitHub's private
   reporting ([SECURITY.md](../../SECURITY.md)).
5. **Plugins:** the SDK being Apache-2.0 lets plugin authors license their own plugins as
   they choose. First-party plugins are Apache-2.0 like the rest.
6. **Not published to registries yet.** `publish = false` and `"private": true` stay, so no
   crate or npm package goes to crates.io or npm by accident. Publishing is a separate
   decision.

## Why Apache-2.0

- **Patent grant and termination.** Contributors grant a licence to their patents in what
  they contribute, and lose it if they sue over the project. For a security tool that
  companies run on engagements, this is the clause legal teams look for.
- **Adoption by teams and companies.** Consultancies and in-house security teams can run,
  extend and integrate Aegis without a copyleft review, which is how OWASP ZAP (also
  Apache-2.0) became a default in pipelines.
- **Extensions.** A permissive core lets extension authors pick their own terms.
- **Dependencies fit.** Every shipped dependency is MIT, Apache-2.0, BSD, ISC, Zlib,
  Unicode-3.0, CC0 or MPL-2.0 (used unmodified); all are compatible with distributing the
  whole under Apache-2.0. `deny.toml` already allows only these.

The alternative weighed was **GPL-3.0**, which would stop a closed fork from being sold. It
was not chosen: it makes company adoption and closed-source integrations (the main way
security tools spread) harder, and the brand policy already stops a fork from passing
itself off as Aegis.

## Consequences

- `LICENSE`, `NOTICE`, `BRAND.md`, `CONTRIBUTING.md`; `license = "Apache-2.0"` in every Cargo
  manifest and `package.json`; SPDX headers `Apache-2.0` with
  `SPDX-FileCopyrightText: 2026 The Aegis Authors`; the Tauri bundle copyright; and
  `packaging/debian/copyright` in DEP-5 form with a separate stanza for the brand assets.
- `scripts/check-licensing.sh` enforces the new terms; `scripts/third-party-notices.py`
  identifies Aegis's own crates as the workspace members, not by licence.
- Making the licence open cannot be undone for code already released under it; a later
  change would apply only to new code.
- Trademark clearance for "Aegis" and "Kiro" before any wider launch stays open (ADR-0032).
