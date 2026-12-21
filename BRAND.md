# Aegis brand assets

The Aegis source code is open source under the [Apache License 2.0](LICENSE).
The project's name and its mascot are not part of that licence. They tell
people which build came from this project, so they are kept for that job.

## What is a brand asset

- **The name "Aegis"** when it names this application, its packages or a
  build of it.
- **Aelo**, the Aegis mascot and assistant (named Kiro until 21 December 2026;
  renamed because AWS ships an AI agent called Kiro): the artwork in
  [`apps/desktop/src/aelo/mascot.ts`](apps/desktop/src/aelo/mascot.ts) (marked
  `SPDX-License-Identifier: LicenseRef-Aegis-Brand`) and every picture drawn
  from it, including the application icons in
  [`apps/desktop/src-tauri/icons/`](apps/desktop/src-tauri/icons/).

Everything else in this repository, including the code that draws and animates
Aelo, is Apache-2.0.

## What you can do without asking

- Build, run and share **unmodified** Aegis under its own name and icons.
- Package unmodified Aegis for a distribution, with the name and icons as they
  are. Distribution patches that only adapt it to the system (paths, build
  flags, dependency versions) count as unmodified.
- Say that your tool works with, imports from or was forked from Aegis.
- Use the name and Aelo to write about, teach, review or present Aegis.

## What needs a different name

If you ship a build with changes to what it does:

- call it something other than Aegis;
- replace Aelo and the application icons with your own art; and
- don't suggest that the Aegis project made or endorses it.

Your fork keeps every right the Apache licence gives you; only the name and
the mascot change.

## Not allowed

- Using the name or Aelo for a different product, a service or merchandise.
- Altering Aelo, or using it in a way that suggests something Aegis does not
  do or endorse.

To ask about anything else, open an issue in the repository.
