# Contributing to Aegis

Thank you for helping. Aegis is a security tool, so the bar for changes is
care first and speed second.

## Licence of contributions

Aegis is licensed under the [Apache License 2.0](LICENSE). By contributing you
agree that your contribution is licensed under it too, as section 5 of the
licence says. There is no contributor licence agreement.

### Developer Certificate of Origin

Every commit must carry a `Signed-off-by` line, which certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): that
you wrote the change, or otherwise have the right to submit it under the
project's licence. Add it with `git commit -s`:

```
Signed-off-by: Your Name <you@example.org>
```

Use a name and an address you are happy to make public; they stay in the
project's history.

## Before you open a pull request

1. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), the decision records in
   [docs/adr/](docs/adr/) and [docs/security/KNOWN_GAPS.md](docs/security/KNOWN_GAPS.md).
   A change that conflicts with an accepted decision needs a new decision record first.
2. Run every check: `scripts/check.sh`. It must pass with no warnings.
3. Keep new source files' first lines as the others have them:
   ```
   SPDX-FileCopyrightText: 2026 The Aegis Authors
   SPDX-License-Identifier: Apache-2.0
   ```
4. Add tests for what you change. Code that sends traffic must go through the
   scope gate (`aegis-net`); nothing else may open a socket.
5. Describe the change as **Before** and **After** in the pull request.

## Brand assets

The Aegis name and the Kiro artwork are not Apache-licensed. Changes to them
are welcome as contributions, but forks and redistributions follow
[BRAND.md](BRAND.md).

## Security problems

Never report a vulnerability in a public issue or pull request. Follow
[SECURITY.md](SECURITY.md).

## Conduct

Be respectful and constructive. Aegis is for authorised testing only: don't
ask for, or contribute, features whose purpose is attacking systems without
permission.
