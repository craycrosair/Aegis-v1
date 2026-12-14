<!-- SPDX-FileCopyrightText: 2026 craycrosair -->
<!-- SPDX-License-Identifier: LicenseRef-Proprietary -->
# M1 acceptance: the machine these runs were made on

**Not the Step 0 VM.** These runs were made on the owner's working Kali machine
(`7.2.15+kali-amd64`), at the owner's instruction, and not on a fresh VM as the
execution plan requires. Anything that depends on a clean system state — above
all AT-01's install, remove and purge clauses — is weaker here than on the VM
and is reported as such.

Commit under test: `65f4929` on `claude/project-thread-h96jg3`.

## Toolchain

| Tool | Version | Note |
|---|---|---|
| rustc / cargo | 1.100.1 | `rust-toolchain.toml` pin, run from `~/.rustup/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin` |
| node / npm | 24.22.2 / 12.2.2 | |
| firefox-esr | 153.5.1esr | Kali package |
| chromium / chromium-driver | 156.0.8078.79 | Kali packages |
| geckodriver | 0.33.0 | Kali package, **not** pinned by version and checksum as the plan requires |
| nginx | 1.30.4 | run unprivileged from a dedicated prefix, not the system service |
| lintian | 2.144.0 | |
| cargo-deny / cargo-audit | 0.22.3 / 0.22.2 | cargo-deny from crates.io; cargo-audit from Kali |
| docker | 28.5.2 | daemon active; this user is not in the `docker` group, so container steps need `sudo` |

### `rustup` was removed during setup

Installing `cargo-audit` from Kali's repository pulled in Debian's `cargo` and
`rustc` 1.99.1, which conflict with the `rustup` package, so apt removed
`rustup` 1.27.1-8+b4. `/usr/bin/cargo` is now 1.99.1 and **does not read
`rust-toolchain.toml`**: a build invoked through it would silently use the wrong
compiler. The toolchain directory survived, so every build and test recorded
here was run with `~/.rustup/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin`
first on `PATH`, verified as 1.100.1. The owner decided on 14 Dec 2026 not to
reinstall `rustup`.

### IPv6 is routed but does not resolve

There is an IPv6 default route (`via fe80::1 dev eth0`) but IPv6 name
resolution fails. HTTP clients that do not fall back to IPv4 hang until their
own timeout. This broke the `.deb` bundling step three times; see
[packaging.md](packaging.md).
