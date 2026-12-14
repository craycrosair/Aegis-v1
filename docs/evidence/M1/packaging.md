<!-- SPDX-FileCopyrightText: 2026 craycrosair -->
<!-- SPDX-License-Identifier: LicenseRef-Proprietary -->
# M1 packaging: the `.deb` and lintian

Built on 14 Dec 2026 from `65f4929` with `scripts/build-deb.sh`. See
[environment.md](environment.md) for the machine and toolchain.

## Artefact

| Field | Value |
|---|---|
| File | `target/release/bundle/deb/Aegis_0.2.0_amd64.deb` |
| Size | 9,951,544 bytes |
| SHA-256 | `5fb53aa3d30199bbff197d16210652f8a92f49d02f1e36fb7f1e536ef0323897` |
| Build exit | 0 |

Control fields as built:

- `Package: aegis`, `Version: 0.2.0`, `Architecture: amd64`
- `Maintainer: craycrosair <craycrosair@gmail.com>` — chosen by the owner on 14 Dec 2026
- `Section: non-free/net`, `Priority: optional`
- `Depends:` the `dpkg-shlibdeps` set plus `libnss3-tools`
- `Recommends: firefox-esr, chromium`

## lintian

`lintian --no-cfg` exits **0**. No errors. Full output in [lintian.txt](lintian.txt).

```
W: aegis: extended-description-line-too-long line 1
W: aegis: no-manual-page [usr/bin/aegis-desktop]
W: aegis: no-manual-page [usr/bin/aegis-mcp]
```

### The two errors, both now cleared

They were left open while the maintainer address was undecided. The owner chose
`craycrosair@gmail.com` on 14 Dec 2026 and both are fixed:

1. **`incomplete-mail-address`** — fixed by setting `bundle.publisher` in
   `tauri.conf.json`, which is where Tauri takes the deb `Maintainer` field from.
   Without it the bundler emitted the bare `Maintainer: aegis`. Confirmed gone:
   the three `Argument contains empty address` errors from `Email::Address::XS`
   and the `Tried to issue unknown tag incomplete-mail-address` abort no longer
   appear, so the earlier inability of lintian 2.144.0 to report this tight spot
   ([G-3](known-gaps.md)) no longer hides anything.
2. **`no-changelog`** — needed a second fix that had nothing to do with the
   address. Tauri's `changelog` config key installs to
   `usr/share/doc/Aegis/changelog.gz`, cased from `productName`, while the binary
   package is `aegis` and `scripts/build-deb.sh` already put `copyright` under the
   lowercase `usr/share/doc/aegis/`. The package shipped **two doc directories**
   and lintian, looking in the lowercase one, found no changelog. `build-deb.sh`
   now compresses `packaging/debian/changelog` with `gzip -9nc` (no timestamp, so
   it stays reproducible) and installs it through the same `files` map as
   `copyright`, at `/usr/share/doc/aegis/changelog.gz`. The package now has one
   doc directory.

### Other findings, not yet fixed

- `extended-description-line-too-long` and two `no-manual-page` warnings are
  open; no decision recorded.
- The `Depends` field contains duplicates: `libwebkit2gtk-4.1-0` twice, and both
  `libgtk-3-0t64` and `libgtk-3-0`. Harmless to apt, untidy in the control file.

## Bundling needs the network, unpinned

Tauri 2.13's deb bundler downloads
`libgsttauriasset-x86_64.so` from
`github.com/tauri-apps/tauri-gstreamer-plugin` at bundle time — an unpinned,
unchecksummed binary that lands in the shipped package. Three builds failed with
`failed to download libgsttauriasset-x86_64.so: \`timeout: global\`` because of the
IPv6 condition in [environment.md](environment.md); the fourth succeeded after
the file was placed in `~/.cache/tauri/gstreamer-1.0/` by hand.

The copy used has SHA-256
`7e94585bd146e20022df4fee574f10967840bae9ded3b5099a13b182cdb0d2f8`, byte-identical
to the one the previously installed Aegis 0.1.0 shipped. Worth a gap entry: the
project pins geckodriver by checksum for this reason, and this dependency is not
pinned at all.
