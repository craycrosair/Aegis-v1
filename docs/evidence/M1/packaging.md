<!-- SPDX-FileCopyrightText: 2026 craycrosair -->
<!-- SPDX-License-Identifier: LicenseRef-Proprietary -->
# M1 packaging: the `.deb` and lintian

Built on 14 Dec 2026 from `65f4929` with `scripts/build-deb.sh`. See
[environment.md](environment.md) for the machine and toolchain.

## Artefact

| Field | Value |
|---|---|
| File | `target/release/bundle/deb/Aegis_0.2.0_amd64.deb` |
| Size | 9,951,424 bytes (9.49 MiB) |
| SHA-256 | `e46b81801f45f76e45592cdce1f0d43175950b7f0213d5320c88769aa3ef5df6` |
| Build exit | 0 |

Control fields as built:

- `Package: aegis`, `Version: 0.2.0`, `Architecture: amd64`
- `Maintainer: aegis` — **no address; the owner has not chosen one**
- `Section: non-free/net`, `Priority: optional`
- `Depends:` the `dpkg-shlibdeps` set plus `libnss3-tools`
- `Recommends: firefox-esr, chromium`

## lintian

`lintian --no-cfg` exits **2**. Full output in [lintian.txt](lintian.txt).

```
E: aegis: no-changelog usr/share/doc/aegis/changelog.gz (native package)
W: aegis: extended-description-line-too-long line 1
W: aegis: no-manual-page [usr/bin/aegis-desktop]
W: aegis: no-manual-page [usr/bin/aegis-mcp]
```

### The two errors left open on purpose

Both follow from the undecided maintainer address, and the owner's instruction
on 14 Dec 2026 was to leave them open rather than invent an address:

1. **`no-changelog`** — emitted. `scripts/build-deb.sh` adds a changelog only
   when `packaging/debian/changelog` exists, and Debian requires that file to
   carry the maintainer's address.
2. **`incomplete-mail-address`** — **not emitted**, because lintian itself
   failed while reporting it: `Tried to issue unknown tag incomplete-mail-address
   in check fields/mail-address`, after three `Argument contains empty address`
   warnings from `Email::Address::XS` under perl 5.44. The condition it would
   have reported is real (`Maintainer: aegis` has no address); the tag is missing
   from lintian 2.144.0's own tag list on this system. Once an address is chosen,
   re-run lintian to confirm both clear.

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
