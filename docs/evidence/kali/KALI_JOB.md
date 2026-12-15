<!-- SPDX-FileCopyrightText: 2026 craycrosair -->
<!-- SPDX-License-Identifier: LicenseRef-Proprietary -->
# Kali verification job (work package A1)

For the operator's Kali machine (the cloud build session cannot reach Kali or Debian
mirrors). Run on the newest `.deb` in the shared project folder and the matching commit of
`claude/project-thread-765j5h`, which continues `claude/project-thread-uekdem` (0.10.0,
`3ae35d4`). Return every output file listed under **Evidence to return**; nothing is marked
passed in [ACCEPTANCE_TRACKER.md](../ACCEPTANCE_TRACKER.md) without it.

Install nothing that is not already on the machine without the owner's yes. The commands
below need: `git`, `node`/`npm`, Chromium, `iproute2`, `nftables` or `iptables`, `tcpdump`,
`lintian`, Rust (the toolchain already on PATH).

## 1. Fetch and record the build

```sh
cd ~/aegis-v1 && git fetch origin claude/project-thread-765j5h
git checkout -B kali-verify FETCH_HEAD && git log --oneline -1 | tee ~/aegis-kali/commit.txt
sha256sum Aegis_<version>_amd64.deb | tee ~/aegis-kali/deb-sha256.txt
```

## 2. Install, lintian, menu (AT-01 / R-01)

```sh
mkdir -p ~/aegis-kali
lintian Aegis_<version>_amd64.deb 2>&1 | tee ~/aegis-kali/lintian.txt
sudo apt install ./Aegis_<version>_amd64.deb 2>&1 | tee ~/aegis-kali/install.txt
dpkg -L aegis | tee ~/aegis-kali/files.txt
desktop-file-validate /usr/share/applications/aegis.desktop 2>&1 | tee ~/aegis-kali/desktop.txt
```

## 3. Browser end-to-end, accessibility and scan suites

```sh
cd ~/aegis-v1/apps/desktop && npm ci && npm run build
npm run e2e      2>&1 | tee ~/aegis-kali/e2e.txt
npm run e2e:a11y 2>&1 | tee ~/aegis-kali/e2e-a11y.txt
npm run e2e:scan 2>&1 | tee ~/aegis-kali/e2e-scan.txt
```

## 4. Egress isolation in a network namespace (AT-09, AT-11, R-03)

```sh
cd ~/aegis-v1 && sudo bash scripts/test-netns.sh 2>&1 | tee ~/aegis-kali/netns.txt
```

## 5. Full gate on the same commit

```sh
cd ~/aegis-v1 && bash scripts/check.sh 2>&1 | tee ~/aegis-kali/check.txt
```

## 6. Operator steps at the window (screen-recorded, Aegis only)

Follow [../M1/operator-run.md](../M1/operator-run.md) for AT-02..AT-13. For each AT, note
pass or fail and the timestamp in the recording in `~/aegis-kali/operator.md`. Add these
0.10.0+ checks:

1. Scanner tab: select two history rows (one POST) → **Active scan selected**; findings
   appear and the error count is shown.
2. History → **Send to Scanner (active)** on one row; a refused send shows its reason.
3. Import a HAR file exported from Firefox; the entries appear in history.

## 7. Purge (AT-01 / R-01)

```sh
sudo apt purge aegis 2>&1 | tee ~/aegis-kali/purge.txt
dpkg -l | grep -i aegis | tee -a ~/aegis-kali/purge.txt
find / -xdev -iname '*aegis*' 2>/dev/null | grep -v "$HOME/aegis-v1" | tee ~/aegis-kali/leftovers.txt
```

## Evidence to return

The whole `~/aegis-kali/` directory: `commit.txt`, `deb-sha256.txt`, `lintian.txt`,
`install.txt`, `files.txt`, `desktop.txt`, `e2e*.txt`, `netns.txt`, `check.txt`,
`operator.md`, `purge.txt`, `leftovers.txt`, plus the screen recording's file name.
Exit codes matter: keep each command's last lines. The build session copies them under
`docs/evidence/kali/<version>/` and updates the tracker.
