<!-- SPDX-FileCopyrightText: 2026 craycrosair -->
<!-- SPDX-License-Identifier: LicenseRef-Proprietary -->
# The operator's screen-recorded M1 run

What is left for the owner to run by hand, because the app has no scriptable
control surface ([G-1](known-gaps.md)). Record the screen for Aegis only.

Targets must be up first. Start them with the fixtures from the acceptance run
(nginx on `192.168.1.34:8443`, the recorder on `127.0.0.1:8099`, the raw listener
on `127.0.0.1:8097`) and confirm:

```sh
curl --cacert <testca.crt> --resolve aegis-h2.test:8443:192.168.1.34 \
  -o /dev/null -w '%{http_version}\n' https://aegis-h2.test:8443/   # expect 2
curl --cacert <testca.crt> --resolve aegis-h1.test:8443:192.168.1.34 \
  -o /dev/null -w '%{http_version}\n' https://aegis-h1.test:8443/   # expect 1.1
```

Aegis must trust the test target's CA upstream. Start it with
`SSL_CERT_FILE=<system bundle + testca.crt>`; do **not** add that CA to
`/etc/ssl/certs`, or AT-03 stops meaning anything.

## Before you start

```sh
scripts/m1-acceptance.sh baseline     # records every certificate store
```

## Steps

1. **AT-01, install.** `sudo apt remove aegis` (clears 0.1.0), then
   `sudo apt install ./target/release/bundle/deb/Aegis_0.2.0_amd64.deb`. Note the
   exit code. Confirm Aegis appears in the applications menu and starts. Later,
   `apt remove aegis` and check no packaged file is left (`dpkg -L` before, then
   look); `apt purge aegis` and check `~/.local/share/aegis/projects` survives.
2. **AT-02, CA creation.** Start the app on a data directory with no CA, create
   the first project, and watch the CA appear. Say on camera whether the key went
   to the Secret Service or to an Argon2id file. Then
   `scripts/m1-acceptance.sh ca`.
3. **AT-03, dedicated profiles.** Use "Open browser" for both Firefox ESR and
   Chromium. Load both HTTPS hosts: no certificate warning. Check the proxy is
   set and QUIC off (`about:config` for Firefox, `chrome://version` for
   Chromium). Then `scripts/m1-acceptance.sh trust` and
   `scripts/m1-acceptance.sh after`.
4. **AT-04, capture.** Browse both nginx hosts and Juice Shop. Compare Aegis's
   exchange count with the nginx access log for the same window, and check
   `proto=HTTP/2.0` against the h2 host and `proto=HTTP/1.1` against the other.
5. **AT-05, byte fidelity.** Download `/big.bin` (5 MB) and POST
   `payload.json` (2,178,901 bytes) to `/upload`. Compare the SHA-256 Aegis
   stores against `server-hashes.txt` and the recorder's own line. Fetch
   `/encoded.txt.gz` and `/encoded.txt.br`: stored raw, shown decoded.
6. **AT-06, intercept.** Hold a Juice Shop login. Edit a header and the JSON
   body, forward it, and check the recorder saw exactly the edited bytes. Edit a
   response and see it changed in the browser. Drop a request and confirm the
   server never saw it and the browser shows an error.
7. **AT-07, search and filter.** Load 10,000 exchanges through the proxy. Run
   each filter and three full-text searches, compare against the set computed
   from the logs, and time the first page (under 300 ms).
8. **AT-08, Repeater.** Send a history item to Repeater, change it, send over
   HTTP/2 and HTTP/1.1. Send a raw HTTP/1.1 request with duplicate
   `Content-Length` to `127.0.0.1:8097` and compare the listener's `conn-N.bin`
   byte for byte. Restart and confirm tabs reopen.
9. **AT-09, scope.** Send from Repeater to an out-of-scope host: refused in the
   app, and no packet to it in the capture. Browse an out-of-scope host: tunnelled,
   not decrypted, not stored.
10. **AT-10, projects.** Close and reopen a project: history, scope, intercept
    settings and Repeater tabs restored. Two projects never mix.
    `scripts/m1-acceptance.sh perms` covers the mode clause.
11. **AT-11, listener and egress.** With the app running,
    `scripts/m1-acceptance.sh listener`. Keep a capture over the whole run and
    confirm Aegis reached only the test targets.
12. **AT-12, trust removal.** "Remove CA trust", then `scripts/m1-acceptance.sh
    trust` again, and confirm both browsers now show certificate errors.
13. **AT-13, stability.** A 30-minute scripted Juice Shop session, 8 parallel
    tabs. No crash, no lost exchange, resident memory under 1 GB and growing less
    than 10% over the last 10 minutes.
14. **AT-14, no dead ends.** Walk every visible control on the M1 screens. The
    mechanical half is already green: `scripts/m1-acceptance.sh nostub`.

## Afterwards

```sh
scripts/m1-acceptance.sh after        # AT-03: stores unchanged
```

Record the result of each step as passed or failed against the clause it covers.
Do not mark a clause passed on the strength of another clause.
