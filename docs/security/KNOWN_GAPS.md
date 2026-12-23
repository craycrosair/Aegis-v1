# Known security gaps

Tracked as issues in the private tracker. **SEC-5 (OCSP/CRL checking) remains unimplemented and is now visibly disclosed in Settings → Security; SEC-4 is an accepted risk for 1.0.** Detail,
options and acceptance conditions are in each issue.

| ID | Gap | Decide or fix by | Issue |
|---|---|---|---|
| SEC-1 | Revoking scope did not stop a request that had passed its last check | **Fixed; accepted by the owner on 2026-12-14** as independently reviewed. Follow-ups F3 and F5 fixed; F6 and F7 stay open below | #1 (private tracker) |
| SEC-2 | Subdomain rules accepted public suffixes such as `co.uk` | **Fixed** (see below); limits remain | #2 (private tracker) |
| SEC-3 | Audit log has no rotation and is not tamper-evident | **Fixed** (`app_0002.sql`, SHA-256 hash chain + bounded JSONL rotation archives + startup verification in `aegis-store`) | #3 (private tracker) |
| SEC-4 | Databases are not encrypted at rest | **Accepted risk for 1.0** by decision D5 (14 Dec 2026): rely on disk encryption; encrypted project archives come with M3; SQLCipher is evaluated for 1.1 | #4 (private tracker) |
| SEC-6 | Redaction for models and agents is pattern-based and can miss a secret with an ordinary name that has never been seen elsewhere, a pair inside an opaque encoding, or one cut off from its name; values under 4 characters are hidden by place only; search timing depends on how many rows it drops ([ADR-0042](../adr/0042-redaction-boundary.md)) | **Disclosed** in the Aelo options and Agents screen; the approval and scope gates remain the controls. Independent review of 21 Dec 2026 (`docs/evidence/reviews/ADR-0042-redaction-review.md`) found R-1 to R-7; all fixed by the Trust agent with a test each; the re-review (`ADR-0042-redaction-rereview.md`) confirmed them and found N-1 to N-5, **all fixed** (decoded forms of encoded secrets, no eviction with a fail-closed cap of 16,384 values, more encodings, ADR wording, Repeater fill list); the second re-check of `92eeebf` (`ADR-0042-redaction-rereview.md`, 21 Dec 2026) found them fixed: **releasable**. Transforms a target applies on purpose (case, hex, reversal) stay a limit | 0.12.0 F-01 |
| SEC-7 | Scanner's "Not found in last scan" could be set when the target answered with a firewall block page, 429 or 503 (independent reviewer, 21 Dec 2026, S-1, Medium) | **Fixed** (`7baf58b`) and re-checked (`scanner-0.12.0-review.md`). The same with status 200, a sign-in or error page (reviews RX-1 and RX-2), fixed in 0.12.1: see `docs/releases/0.12.1/ENGINE.md` | 0.12.0, 0.12.1 |
| SEC-8 | One response with more than 16,384 hidden values filled a project's redaction vault, withholding Aelo and outside agents for the whole project, and a restart did not clear it (re-check N-6, Low) | **Fixed** by the Trust agent: one message may add at most 512 new values; a larger one is withheld on its own, labelled, and adds nothing; priming stops at 8,192 values, so a restart clears a full vault. Test: the reviewer's 16,500-field case through the engine and a restart (`one_oversized_response_is_withheld_alone_and_survives_a_restart`); learning runs in the background and reads wait for it (`3b6ad28`, `79817bd`). Re-checked (`eaa92d2`, `5be96a8`) | 0.12.0 F-01 |
| SEC-9 | Reports and exports print each finding occurrence's full request target, so the new "Password in the URL" check puts the password into HTML, XML and Burp reports (reviewer P-1, Medium) | **Fixed** (`2e9d1e4`: secret query values print as `[hidden]` in reports and the issue detail) and re-checked (`scanner-progress-passive-review.md`, `f437a91`) | 0.12.0 |
| SEC-10 | Importing a project archive applies its upstream proxies and rules, scope rules and match-and-replace rules at once, so a hostile archive can route target traffic through an upstream it chooses (reviewer A-1, Medium) | **Fixed** (`c316982`) and re-checked (`misc-0.12.0-review.md`, `4fa703b`) (ADR-0041 rule 6, migration `project_0019`): match-and-replace, upstream and session-handling rules and the Collaborator setting arrive turned off; scope arrives as saved; before the project opens the import lists what came with it, each upstream with its host and port, and where to turn each item on | 0.12.0 |
| SEC-11 | Agents that Aelo hosts (ADR-0043) reach the internet (own network namespace, no host loopback), so what they read, already redacted, reaches their provider; settings they change last one session; a sign-in they change inside Aegis is never kept, so the operator may have to sign in again in a terminal; Antigravity and Codex have no recorded handshake yet; a sign-in kept only in the desktop keyring does not work inside the sandbox | **Disclosed** in Aelo's options ("Your agents") and the picker; Allow-once cards, the asking-mode check and the sandbox remain the controls. Review findings H-1..I-1 fixed and re-reviewed (c29254f); V-1, W-1 and W-2 fixed (sign-in copies never written back) and re-checked (`5be96a8`): **releasable** | 0.12.0 F-13 |
| SEC-12 | A hosted agent could rewrite the operator's real sign-in files, so a prompt-injected agent could leave another account's token for the next run outside Aegis (re-review V-1, Low; W-1, W-2 for Codex and Gemini CLI) | **Fixed** (`7c346e2`, `79817bd`): agents get private copies of their sign-in files and nothing is written back; re-checked (`ADR-0043-agenthost-review.md`, `5be96a8`) | 0.12.0 |
| SEC-13 | Editing a saved cloud model's base URL without typing its key again kept the stored API key, so the next chat (or model discovery) sent the key to the new address (pre-release check K-1, Low) | **Fixed** (`b9a650e`): the stored key is not kept when the scheme, host, port or provider changes; re-checked (`5be96a8`) | 0.12.0 |
| SEC-14 | "Scan this host" shows its button when scope admits only a folder of the host (say `/app`); the crawl starts from `/`, which scope refuses, so nothing is fetched and no active scan runs (reviewer, `0e548d0`, Info) | **Fixed** (`02f4277`): the crawl starts from `/` when it is in scope, otherwise from the in-scope endpoint nearest the root; no in-scope endpoint means no button; re-checked (`6027d32`) | 0.12.0 |
| SEC-15 | A host seen over both http and https is crawled by "Scan this host" on one scheme and port only, taken from the first endpoint under the host and not from the endpoint chosen as the start (reviewer, `0e548d0` and `6027d32`, Info). With only one scheme in scope, the crawl can start on the other and be refused | **Fixed for 0.12.1** (`8c9be69`): the scan takes scheme, host, port and path from its start entry, and http and https of one host are two site-map nodes with a button each; re-checked (`acd85fe`) | 0.12.1 |
| SEC-16 | With hosted agents running in two projects, the first project's agent reads the second project and its proposals land there; after both stop, the first project stays shared with every outside agent (bug hunt T-1, High, 22 Dec 2026) | **Fixed in 0.12.1** (`3615f88`; `756801b` gives hosted agents a socket of their own) and re-checked (`0.12.1-trust-batch1-review.md`, `0.12.1-trust-batch2-review.md`): an agent reads only the project it was started in, by a token that ends with its session, and starting one shares nothing with outside agents (ADR-0043) | 0.12.1 |
| SEC-17 | Plain `ws://` WebSockets that a browser tunnels through CONNECT pass blind: not recorded, and not held when WebSocket intercept is on (Kali F1, G8; bug hunt E-3, High) | **Fixed in 0.12.1** (`31016a0`) and re-checked (`0.12.1-engine-batch1-review.md`): an in-scope tunnel that begins with an HTTP request is served like other in-scope HTTP, so a browser's `ws://` is recorded and can be held. A scope rule for one scheme covers a tunnel only when it carries that scheme. Not yet confirmed on the owner's Kali machine | 0.12.1 |
| SEC-18 | Masking gaps for models and agents: secrets skipped when more than 500 exchanges arrive between two reads (T-2); JSON secrets in a response not labelled as JSON (T-3); a secret first seen escaped and later plain, or filled with the wrong escaping (T-4, T-5); smaller gaps (T-19) (bug hunt, Medium and Low) | **Fixed in 0.12.1**, each with a test (ADR-0042). What redaction cannot find by place, shape or value is still listed under its known limits. Extends SEC-6 | 0.12.1 |
| SEC-19 | Scope and routing: a path excluded by scope is not excluded over HTTPS (E-12); a removed upstream rule can stay in force (E-14) (bug hunt, Medium) | **Fixed in 0.12.1** (`77449a3`) and re-checked (`0.12.1-engine-batch2-review.md`): each request is decided on its own path over HTTP/1.1 and HTTP/2, WebSocket upgrades included (E-12); routes read before a settings change are not kept after it (E-14) | 0.12.1 |
| SEC-20 | Hosted agents: archiving or deleting a project leaves its agent running, shared, with its files on disk (T-9); an agent program kept loose in a folder exposes that whole folder to it (T-10); a crash leaves a copy of the agent's sign-in on disk (T-18) (bug hunt, Medium and Low) | **Fixed in 0.12.1**, each with a test (ADR-0043). After a crash the copy stays until Aegis next starts | 0.12.1 |
| SEC-21 | Claude Code cannot start in Aelo on the owner's Kali machine: pasta cannot join the sandbox's namespaces ("Operation not permitted") (Kali F2, G15) | **Fixed in 0.12.1** and tested with the same bubblewrap and passt versions as a normal user; not yet confirmed on the owner's Kali machine. It failed closed, nothing was exposed | 0.12.1 |
| SEC-22 | "Allow cloud models: off" does not cover the operator's own hosted agents (T-15), and a loopback bridge to a cloud model counts as local (Kali note) | **Fixed in 0.12.1**: the setting covers hosted agents and every model that is not on this machine, a private network included (ADR-0043). **Remains**: Aegis cannot tell whether a program on this machine passes on what it is sent; the model settings say so | 0.12.1 |
| SEC-5 | TLS certificate revocation is not checked | Not checked in M1 ([ADR-0015](../adr/0015-certificate-revocation-documented-limitation.md)); limitation visibly disclosed in Settings → Security | #5 (private tracker) |

## SEC-1 blocker (lifted 2026-12-14)

The owner accepted the SEC-1 fix on 2026-12-14, so this condition is met. The text below is
kept as the record of what was required.

Set by the owner on 2026-12-08, as the condition of accepting WP-2. Before any
application feature may send outbound traffic, SEC-1 is **fixed and
independently verified** (by someone other than the author of the fix), and:

- only currently authorised in-scope targets receive traffic (S-01);
- a scope change invalidates outstanding authorisation;
- queued requests are cancelled or revalidated;
- every connection, redirect and subsequent request uses current authorisation.

The regression test `revocation_after_the_last_read_stops_the_request` is not to
be weakened or removed; the fix makes it pass and drops its `#[ignore]`. Passing
it is not enough by itself: it revokes right after the third policy read, so
merely adding a read would satisfy it. Revocation during a stalled handshake,
during a body read and between redirect hops need their own tests.

## SEC-1 follow-ups (open; none blocks SEC-1)

From the final independent review ([record](../evidence/wp2/SEC-1-FINAL-REVIEW.md)).
Not silently closed; no GitHub issue has been opened for them yet.

| ID | Item | Priority | Decide or fix by |
|---|---|---|---|
| F3 | The data-directory lock is advisory `flock`: unreliable on network filesystems; racing creators of `lock` can see `Io` instead of `InUse` (fails closed); opened without `O_NOFOLLOW`. Document network filesystems as unsupported, then harden. | **Fixed (hardened + documented)** | Lock open now verifies `(dev, ino)` and `0600` regular-file metadata on the opened handle (`store.rs`); network filesystems (NFS, SMB) are documented as unsupported in Settings → Security |
| F5 | The rate limiter is keyed by host only, so one project's slow rate delays another project's requests to the same host (availability only). Key it by project and host. | **Fixed** | `RateLimiter` (`aegis-net/src/limit.rs`) keeps each project's own spacing per host, and also spaces starts to a host across all projects by the higher of the two rates, so a host never sees more than the highest configured rate (20 Dec 2026) |
| F6 | A `Revoked` result drops earlier redirect hops; `timeout_secs` is read once per `send`. The caller that records history must record the attempt before sending. | Info | WP-3, with the history recorder |
| F7 | The regression test asserts only `is_err()`. Unchanged by the owner's rule; case 1 (`a_rule_removed_after_authorisation_connects_nowhere`) asserts more. | Info | none unless the owner lifts the rule |
| Policy reads | **Implemented 2026-12-09, awaiting the owner's acceptance** ([record](SEC-1-POLICY-READS.md#implementation-2026-12-09)): async `Policy::current`, blocking pool inside `ProjectPolicy`, bounded at 8. Uncommitted. | Medium (latency) | owner acceptance before the first production caller of `Egress::send` |
| `serde`, `serde_core`, `serde_derive` 1.0.229 yanked | **Cleared 2026-12-14:** the lock now pins 1.0.230; `cargo audit` no longer reports them. | — | — |
| `RUSTSEC-2026-0543` | `chrono` unmaintained. **Closed:** `chrono` is no longer in `Cargo.lock`, and `cargo audit` reports nothing (`prerelease-0.12.0-check.md`) | Low | closed 21 Dec 2026 |

## SEC-2 fix

A subdomain **include** rule whose host is itself a public suffix (`co.uk`,
`github.io`, `s3.amazonaws.com`) is refused with `RuleError::PublicSuffix`. The
check uses the Public Suffix List compiled into the `psl` crate, private section
included. Exclude rules, exact-host rules and CIDR rules are unaffected. Tests:
`cargo test -p aegis-scope --test adversarial` (section 13); the fuzz target
`fuzz/fuzz_targets/scope.rs` checks the same invariant.

Limits: a suffix added to the list after the compiled `psl` version is not
known until that dependency is updated. A stored scope that contains a rule
which now fails the check fails closed as a whole: the operator has to remove or
replace that rule before the project authorises anything.

## SEC-1 remediation

Done on 2026-12-09: root cause, design, tests, reviews and remaining limitations
are in [SEC-1.md](SEC-1.md). The regression test runs with the suite:

```sh
cargo test -p aegis-net --test egress revocation_after_the_last_read
```

## M1 limits

What the M1 build does differently from the plan, or does not do. Each item is
how the code behaves today, not a promise about later milestones.

| Area | Limit |
|---|---|
| Browsers | Since 0.12.0 (F-03) the browsers Aegis starts send `localhost`, 127.0.0.0/8 and `::1` through the proxy too (Chromium `--proxy-bypass-list=<-loopback>`, Firefox `network.proxy.allow_hijacking_localhost`). A loopback target is recorded only when a scope rule allows private addresses; otherwise it passes through unrecorded. Requests aimed at the proxy's own port are refused. |
| Browsers | Chromium runs with `HOME` set to a directory Aegis owns, because Chromium on Linux reads extra trust only from `$HOME/.pki/nssdb` ([ADR-0017](../adr/0017-dedicated-browser-profiles-and-launcher.md)). |
| Open bugs | 79 bugs found on 22 Dec 2026 (8 High, 41 Medium, 30 Low) and the owner's Kali failures are listed in `docs/evidence/reviews/bug-hunt-2026-12-22-ranked-list.md` and planned in `docs/releases/0.12.0/IMPLEMENTATION_PLAN.md` section 7. Security-relevant ones are SEC-16 to SEC-22 above. |
| Proxy | One proxy runs at a time. Opening another project stops the previous project's proxy; archiving or deleting a project stops its proxy. |
| Proxy | Whether a CONNECT tunnel is intercepted is decided from its host and port with the path `/`, because the path is not known before the tunnel opens. A host whose only include rule has a path prefix is tunnelled, not intercepted. Inside a tunnel that is intercepted, each request is decided with its own path since 0.12.1 (E-12), so an excluded path passes by unrecorded. Since 0.12.1 the tunnel's first bytes say whether it carries TLS or plain HTTP (how browsers open `ws://`), and it is read only when the scope names the host for that scheme; anything else in an in-scope tunnel is carried untouched and logged as a connection. |
| Proxy | Zstandard bodies are not decoded. Since 0.12.1 the proxy does not offer that coding to in-scope servers, so they answer in one Aegis reads; a server that sends it unasked, or an answer to a Repeater request that asks for it, is shown and searched as binary (E-4). |
| Proxy | Live streams (server-sent events, `multipart/x-mixed-replace`, gRPC) are never held in Intercept or changed by a body rule; history says so (0.12.1, E-10). That is about responses: a gRPC request is held and changed like any other. A two-way call, whose request does not end before it is answered, can be neither, so with request interception on or a request rule that applies it is refused and nothing of it is sent (EB2-1). |
| Proxy | Bodies are kept in memory up to 32 MiB; the rest is counted and the stored body is marked truncated. A chunked request body over 32 MiB over HTTP/1.1 is answered with 413 and not forwarded. |
| Proxy | **Intercept does not hold an upload over 32 MiB.** With request interception on, such a request goes to the server without waiting for a decision, over HTTP/1.1 and HTTP/2, and match and replace does not change it. Refusing it instead would break large uploads. Its row in History begins its note with "not held in Intercept, because it is over 32 MiB" (or "not changed by match and replace"). A gRPC request of that size is refused while Intercept, or a rule that applies, is on. |
| Storage | Each project keeps at most 2 GiB of bodies. Past that, an exchange is still recorded but its body is marked not stored ([ADR-0014](../adr/0014-body-storage-cap.md)). |
| Intercept | History records how long each exchange was held (`hold_ms`) apart from its total, so the ms column shows the server's time (F-09). A held message with no decision after 5 minutes is not passed on: a held request gets a 504 and is never sent; the plan said 60 seconds. |
| Intercept | A message whose body is binary can be forwarded or dropped, not edited. |
| Request limits | Since 0.12.0 the project's requests-per-second limit holds for every request Aegis sends itself (Repeater, Intruder, the active scanner, Sequencer, Crawl, session macros, access checks, WebSocket replay), shared across projects per host; before, it held only for a path nothing used. Browser traffic through the proxy is not slowed; the number of open streams is bounded instead. Repeater follows redirects (when Follow is pressed, or on its own where the project says so, up to the project's redirect limit), and since 0.12.1 the crawler follows them on the same host only (bug E-8); every hop is checked against the scope and paced like any other request. In 0.12.0 Repeater's Follow button sent nothing (Kali F4, bug U-1); fixed in 0.12.1. The rate is kept per host name as written in the URL, not per address: two names (or a name and its IP) that reach one server each get the full rate; the wait happens before the name is looked up, and keying it by address would mean waiting after the lookup. |
| Upstream proxy | Since 0.12.0 (ADR-0044) a project can send its target traffic through HTTP, HTTPS or SOCKS5 upstreams chosen by per-host rules. Aegis always resolves the target itself and asks the upstream for that exact address, so a target that only the upstream's network can resolve fails with a sentence saying so; names are looked up from this machine even through a SOCKS jump host. SOCKS4, NTLM and Kerberos proxy authentication, PAC files and the environment's proxy variables are not supported. A request that Aelo or an agent proposes and the operator approves does use it; its card shows the route, and a change of the settings that would send it another way ends the card (0.12.1 and before: the card showed no route and followed such a change). Aelo's model calls and the Collaborator poll never use an upstream. Passwords live in the desktop keyring; an imported or archived project needs them entered again. Changing the settings ends connections made under the old route, including a running scan's. Saving, deleting and rule changes are in the audit log. A stored password is not kept when an upstream's host, port or kind changes; it has to be entered again. |
| History | A text search needs at least three characters (FTS5 trigram index). It covers URLs, headers and the first 1 MiB of each decoded text body. The viewer shows bodies up to 2 MiB. |
| Repeater | HTTP/1.1 requests need an origin-form target (`/path` or `*`); the request is sent as written, so its `Host` header is not forced to match the target. A path with a backslash or a control character is ambiguous between servers, so a scope rule for a path never includes it and always excludes it. HTTP/2 sends are HTTPS only. |
| Session (B2) | Session rules apply to Repeater (when environment/session variable expansion is active, not Aelo exact-byte approved sends), Scanner, Intruder, and Crawl; proxy responses from in-scope hosts populate the cookie jar when enabled. `refresh_before_send` fails closed if the refresh macro fails or is missing; validity-triggered refresh retries at most once per request. Operator acceptance (`R-04`) and the native `aegis-desktop` build on this Kali environment (pending `sudo apt-get` for `pkg-config` and GTK/WebKitGTK `-dev` packages) remain pending. |
| Scanner | That an issue marked as fixed was found again ("Open again", in Scanner and on the Dashboard) is known only while Aegis is open: the engine clears the mark, and the window remembers that it was there. After a restart the issue is still open and counted, without that note. |
| Aelo | The chat, its cards and its hidden-value references are kept in memory only: closing Aegis clears them. Requests that were sent stay in History. Keeping the chat needs a design for secrets typed into it, so it is not in 0.12.1. |
| Contract | The UI command and type contract is generated from Rust with ts-rs (`crates/aegis-model/tests/bindings.rs`), not from a proto file as WP-1.1 planned. |

## Feature gaps against Burp Suite Pro

What a Burp Suite Pro user has that Aegis does not yet, as of the 0.9.1 build. Each is a
deliberate gap with a reason, not an oversight.

| Area | Gap | Why it is not built |
|---|---|---|
| Out-of-band (Collaborator) | The callback **server** ships complete and standalone (`aegis-oob`, [ADR-0037](../adr/0037-out-of-band-callback-server.md)). The **client** is in the app since 20 Dec 2026 (settings, keyring secret, payload hosts, polling while the Collaborator screen is open (from 21 Dec 2026, in the cloud: while the project is open and the client is on, whichever tool is shown, as ADR-0038 rule 5 allows; under independent review, not releasable until it passes), matching; the active scanner plants SSRF and command-injection payloads and raises findings from callbacks). Reviewed three times on 20 Dec 2026 and cleared for release (`docs/evidence/reviews/ADR-0038-collaborator-check.md`); the check's follow-ups are in. On 21 Dec 2026 the poll address became port-aware (ADR-0038 fourth amendment, F-05); its independent check (`docs/evidence/reviews/ADR-0038-collaborator-port-check.md`) passed and both residuals are fixed (fifth amendment: every loopback address and `localhost` are one host on a covered port; the poll name is checked at Save; the reviewer's addendum of 21 Dec 2026 passes them), so the client is releasable. Accepted with it: another port of an in-scope host can be polled, and a lab named only by a name that resolves to loopback is not known from the scope; in both a program that is not aegis-oob receives one nonce request and nothing more. Residual, accepted by the reviewer: a poll page already in flight (at most 5 s) is not cancelled when the scope changes; the HMAC key material is not zeroed after use; a deleted project's secret stays in the keyring as an orphan if the keyring refuses the removal. Also noted (C-3): a program written to attack Aegis that listens on a mistyped poll port and can reach the real poll port could relay the handshake both ways and read pages; it still never learns the secret and cannot change a page. | [ADR-0038](../adr/0038-out-of-band-client-egress.md) **Accepted**, option A through the existing `Egress::service_call` path. |
| Extensions | No extension runtime. Burp loads BApp/Montoya extensions; Aegis loads none. | Decided 15 Dec 2026: [ADR-0039](../adr/0039-extension-runtime.md) **Accepted** (Wasmtime components, no WASI, deny-by-default grants). Work package D1; off by default and out of release notes until independently reviewed. |
| Burp project files | Aegis reads and writes HAR, Burp saved-items XML and Burp issues XML, not Burp's binary `.burp` project files. | The `.burp` format is proprietary and undocumented; the XML exports cover moving traffic and findings between the tools. |
| Race sending | No Repeater groups, no HTTP/2 single-packet or HTTP/1.1 last-byte-sync sending. | The single-packet work was stopped by a platform safety check on 14 Dec 2026. That stop is final: it is not retried or routed around. Work package B3 stays blocked. |
