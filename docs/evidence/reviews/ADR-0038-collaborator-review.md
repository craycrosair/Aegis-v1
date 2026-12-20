# ADR-0038 independent review: the Collaborator (out-of-band) client

Target: `30d835bcbd85fd9ab262245f78c8df65b2b49821` (head of
`claude/project-thread-765j5h`, commit "collaborator: the out-of-band client and
its screen (C4, ADR-0038)"), reviewed 2026-12-20, read-only.

**Outcome: NOT YET RELEASABLE.** Two release blockers under ADR-0038's own review
bar (F-1, F-2) and two further Medium findings (F-3, F-4). No webview XSS, no
secret in logs, IPC debug output, the database or the audit log, and TLS
verification on polling is standard. C4 may stay on the work branch; it should
not ship in a release until F-1 to F-4 are fixed and this review is re-run on
the fix.

## Method and independence

- This review was done in a separate session that did not write C4 and did not
  read the implementing thread's conversation or working notes. It worked only
  from the repository at the commit above.
- Read in full: `crates/aegis-core/src/oob.rs`, `crates/aegis-store/src/oob.rs`,
  `crates/aegis-store/migrations/project_0013.sql`, the five Tauri commands and
  their `build.rs` / `capabilities/main.json` / `tests/security_config.rs`
  entries, `apps/desktop/src/tools/CollaboratorView.tsx`, the model types in
  `crates/aegis-model/src/capture.rs`, `CallbackKeyring` in
  `crates/aegis-ca/src/keyring.rs`, and the parts of `aegis-net`
  (`service.rs`, `tls.rs`), `aegis-scope` (`lib.rs`, `rules.rs`,
  `destination.rs`) and `aegis-oob` (`server.rs`, `store.rs`, `config.rs`) that
  the client depends on. Checked against ADR-0038, ADR-0037, `SEC-1.md`,
  `KNOWN_GAPS.md` and the project skills `aegis-egress-review` and
  `aegis-ipc-mcp-review`.
- Ran: `cargo test -p aegis-core --test live the_out_of_band` (passes at the
  target commit) and four reproduction tests written for this review (appendix
  A). All four pass, which means each reproduced the problem it describes. They
  were run in a scratch copy of `crates/aegis-core/tests/live.rs` and are not
  committed; the appendix holds their text for the implementer to turn into
  regression tests that fail first.
- Not run: the desktop UI in a real window, a real Secret Service, a real
  `aegis-oob` on the network, `scripts/test-netns.sh`.

## Findings

| ID | Severity | Title | Release blocker |
|---|---|---|---|
| F-1 | Medium | The poll-address scope check is exact and lexical, so the secret can reach an in-scope host or address | Yes (ADR-0038 rule 3 and review bar) |
| F-2 | Medium | A backlog over 256 KiB stops polling for good; anyone who can reach the public listener can cause it | Yes (detection silently ends) |
| F-3 | Medium | Callbacks are lost without warning after an `aegis-oob` restart or ring-buffer eviction | Yes (misleading "no callbacks") |
| F-4 | Medium | Every project stores every other project's callbacks from a shared server | Yes (cross-engagement data) |
| F-5 | Low | Scope is checked before the waits of a poll, and a scope change does not stop a poll in flight | No |
| F-6 | Low | The payload-domain check misses scope rules with a port, scheme or path | No |
| F-7 | Low | Secret hygiene: not zeroized after fetch, orphaned on project delete, unvalidated characters, plain http on the LAN | No |
| F-8 | Low | Callback text is shown with bidi and invisible characters intact | No |
| F-9 | Low | No cap on stored callbacks per project | No |
| F-10 | Info | UI and server notes | No |

### F-1 (Medium, blocker): the poll-address scope check is exact and lexical

**Where.** `crates/aegis-core/src/oob.rs:134-148` (`poll_url_outside`), called
from `oob.rs:281` (save) and `oob.rs:341` (before each poll); the poll itself at
`oob.rs:398-408` through `Egress::service_call`
(`crates/aegis-net/src/service.rs:142-165`), which applies no scope at all.

**What.** Rule 3 asks that "a configuration that would send the OOB secret to a
target is refused". The check asks only whether the exact destination
`<scheme>://<host>:<port>/<path>/interactions` is admitted by `Scope::admit`. A
target host is still a target when the scope rule that names it carries a port,
a scheme or a path prefix that the poll URL does not match, and `Scope::admit`
matches names to name rules and IP literals to address rules only
(`crates/aegis-scope/src/rules.rs:197-205`). `service_call` then resolves the
name afresh on every poll and checks the addresses only for being routable, not
against the scope. So the secret header goes to the target when:

1. the poll host is an in-scope host on another port (`lab.test` in scope on
   443, poll `http://lab.test:8899`), another scheme, or outside an include
   rule's path prefix (reproduced, appendix A, `review_r1`, all three variants);
2. the poll host is a name that resolves into an in-scope CIDR or to an
   in-scope IP literal (scope `127.0.0.0/24`, poll `http://callback.test:<port>`
   resolving to `127.0.0.1`; the same address written as a literal is refused)
   (reproduced, `review_r2`);
3. the poll host is the IP address of an in-scope name rule (name rule
   `target.example`, poll `http://203.0.113.10:8899`), by reading
   `rules.rs:197-205`;
4. the DNS answer for an accepted poll name changes after it was saved
   (rebinding into an in-scope range): nothing re-checks the resolved addresses
   against the scope.

**Impact.** The `aegis-oob` poll secret reaches a system under test. Whoever runs
that system can then read the whole callback log (every project's tokens and the
raw request heads of every callback, see F-4). It needs an operator
misconfiguration or control of the poll name's DNS, so severity is Medium, but it
is exactly the property ADR-0038's review section asks this review to confirm
("the secret never reaches a target"), so it blocks release.

**Fix.**
- Add to `aegis-scope` a host-level predicate, for example
  `Scope::names_host(&Host) -> bool`, true when any include rule's host matcher
  matches the host regardless of scheme, port and path (excludes do not make a
  host safe for this purpose). Use it in `poll_url_outside` instead of
  `admit(destination)`.
- Check the addresses that are actually connected: give `ServiceCall` a list of
  refused ranges (every include rule's `Address` and `Range`, plus the
  addresses of IP-literal include rules) and refuse in `check_addresses` when a
  resolved address, or the IPv4 it carries (`embedded_ipv4`), is inside one.
  That check runs on the same resolution `dial::connect_service` uses, so a
  rebinding answer cannot slip between check and connect.
- Regression tests: the four cases above, each failing first.

### F-2 (Medium, blocker): a backlog over 256 KiB stops polling for good

**Where.** Client cap `oob.rs:67` and parse `oob.rs:421-426`; server
`crates/aegis-oob/src/server.rs:241-248` and
`crates/aegis-oob/src/store.rs:88-91` (`since` returns every entry after the
cursor, unbounded); server defaults `server.rs:32` (8 KiB request heads) and
`config.rs:57` (10,000 entries).

**What.** The poll API returns every callback newer than `after` in one answer,
up to 10,000 entries of up to 8 KiB each. The client refuses any answer over
256 KiB (`NetError::ResponseTooLarge`) and so never advances its cursor: the
next poll asks for the same range and fails the same way, forever. About 32
HTTP requests with 8 KiB heads to the server's public HTTP listener are enough.
Internet scanners do this on their own, and a target that has seen one payload
host knows the domain. Reproduced in appendix A, `review_r4`: after 40 junk
hits, a genuine DNS callback for a planted payload is never stored and every
poll reports "the callback server could not be reached".

**Impact.** Out-of-band detection silently ends for the project. The error text
points at reachability, not at the backlog, so the operator is misled about the
cause.

**Fix.** Page the poll API: the client sends `limit=` (for example 200) and the
server returns at most that many entries and at most about 192 KiB, oldest first;
the client repeats while a page is full. The server truncates `detail` it serves
to a fixed size (the client keeps 16 KiB at most anyway). Keep the 256 KiB
client cap.

### F-3 (Medium, blocker): callbacks are lost without warning

**Where.** `crates/aegis-store/src/oob.rs:172-181` (cursor = highest stored
server id for this poll URL); `aegis-oob` keeps its log only in memory
(`store.rs:1-5`), numbers from 1 at each start (`store.rs:55-57`) and drops the
oldest entries past the cap (`store.rs:80-82`); polling happens only while the
Collaborator screen is open (`CollaboratorView.tsx:104-108`).

**What.** After `aegis-oob` restarts, new callbacks get ids 1, 2, 3 … while the
client keeps asking for ids above its old maximum, so every callback is skipped
until the new ids pass the old ones. Separately, callbacks that arrive while the
operator is on another screen are dropped by the server once more than 10,000
newer ones (or fewer, with `--max-interactions`) have arrived. With
F-2's flooding this is easy to reach. In both cases the screen shows
"0 new", which reads as "the target did not call back".

**Impact.** False negatives in a detection tool, against the project rule that
nothing may mislead the operator.

**Fix.** Give the poll answer an envelope: a random per-start `instance` id and
the lowest id the server still holds. The client resets its cursor when the
instance changes and shows a warning when the lowest held id is above
`after + 1` (callbacks were dropped before they were read). Rule 5 as built
(screen-open only) is narrower than the ADR allows; C4 part 2 (scanner) will
need polling while the project is open anyway, which also shortens the window
for eviction.

### F-4 (Medium, blocker): every project stores every other project's callbacks

**Where.** `crates/aegis-core/src/oob.rs:431-454` stores every pulled callback;
`crates/aegis-store/src/oob.rs:186-232` matches the token only to decide
`payload_id`; the UI labels these "not from this project"
(`CollaboratorView.tsx:22-25`).

**What.** Two projects that use the same `aegis-oob` server each copy the whole
server log into their own database, including the raw request heads of
callbacks caused by the other project's target (these can carry cookies,
authorisation headers and internal hostnames of another client), and unsolicited
internet traffic.

**Impact.** One engagement's data is kept in another engagement's project file,
which is a confidentiality problem as soon as a project is shared, archived for a
client or exported (B6, bundle export, is planned).

**Fix.** Store only callbacks whose token was handed out by this project. Count
the rest in the poll report (for example `ignored: n`) so the operator still sees
that traffic arrived, without keeping its content. If stray callbacks are wanted
for diagnosis, keep only protocol, time and source.

### F-5 (Low): scope checked before the waits; no cancel on scope change

**Where.** `oob.rs:380` (`oob_ready`, scope check) runs before
`oob.rs:381-391` (keyring fetch, which can wait without limit on a Secret
Service unlock prompt), `oob.rs:397` (database read) and the DNS resolution in
`service_call`.

**What.** `aegis-egress-review` rule 4 asks that scope be read again after every
wait that can last. A scope change made while the keyring prompt is open (adding
the poll host as a target) is not seen by that poll. The poll also does not run
under the project's authority, so `Inner::changing` does not stop a poll already
in flight (up to 5 s). ADR-0038's review bar asks that "scope revocation …
stop the poll".

**Fix.** Fetch the secret first, then run the scope checks (with F-1's
predicate) immediately before `service_call`; better, pass the scope revision
into the call and refuse if the project's authority epoch moved between the
check and the connect, as target traffic does.

### F-6 (Low): the payload-domain check misses qualified scope rules

**Where.** `oob.rs:186-204`.

**What.** Rule 4 is checked by admitting `http` and `https` on default ports and
path `/` for the domain and for one sample host `aegis-probe.<domain>`. An include
rule such as `*.oob.example.net` on port 8443, or with a path prefix, is not
matched, so the domain is accepted although hosts under it are in scope
(reproduced, `review_r3`).

**Fix.** Use the host-level predicate from F-1, for the domain and for "any
host below it" (a `Below` rule over the domain, or an `Exact` rule for any name
under it).

### F-7 (Low): secret hygiene

- `oob.rs:392-394` copies the `Zeroizing<Vec<u8>>` from the keyring into a plain
  `String` that then lives in the header list and in hyper's buffers; it is not
  wiped. Keep it in `Zeroizing<String>` up to the call.
- `crates/aegis-core/src/lib.rs:372-383` (`delete_project`) does not remove
  `oob-<project id>` from `CallbackKeyring`; the secret outlives the project, and
  the UI has no way to clear a kept secret. Remove it on delete and offer
  "Forget secret".
- `oob.rs:290-296` checks only the length. A secret with a control character is
  saved, then every poll fails with "invalid request" from the header builder.
  Accept visible ASCII only, as the server reads it.
- `oob.rs:256` and `oob.rs:303` fetch the whole secret to learn whether one is
  kept; with a locked keyring this reports "no secret" and the UI then asks for
  one that is in fact kept. Report "keyring locked" separately.
- Plain `http` to a private address is allowed by `service_call`
  (`service.rs:123-127`), so on a LAN the secret crosses the network in clear.
  The `aegis-oob` poll listener speaks only plain HTTP (`server.rs:61`). Say in
  the Collaborator screen that a remote server should be reached through an SSH
  tunnel to its loopback poll port, or refuse non-loopback `http` for this
  caller.

### F-8 (Low): callback text shown with bidi and invisible characters

**Where.** `CollaboratorView.tsx:290-319` (source, token, detail).

**What.** These fields are written by whoever sent the callback. React escapes
them, and there is no `dangerouslySetInnerHTML`, iframe or remote content, and
the CSP is strict, so no script injection was found. But bidi overrides
(U+202E and friends), zero-width characters and other control characters are
shown as they are, so a request head can be made to read differently from what
was sent (for example a `Host:` line or a path reversed on screen).

**Fix.** Render control, bidi and zero-width characters as visible escapes
(`⟨U+202E⟩`) in all captured-text views, with a test.

### F-9 (Low): no cap on stored callbacks

**Where.** `crates/aegis-store/src/oob.rs:186-232`.

**What.** Each row is capped at 16 KiB but the number of rows is not. With the
server flooded (F-2 once paging exists) a project can grow by about 256 KiB per
poll, about 2 GiB a day while the screen is open. F-4's fix removes most of
this; a per-project row cap with an operator-visible notice covers the rest.

### F-10 (Info)

- `CollaboratorView.tsx:76-81` ignores a failed load of stored callbacks and
  then shows "No callbacks yet"; show the error instead.
- `aegis-oob` (ADR-0037, outside this ADR): the secret comparison is not constant
  time (`server.rs:253-255`), and the secret is also accepted as a query
  parameter (`server.rs:236`), which ends up in proxy and shell history. The
  client correctly uses the `x-aegis-secret` header.
- Rule 6 is only partly built: `exchange_id` is always `None` (`oob.rs:358-364`)
  because the scanner does not plant payloads yet (C4 part 2). The interaction is
  stored in the same statement that records the match, which meets the intent
  ("survive a restart").

## Checked and found sound

| Area | Result |
|---|---|
| Default off | `project_0013.sql` defaults `enabled = 0`; payloads and polls refused while off (`oob.rs:334-339`); covered by the shipped test |
| Who can set it | Only the five Tauri commands; no MCP tool, agent socket path, import or AI action reaches `oob_*` (searched the workspace) |
| Tauri wiring | Commands listed in `build.rs`, `capabilities/main.json` and `tests/security_config.rs`; each names its project |
| Method, deadline, size | One `GET`, `POLL_TIMEOUT` 5 s, `POLL_MAX_RESPONSE` 256 KiB, no body (`oob.rs:398-408`) |
| Redirects | `service_call` follows none; a 3xx is reported as a failed poll |
| TLS | `tls::config` with system roots, no custom verifier, SNI from the parsed `Destination` (`tls.rs:12-29`, `service.rs:170-175`) |
| Parser agreement | The same `Destination::parse` serves the scope check and the connection; IDN goes through UTS-46, non-canonical IPv4 forms and IPv4-mapped IPv6 literals are refused (`destination.rs:89-139`); `@`, `?`, `#` refused in the poll URL |
| Header injection | Framing headers reserved (`service.rs:34-43`); hyper refuses CR/LF in header values |
| Secret at rest | Only in the Secret Service under its own purpose `oob-poll-secret`; the database holds `enabled`, `poll_url`, `payload_domain` only; no project export copies the database |
| Secret in logs and IPC | `OobSettingsInput` and `ServiceCall` redact in `Debug`; the audit record carries the action name only (`lib.rs:306-319`); error texts carry no secret; the view returns `secret_set` only; the UI clears the field after saving |
| Token strength | 20 characters from 20 bytes of `/dev/urandom`, 5 bits each, uniform (256 is a multiple of 32): 100 bits |
| Rendering | Text only through React; no `dangerouslySetInnerHTML`; strict CSP (`tauri.conf.json`) |
| Stored callback size | `detail` cut to 16 KiB on a character boundary, `source` to 100 characters, `token` to 63; page size clamped to 500 |
| Archived project | `Inner::db` refuses archived projects, so no poll runs for one |

## Conformance with ADR-0038

| Rule | Requirement | Status | Notes |
|---|---|---|---|
| 1 | Endpoint from the operator's settings only; off by default; nothing a target, model, import or extension says can set it | **Met** | See "Who can set it" |
| 2 | `service_call`, `GET`, 5 s, 256 KiB, no other method, no body | **Met** | The cap itself enables F-2 against the unbounded server answer |
| 3 | Poll host not admitted by scope, refused on save and before each poll | **Not met** | Checked, but exact-destination and name-only (F-1); not re-checked after the waits (F-5) |
| 4 | Payload domain a DNS name, not a public suffix, not in scope | **Partly met** | Name, IP and public-suffix checks sound; scope check misses qualified rules (F-6) |
| 5 | Polling only while the project is open and OOB on; close, disable or edit cancels it | **Partly met** | Narrower trigger (screen open); an in-flight poll is not cancelled by a scope change, archive or settings edit (F-5); screen-only polling widens F-3 |
| 6 | Every token stored with the exchange and probe that carried it; every interaction stored before correlation | **Partly met** | Tokens stored with a note; exchange and probe not yet (C4 part 2); interactions stored; other projects' callbacks stored too (F-4) |
| 7 | Secret in the OS keyring, never in the project database or a report | **Met** | Hygiene items in F-7 |
| Review | Endpoint cannot be steered to a target or third party | **Not met** | F-1 |
| Review | Scope revocation and project close stop the poll | **Partly met** | Next poll refused; poll in flight not stopped (F-5) |
| Review | The secret never reaches a target | **Not met** | F-1 |

## Release decision

C4 should not ship in a release yet. To clear it: fix F-1 to F-4, add the
appendix A cases as regression tests that fail before the fix, and have this
review re-run on the fixing commit by a session that did not write it. F-5 to F-9
can ship as tracked items in `KNOWN_GAPS.md` if the owner accepts them, though
F-5 and F-6 share F-1's fix and cost little to close with it.

## Appendix A: reproduction tests

Appended to `crates/aegis-core/tests/live.rs` at the target commit (they use its
helpers `engine`, `lab` and `poll_api`) and run with
`cargo test -p aegis-core --test live review_ -- --nocapture --test-threads=1`.
Each passes today, which shows the problem; as regression tests their assertions
must be inverted so they fail until the fix.

Output at the target commit:

```text
R1 port: secret sent to in-scope host lab.test
R1 path: secret sent to in-scope host lab.test
R1 scheme: secret sent to in-scope host lab.test
R2: secret sent to an address inside an in-scope CIDR
R3: payload domain accepted although *.oob.example.net:8443 is in scope
R4 poll: Network the callback server could not be reached: the service sent a response larger than Aegis accepts   (x3)
test result: ok. 4 passed; 0 failed
```

```rust
fn review_input(enabled: bool, url: &str, domain: &str, secret: Option<&str>) -> aegis_model::OobSettingsInput {
    aegis_model::OobSettingsInput {
        enabled,
        poll_url: url.to_owned(),
        payload_domain: domain.to_owned(),
        secret: secret.map(str::to_owned),
    }
}

/// R1: the poll host is an in-scope host, but on another port, path or scheme.
#[tokio::test(flavor = "multi_thread")]
async fn review_r1_in_scope_host_other_port_or_path_receives_the_secret() {
    for variant in ["port", "path", "scheme"] {
        let dir = tempfile::tempdir().unwrap();
        let aegis = engine(dir.path());
        let callbacks = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let port = poll_api("s3cret", callbacks.clone(), connections.clone()).await;
        let id = aegis.create_project("oob").unwrap().id;
        let mut rule = lab("lab.test");
        match variant {
            "port" => rule.port = Some(443),
            "path" => rule.path_prefix = Some("/app".to_owned()),
            _ => rule.scheme = Some(aegis_model::Scheme::Https),
        }
        aegis.add_rule(&id, &rule).unwrap();
        let url = format!("http://lab.test:{port}");
        aegis
            .oob_settings_set(&id, review_input(true, &url, "cb.example.org", Some("s3cret")))
            .await
            .unwrap();
        aegis.oob_poll(&id).await.unwrap();
        assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1, "{variant}");
        eprintln!("R1 {variant}: secret sent to in-scope host lab.test");
    }
}

/// R2: the poll host is a name that resolves into an in-scope address range.
#[tokio::test(flavor = "multi_thread")]
async fn review_r2_name_resolving_into_in_scope_cidr_receives_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let callbacks = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = poll_api("s3cret", callbacks.clone(), connections.clone()).await;
    let id = aegis.create_project("oob").unwrap().id;
    let mut cidr = lab("127.0.0.0/24");
    cidr.host_kind = HostKind::Cidr;
    aegis.add_rule(&id, &cidr).unwrap();
    // The same address written as a literal is refused ...
    assert!(aegis
        .oob_settings_set(&id, review_input(false, &format!("http://127.0.0.1:{port}"), "", None))
        .await
        .is_err());
    // ... but a name for it is accepted, and the poll connects to 127.0.0.1.
    aegis
        .oob_settings_set(&id, review_input(true, &format!("http://callback.test:{port}"), "cb.example.org", Some("s3cret")))
        .await
        .unwrap();
    aegis.oob_poll(&id).await.unwrap();
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);
    eprintln!("R2: secret sent to an address inside an in-scope CIDR");
}

/// R3: payload domain whose hosts are in scope on a non-default port.
#[tokio::test(flavor = "multi_thread")]
async fn review_r3_payload_domain_in_scope_on_other_port_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let id = aegis.create_project("oob").unwrap().id;
    let mut wildcard = lab("oob.example.net");
    wildcard.host_kind = HostKind::Subdomains;
    wildcard.port = Some(8443);
    aegis.add_rule(&id, &wildcard).unwrap();
    aegis
        .oob_settings_set(&id, review_input(false, "", "oob.example.net", None))
        .await
        .unwrap();
    eprintln!("R3: payload domain accepted although *.oob.example.net:8443 is in scope");
}

/// R4: a poll answer over 256 KiB stops the client for good.
#[tokio::test(flavor = "multi_thread")]
async fn review_r4_backlog_over_the_cap_blinds_the_client() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path());
    let callbacks = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = poll_api("s3cret", callbacks.clone(), connections.clone()).await;
    let id = aegis.create_project("oob").unwrap().id;
    aegis.add_rule(&id, &lab("lab.test")).unwrap();
    aegis
        .oob_settings_set(&id, review_input(true, &format!("http://callback.test:{port}"), "cb.example.org", Some("s3cret")))
        .await
        .unwrap();
    let payload = aegis.oob_payload_new(&id, None).await.unwrap();
    // 40 unsolicited HTTP hits with 8 KiB heads (the server's MAX_HEAD).
    let junk = "A".repeat(8 * 1024);
    for n in 1..=40u64 {
        callbacks.lock().unwrap().push(serde_json::json!({"id": n, "protocol": "http",
            "at_unix_ms": 1u64, "source": "203.0.113.9", "token": null, "detail": junk}));
    }
    // Then the real callback for the planted payload.
    callbacks.lock().unwrap().push(serde_json::json!({"id": 41, "protocol": "dns",
        "at_unix_ms": 2u64, "source": "198.51.100.7", "token": payload.token, "detail": payload.host}));
    for _ in 0..3 {
        let e = aegis.oob_poll(&id).await.unwrap_err();
        eprintln!("R4 poll: {:?} {}", e.code, e.message);
    }
    assert!(aegis.oob_interactions(&id, None, 50).await.unwrap().is_empty());
}
```
