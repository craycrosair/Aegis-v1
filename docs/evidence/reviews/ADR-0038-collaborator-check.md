# ADR-0038 check of the re-review fixes: the Collaborator client

Target: `acf12fc` (head of `claude/project-thread-765j5h`), which holds the fix
commit `9c037e4` for the re-review ([ADR-0038-collaborator-rereview.md](ADR-0038-collaborator-rereview.md),
on `18588d2`). Checked 2026-12-20, read-only, by the same reviewer session,
which did not write C4 or its fixes. `f73c090` (encrypted project archives,
ADR-0041) is in the range but outside this check.

**Verdict: PASS. C4, including the scanner's out-of-band payloads, may ship in
a release.** Every first-round and re-review finding is fixed or is an accepted
residual. No Medium or higher remains. The items below are Low or Info. I'd
recommend doing the first two (C-1, C-2) before or with the release because
they are small, but they do not block it.

## How it was checked

- Read the whole `9c037e4` diff, including `aegis-oob/src/auth.rs` (new),
  `server.rs`, `store.rs`, `aegis-core/src/oob.rs`, `aegis-store/src/{oob,scan}.rs`,
  `aegis-proxy/src/active.rs`, the UI changes and the ADR and KNOWN_GAPS text.
- Ran `cargo test --workspace --exclude aegis-desktop`: 517 passed, 0 failed,
  5 ignored, across 61 test binaries. The UI tests and `aegis-desktop` were not
  run (no `node_modules`, no GTK libraries in this workspace).
- Ran the real `aegis-core` client against the real `aegis-oob` binary (a
  scratch test, not committed): 40 HTTP callbacks with 7 KiB of control
  characters each, then one real callback for a planted payload, with a
  12-character secret and with a 100-character secret (which takes HMAC's
  long-key path). Both polls stored the real callback and counted the 40 as
  ignored. A project with the wrong secret was refused at the server's proof,
  with nothing more sent.
- Checked the hand-rolled HMAC against RFC 4231 cases 1, 2 and 6 (case 6 uses a
  131-byte key): all match.
- Removed each fix in turn and ran the tests that should catch it (table
  below).

## Mutation results

| Fix | Mutation | Caught by a test |
|---|---|---|
| RR-1 page sized as sent JSON | size back to raw bytes | Yes (`pages_measured_as_json_stay_under_the_cap_with_escape_heavy_callbacks`) |
| RR-2 server checks the client's MAC | check removed | Yes (`the_secret_is_never_sent_and_every_answer_is_checked`) |
| RR-2 client checks the server's proof | check removed (`oob.rs:338`) | **No**: every `aegis-core` test passes (C-1) |
| RR-2 client checks the page MAC | check removed (`oob.rs:383`) | **No**: every `aegis-core` test passes (C-1) |
| RR-3 dial-time loopback refusal | branch removed | Yes (`a_poll_name_resolving_off_this_machine_is_refused_before_it_is_dialled`) |
| RR-4 command payload never literal | literal host restored | Yes (`out_of_band_values_carry_the_payload_host_and_are_percent_encoded`) |
| RR-4 strongest finding kept | latest wins again | Yes (`an_active_scan_plants_collaborator_payloads_and_a_callback_becomes_a_finding`) |
| RR-5 engine escapes | `visible` returns its input | Yes (`hidden_characters_are_shown_as_escapes`) |
| RR-6 cursor not past a refused callback | cursor moved past it | Yes (`a_full_project_skips_no_callbacks_and_clearing_makes_room`) |

The impostor test (`the_poll_secret_never_crosses_the_connection_even_to_the_wrong_program`)
uses a program that answers `/challenge` with something that is not a
challenge, so the client stops at parsing before it reaches the proof check.
The interop run above does exercise the proof check against a real server with
the wrong secret, so the check works today; only its regression test is missing.

## The challenge-response (RR-2), in detail

| Question | Finding |
|---|---|
| Primitive | HMAC-SHA256 per RFC 2104, written out in both `aegis-oob/src/auth.rs:26-43` and `aegis-core/src/oob.rs:217-235` (the app may not link `aegis-oob`, ADR-0037). Correct: keys over 64 bytes are hashed first; RFC 4231 cases 1, 2 and 6 match; the two copies agree in the live run |
| Domain separation | Every MAC starts with `aegis-oob/1` and a role word (`server`, `client`, `page`), fields joined by newlines. Nonces are hex or alphanumeric and the request target comes from an HTTP request line, so none can hold a newline; a server proof cannot be replayed as a client answer or a page MAC |
| Order of proof | The client sends only its nonce until the server proves the secret (`oob.rs:338`); only then does it send its answer. A program that is not the server learns one nonce and nothing it can use offline |
| Binding | The client's answer covers both nonces and the exact request target (`after`, `limit`), checked by the server against the target it actually received; the page MAC covers the server nonce and the body bytes, checked before parsing (`oob.rs:383`) |
| Nonces | Client: 128 bits from `/dev/urandom` (`oob.rs:473-480`). Server: UUIDv4, 122 random bits. Server nonces are single-use (`Challenges::take` removes), live 30 s, at most 64 open |
| Constant-time comparison | `same` is constant-time over equal lengths; lengths are public (fixed hex width) |
| Downgrade | None. The server no longer reads `x-aegis-secret` or a query secret (tested); the client never sends the secret and has no fallback; an old server fails at `/challenge` and is reported as the wrong version |
| Key derivation | The secret is the HMAC key as typed. Fine for a strong secret; see C-2 for weak ones |
| What an in-scope impostor on the poll port can do | Learn one client nonce. It cannot get the client's answer or forge a page or a callback without the secret. The one exception is C-3 (relay) |

## Other fixes

- **RR-1:** fixed. Pages are measured as serialised JSON plus a comma
  (`aegis-oob/src/store.rs:132`), tested on the store, against the real
  listeners, and in the live run above.
- **RR-3:** fixed and tested.
- **RR-4:** fixed. The command payload is `$(nslookup <half>$(echo <half>).<domain>)`,
  so the full token exists only after a shell runs it, and a DNS lookup for it
  stays Firm. A DNS-only SSRF callback is Tentative, an HTTP(S) one Certain.
- **`scan_upsert` keeps the strongest finding** (`aegis-store/src/scan.rs:94`):
  sound. Findings are keyed by kind, host and path, so within one key the
  severity rarely changes and the score mostly orders confidence. Ties update,
  so fresher evidence of equal strength replaces older. Two consequences to
  know, neither a defect: a weaker repeat does not refresh `created_at`, and a
  finding stays at its strongest until the operator clears findings. This
  matches how Burp aggregates issues.
- **RR-5:** fixed in the engine (finding detail and evidence) and on the
  Scanner and Collaborator screens; the hidden-character set now includes
  separators, U+180E, annotation characters and tag characters.
- **RR-6:** fixed. Clear callbacks exists (`oob_clear`, behind a confirmation,
  audited), and the cursor stays before a callback that was not kept.
- **RR-7:** fixed. Drops are reported on the first poll too, and a page's
  callbacks are stored in one transaction with the cap counted once.

## Residuals in KNOWN_GAPS

| Residual | Judgement |
|---|---|
| A poll page in flight (at most 5 s) is not cancelled by a scope change | **Accept.** The scope is read again before each page and the dialled addresses are checked against it, and the secret itself is no longer sent |
| The HMAC key block on the stack is not zeroed | **Accept.** Short-lived; the secret no longer leaves the process |
| A deleted project's secret stays in the keyring if the keyring refuses removal | **Accept.** It is logged, and no project reads it |

Add C-2 (if not fixed) and C-3 to the same row.

## Remaining items

- **C-1 (Low): the client's two checks have no regression test.** Add one
  fake server that answers `/challenge` with well-formed JSON and a wrong
  proof (assert the poll fails and the fake saw exactly one request), and one
  that signs pages with another key (assert nothing is stored).
- **C-2 (Low): weak secrets.** `checked_secret` accepts 1 to 512 characters.
  Because `/challenge` answers anyone who can reach the poll port, a local
  program can collect `HMAC(secret, known text)` and guess a short secret
  offline; before, it could only guess online. Require at least 32 characters
  (or 128 bits of entropy) in both the client and `aegis-oob`, or let
  `aegis-oob` generate the secret and print it once.
- **C-3 (Info): relay.** A program on the mistyped poll port that can also
  reach the real `aegis-oob` poll port can forward the handshake both ways and
  read the pages. It still never learns the secret and cannot change a page.
  This needs a local program written to attack Aegis, so it is a note for
  KNOWN_GAPS. The ADR's sentence that such a program "receives one nonce
  request and nothing else" holds unless it relays.
- **C-4 (Info): noise in the first-poll warning.** On a long-running shared
  server, a new project's first poll reports every callback the server ever
  dropped, including ones from before the project existed. Comparing against
  the project's oldest payload time would make the warning specific.
- **C-5 (Info): a finding can be lost.** `store_page` commits the callbacks
  and then calls `scan_upsert`; if that call fails, the callback is "seen" on
  the next poll and its finding is never raised. Write both in one transaction,
  or raise findings for stored callbacks that have none.
- **C-6 (Info):** the two HMAC copies could use the widely used RustCrypto
  `hmac` crate instead. They are correct today, so this only reduces what a
  future reviewer has to check.
