# WP-3 design: HTTP/HTTPS proxy and CA

Status: **proposal, 2026-12-09. Design only. No code has been written.**
The owner chose "WP-3 architecture" on 2026-12-09. That authorises this document,
not implementation. Implementation still needs the owner's go-ahead after the
gates in section 1, and every decision in section 10 needs an answer.

Sources: [ARCHITECTURE](ARCHITECTURE.md),
[threat model](THREAT_MODEL.md), [ADR-0002](adr/0002-wire-level-http-engine.md),
[ADR-0007](adr/0007-secrets-and-ca.md), [SEC-1](security/SEC-1.md),
[policy reads](security/SEC-1-POLICY-READS.md), [known gaps](security/KNOWN_GAPS.md).

## 1. Gates, in order

Nothing in section 4 onwards is built until each earlier step is done.

| # | Gate | Why first |
|---|---|---|
| G1 | Owner accepts SEC-1 | KNOWN_GAPS: no feature sends traffic before this. The proxy is the first sender. |
| G2 | Owner authorises the `Policy` trait change; it is built | [Decision record](security/SEC-1-POLICY-READS.md): first step of WP-3, before any production caller of `Egress`. |
| G3 | SEC-2 fixed (public-suffix subdomain rules) | Roadmap: before WP-3. A `*.co.uk` include would make the proxy intercept the world. |
| G4 | P1, P2, P3 resolved | Roadmap. They decide the codec, the TLS design and where the CA key lives. |
| G5 | SEC-4 decision (no encryption at rest) re-confirmed | Capture starts here, so cookies and tokens start landing on disk. |

G4 is where the design can still change. Section 9 says what changes if each
prototype fails.

## 2. What WP-3 delivers

F-03 (intercepting HTTP/1.1 and HTTPS proxy: forward, edit, drop), F-04 (HTTP/2
and WebSocket capture, after HTTP/1.1), F-05 (CA generate, export, rotate,
delete). Requirements tested at the gate: SR-05 to SR-08, SR-20, SR-25, SR-26,
S-10, S-11, S-13, plus scope tests for the proxy.

Not in WP-3: history search and UI tables (WP-4), Repeater (WP-4), the agent's
view of traffic (WP-5), redaction (WP-4; the proxy stores originals, ADR-0007).

## 3. Crates

Per ARCHITECTURE section 2, created now, not before.

```
aegis-http   byte-preserving HTTP/1.1 codec, HTTP/2 adapter      depends: model
aegis-ca     CA lifecycle, leaf issuance, key storage             depends: model
aegis-proxy  listener, CONNECT, interception queue, recorder hook depends: model, scope, net, http, ca
```

`aegis-core` gains the use cases (`proxy_start`, `proxy_stop`, `intercept_*`,
`ca_*`) and is still the only façade for the UI. `aegis-proxy` does not depend on
`aegis-store`; it emits events through a trait that `aegis-core` implements, so
the proxy cannot write to the database on its own and the store stays testable
without sockets.

`check-boundaries.py` changes (each with a script proving the check fails when
the violation is injected, as AC-09 does):

- allowlist entries for the three crates and for every new third-party
  dependency (`rcgen`, `tokio-rustls` server side, `h2`, `keyring` or
  `secret-service`);
- `aegis-proxy` may not call `TcpStream::connect` or resolve names. Only
  `aegis-net` dials. `aegis-proxy` binds listeners, which today only `aegis-net`
  may do under the Clippy ban, so the ban gets **one new named exception**: the
  listener file in `aegis-proxy`;
- `AuthorizedTarget::passthrough` callable only from `aegis-proxy`.

## 4. One engine, two paths

The proxy forwards the operator's browser traffic. The specification defines two
treatments, and the design keeps them as two separate code paths so that neither
can be reached by mistake from the other.

| | In-scope traffic | Out-of-scope traffic |
|---|---|---|
| Decision | `aegis-scope` rule match on the CONNECT or absolute-form target | no include matches, or an exclude matches |
| Treatment | intercepted, queued if interception is on, recorded | tunnelled as opaque bytes, no TLS interception, not recorded |
| Authorisation type | `ScopedRequest` then `AuthorizedTarget` (S-05: private addresses need `allow_private` on the matching include) | `AuthorizedTarget::passthrough` (reduced checks) |
| Revocation | leased, withdrawn by any scope change (SEC-1) | see 4.2 |

An operator option "record out-of-scope too" widens recording and TLS
interception per project, and does not change which constructor is used.

### 4.1 Passthrough constructor

Specification section 4: tunnelled traffic still resolves once and connects to the
checked address. Refused: Aegis's own listeners on any local address, unspecified
addresses, link-local addresses. Allowed: loopback and private, because the
browser could reach them without Aegis, but only when the **client** connected
over loopback.

Design points:

- `passthrough` takes the client's peer address and refuses unless it is loopback.
  With a non-loopback bind (SR-25) every client counts as non-loopback and
  private targets are refused for all of them. That is the safer reading and the
  one I recommend; it is listed in section 10 as D3.
- It lives in `aegis-scope` (pure, no I/O) next to `authorize_addresses`, so the
  address rules are fuzzed with the rest.
- It cannot produce a `ScopedRequest`, so no passthrough connection can be
  mistaken for a tool-originated one, and no tool path can reach it.

### 4.2 Revocation for tunnels

SEC-1 revokes authorisation on scope change. A tunnel that was out of scope has
no scope rule to lose, but a **scope change can move a host into scope** while a
tunnel to it is open, and a tunnel is unrecorded and uninspected.

Proposal: the tunnel keeps no lease, and instead the proxy **closes tunnels whose
host the new scope would now include**, on every scope revision. The operator
reconnects and the host is then intercepted per policy. This costs one
reconnect and avoids a long-lived unrecorded channel to a now-in-scope target.
Open question D4: is that behaviour wanted, or should tunnels simply run on?

### 4.3 Gap in `aegis-net` the proxy needs closed first

`Egress::send` today is shaped for tool traffic: GET, HEAD and OPTIONS only
(`SafeMethod`), the whole response buffered up to `max_body`, redirects handled
inside. A proxy needs the reverse: any method, bytes forwarded as they arrive,
redirects **not** followed (the browser decides), and a long-lived connection.

The handover already says "anything long-lived is built on the gated stream", so
the design is an addition to `aegis-net`, not a second dialer:

```
Egress::open(policy, target, cancel) -> GatedStream
    resolve once, classify, rate-limit, connect to the pinned IP, TLS verify,
    and hand back an AsyncRead + AsyncWrite whose every poll is under the lease.
```

`GatedStream` is what `Lease::run` already provides for a single poll. The proxy
writes the exact request bytes and reads the response itself with `aegis-http`.
`send` stays as it is for Repeater-style and tool traffic. This is the
largest security-relevant change in WP-3 and takes the `aegis-egress-review`
and `aegis-rust-review` skills and a mutation run over the new gate
(`scripts/mutate-security.py`).

Method restriction: S-08 (confirmation for state-changing methods) applies to
tool-originated requests. A browser's POST through the proxy is the operator's
own action and is not gated by it. `GatedStream` therefore carries no method
policy; method policy stays in `send` and in the later operation layer.

## 5. Connection lifecycle

```
accept (loopback) ─► read first request line (bounded)
 ├─ CONNECT host:port
 │    ├─ own listener / self-loop          ─► 403, close            (SR-08)
 │    ├─ in scope & interception allowed   ─► 200, TLS accept with a leaf for host,
 │    │                                       parse inner requests, per-request checks
 │    └─ otherwise                         ─► passthrough dial, 200, copy bytes
 ├─ absolute-form  GET http://host/...     ─► same decision, plain HTTP
 └─ origin-form    GET /...                ─► 421 or close, never served      (SR-26)
```

Rules:

1. **No control API on the proxy port.** An origin-form request addressed to the
   proxy is refused and not answered with a page. A web page that can reach
   `127.0.0.1:port` therefore learns nothing and controls nothing (SR-26).
   Browsers' `Origin` and `Sec-Fetch-*` headers are not trusted as the defence;
   the absence of any served content is.
2. **Self-loop.** Every listener address, with wildcard binds expanded to
   interface addresses, is passed to `Egress::new` as `own_listeners` (handover
   note). CONNECT to a name that resolves to one is refused after resolution, not
   by string comparison (SR-08).
3. **Inner request check after interception (SR-05).** Each decrypted request's
   `Host` or `:authority` and absolute-form target must equal the CONNECT origin.
   A mismatch is not forwarded. Reason: it would reach another virtual host on a
   host the scope check never saw. The operator may edit and send it from the
   queue only as a new, separately scope-checked request.
4. **Strict framing (SR-07).** Conflicting `Content-Length` / `Transfer-Encoding`,
   obsolete line folding, bare LF and similar are refused on the proxy path with a
   visible error, not repaired. No upstream connection is reused across client
   connections. Lenient parsing exists only for operator-initiated sends in WP-4.
5. **Limits (SR-06).** Header count and size, request-line length, body size,
   decompression ratio, idle and total time, and concurrent client connections
   all have hard caps in `aegis-http` / `aegis-proxy`, validated by fuzzing from
   the first commit. Compressed bodies are stored as received and decoded only
   on view, with a ratio cap.
6. **Per-connection state is dropped on any parse error.** Nothing is
   resynchronised, since resynchronising is how smuggling happens.
7. **Cancellation.** Closing a project, a scope change that revokes the lease, or
   "Stop proxy" cancels every task through one token tree. A dropped task closes
   its sockets (the existing `Driver` pattern).

## 6. Interception queue

Intercept is a state machine owned by `aegis-proxy`, driven by `aegis-core`:

```
Held ─► Forwarded | Edited-then-Forwarded | Dropped | Expired
```

- Held items keep the client connection open and idle-timeout (default 60 s, then
  `Expired` and the client receives a 504-style close).
- Cap on held items (proposal: 100) and on held bytes; at the cap the proxy stops
  reading new requests from that client, which is back-pressure and not loss.
- Edit produces bytes; the edited bytes are **re-checked** against the CONNECT
  origin (rule 3 above) before forwarding, so editing the `Host` header cannot
  redirect an approved connection.
- A held item belongs to a project and a scope revision. If the revision changes
  while it is held, it is re-checked at forward time like any hop. It is not
  forwarded on the old decision.
- Responses can be held too (F-03 says forward, edit, drop), with the same rules.
- Events to the UI follow ADR-0009: `intercept://queued` carries an ID and a small
  summary, at most one batch per 100 ms; the UI pulls bodies by byte range.
  Everything shown is text-only (SR-10); control and bidi characters are shown
  escaped (SR-11).
- **Nothing is sent without an operator action** (S-06): interception off means
  traffic flows live because the operator's browser sent it, and the proxy never
  originates a request itself.

## 7. CA (`aegis-ca`)

ADR-0007 holds. Design detail:

- **Generation.** One CA per installation, on first use of HTTPS interception,
  not at install. Name includes the host name and a random suffix; validity short
  by default (proposal: 1 year, visible in the UI); `nameConstraints` are not used
  because the operator may test any host.
- **Key storage (SR-20, S-13).** Secret Service first. If unavailable or locked:
  key encrypted under an operator passphrase (Argon2id, XChaCha20-Poly1305 or an
  equivalent maintained crate; the exact crate is chosen at G4/P3). **Never
  plaintext on disk**, including temporary files and core dumps (`PR_SET_DUMPABLE`
  is a candidate; checked in P3). A locked keyring blocks interception and shows
  why. Plain HTTP and tunnelling keep working.
- **Leaf certificates.** Issued per host on demand, short-lived (proposal: 24 h),
  cached in memory only and zeroised on drop. The leaf carries exactly the CONNECT
  host as a SAN (IP literals as IP SANs). No wildcard leaves.
- **Export.** Public certificate only (PEM and DER). There is no private-key export
  command in this WP, so none exists to protect. Aegis does not install trust
  itself; the UI shows per-browser instructions, and removal instructions.
- **Rotate and delete.** Rotate creates a new CA and deletes the old key, after
  which the UI says every trust installation must be replaced. Delete removes the
  key from the keyring or the encrypted file and wipes the memory copies.
- **Upstream TLS (S-10).** Verification is on, using the system trust store
  through the existing `aegis-net` config. A bad upstream certificate **fails the
  request**; the browser sees a clear error page-equivalent (502 with a text
  reason). No global "ignore errors" exists. Per-origin pinned exceptions remain
  not built (threat model N9); building them is a separate decision.
- **Certificate revocation (SEC-5)** is not checked today. WP-3 is "the TLS work"
  where it is due. Proposal: document the limitation in the UI and decide
  OCSP/CRL later with data from P2; not hidden.

## 8. Persistence and data flow

```
browser ─► aegis-proxy ─► (events) ─► aegis-core ─► aegis-store (exchange, body)
                       └► aegis-net ─► target
```

- The proxy emits a record **before** it sends (known gap F6: the attempt is
  recorded first), then updates it with the response. A crash between the two
  leaves an attempt with no response, never a response with no attempt (Q-06).
- Recording writes are batched, bounded and never block the forwarding path. If
  the recorder falls behind, the proxy applies back-pressure rather than dropping
  silently; if the database refuses, interception stops and says so.
- Bodies are streamed to the blob store and hashed incrementally, so a large
  download is not held in memory. Body storage cap per project (proposal: set in
  settings, default 2 GiB) with a visible "recording stopped: full" state.
- **Storage security (SEC-4).** Files stay 0600 in 0700 directories. Captured
  cookies and tokens now exist on disk. The mitigation is documentation and the
  existing full-disk-encryption advice, plus secure delete on project delete.
  This is the point at which the owner re-confirms the specification section 7
  decision.
- F5 is fixed here: rate-limit key becomes (project, host).

## 9. Prototypes and fallbacks

| Prototype | What the design assumes | If it fails |
|---|---|---|
| P1 codec | Own byte-preserving HTTP/1.1 parser holds up under fuzzing and round-trips a corpus; `h2` gives enough HTTP/2 control | ROADMAP fallback: `hyper` for proxied traffic, separate raw sender for Repeater, reduced capture fidelity. Section 5 rules 4 and 5 then rely on `hyper`'s strictness, and SR-07 needs a re-review. |
| P2 MITM | rustls with rcgen leaf issuance interoperates with Firefox and Chromium at under Q-01 (15 ms p95) | Options: pre-generated leaf cache; ECDSA instead of RSA; failing that, interception for HTTP/1.1 only and HTTP/2 tunnelled. |
| P3 keyring | Secret Service read/write works from Rust in the Kali XFCE session, including a locked case | Passphrase-encrypted file becomes the primary path; the UI asks at first use. |

HTTP/2 and WebSocket (F-04) come **after** HTTP/1.1 works end to end. Until then
the proxy advertises only `http/1.1` in ALPN toward the browser, so nothing is
silently downgraded or mishandled.

## 10. Decisions for the owner

| ID | Decision | Recommendation |
|---|---|---|
| D1 | Authorise the async `Policy::current` change (G2) | Option A in the decision record |
| D2 | Accept SEC-1 (G1) | Owner's call after reading the final review |
| D3 | Passthrough private addresses allowed only when the client is loopback and the bind is loopback | Yes (4.1) |
| D4 | Close an open tunnel when a scope change would now include its host | Yes (4.2) |
| D5 | Out-of-scope TLS is never intercepted unless the project option is switched on | Yes, default off |
| D6 | CA validity: 1 year; leaves 24 h | Yes |
| D7 | Body storage cap default 2 GiB | Yes, adjustable |
| D8 | Keep SEC-5 (revocation) as a documented limitation through WP-3 | Yes, with UI text |
| D9 | One new Clippy exception for the listener file in `aegis-proxy` | Yes; named and CI-checked |

## 11. Work breakdown (proposal, after the gates)

| Step | Work | Skill / review | Delegation |
|---|---|---|---|
| 1 | Async `Policy::current`, bounded policy reads | egress, rust | Claude (security-critical) |
| 2 | `passthrough` in `aegis-scope`, with fuzz and table tests | egress | Claude |
| 3 | P1: codec prototype, corpus, fuzz | rust, cargo-fuzz | `agy` for the harness; Claude reviews |
| 4 | P3 then P2: keyring, then MITM fixture | rust | Claude |
| 5 | `Egress::open` and `GatedStream`, with the revocation tests for a stalled handshake, a body read and a stream already open | egress, rust, mutation | Claude |
| 6 | `aegis-http`, `aegis-ca` | rust, sqlite for none | `agy` for bounded parts; every line read |
| 7 | `aegis-proxy`: listener, CONNECT, tunnel, intercept, queue | egress, ipc-mcp | Claude |
| 8 | `aegis-core` use cases, commands, events, UI hooks (replace the Proxy preview) | ipc-mcp | Claude, `agy` for UI |
| 9 | Gate: SR-05 to SR-08, SR-20, SR-25, SR-26, S-10, S-11, S-13, browser against fixtures, mutation run, installed-package check | release-verification | Claude |

Each step ends with `scripts/check.sh`. Anything the specification, threat model or
an ADR says wins over this document if they disagree, as CLAUDE.md requires.

## 12. Not verified

This is a design. No prototype has run. The latency numbers in the policy-reads
record are from an unoptimised build. Q-01 has no measurement. Browser
compatibility (P2) is untested.
