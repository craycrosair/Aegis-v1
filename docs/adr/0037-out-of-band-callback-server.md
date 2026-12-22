# ADR-0037: Out-of-band callback server (Collaborator-style)

Status: **Accepted**: decided in the build of 14 December 2026 under the owner's instruction
to match the Burp Suite Pro feature set and make the product calls ("don't ask me anything I
just want the production working app").

## Context

Burp Suite Pro's Collaborator detects out-of-band findings: a payload makes a target resolve
or visit a unique hostname under a server the tester controls, and the lookup or request
itself is the proof — useful for blind SSRF, blind injection, and asynchronous bugs that
never surface in the immediate response. Aegis needs an equivalent, and the owner asked for a
self-hosted, opt-in one, with nothing deployed on their behalf and no third-party service
contacted.

ADR-0003 makes `aegis-net` the only place that opens outbound connections or resolves names,
and ADR-0016 makes the proxy's listener the only inbound TCP listener in the app process.
A callback server is neither: it is a separate program the operator runs on their own
infrastructure, whose entire job is to bind inbound DNS, HTTP and HTTPS listeners and observe
what arrives. It makes no outbound connection and never resolves a name.

## Decision

1. **A separate crate and binary, `aegis-oob`, with no workspace dependencies.** It is not
   linked into the app. It ships in the package as `/usr/bin/aegis-oob` so an operator can
   copy it to their callback host, but the desktop app never starts it.
2. **Passive by design.** It answers DNS so a name resolves (every A query returns the
   server's own address), replies `200` to HTTP(S) so a client is not left hanging, and does
   nothing else with a request. It holds a bounded in-memory log and writes nothing to disk.
3. **Loopback polling API with a shared secret.** A client reads the log over an
   operator-provided tunnel or private network; the secret gates every read, and an empty
   secret rejects every read so the log is never open by accident. The DNS/HTTP/HTTPS
   listeners are public (that is their purpose); the log is not.
4. **The socket guards are relaxed only inside this crate.** The disallowed-method and
   disallowed-type lints (ADR-0003, ADR-0016) exist to centralise the *app's* networking.
   `aegis-oob` binds its own listeners with a crate-local `allow` and a reference to this
   ADR, exactly as `aegis-proxy/src/listener.rs` does for the proxy listener. It opens no
   outbound socket and resolves no name, so the egress and scope rules are untouched.
5. **The client side is opt-in and off by default.** A project may hold a callback
   configuration (the server's domain, its polling base URL and the secret). When it is set
   and enabled, the active scanner plants `<token>.<domain>` hosts and the engine polls the
   configured server to correlate hits. With no configuration, nothing changes and no
   out-of-band traffic is produced.

## Consequences

Live DNS callbacks need the operator to delegate a domain's authoritative name server to the
host running `aegis-oob` (an `NS` record), and the listeners need the usual privileged ports
(53/80/443), so the server is run with the right privileges on a host the operator controls.
The server's HTTPS certificate is self-signed: a client's callback completes the handshake
without verifying it, which is all the signal needs. None of this touches the app's own
network path.

## Amendment, 20 December 2026

After the ADR-0038 reviews the secret is never sent: the polling API authenticates by
challenge-response (`/challenge`, then `x-aegis-auth` over both nonces and the request
target, HMAC-SHA256, single-use server nonces) and signs every page; the details are in
ADR-0038's second amendment. It answers in pages: `GET /interactions?after=<id>&limit=<n>` returns
`{instance, oldest, more, interactions}`, where `instance` is random for each start of the
server, `oldest` is the lowest id still held, and a page holds at most 192 KiB of
callbacks measured as the JSON it sends, each detail cut at 16 KiB. A client of the earlier, unpaged API is told to update.

On 21 December 2026 (0.12.0, F-05) `--poll-addr` takes `host:port`, `[::1]:port`,
`localhost:port` or `http://host:port`, the same forms Aegis's Collaborator screen takes, and
the server prints the poll address to paste into Aegis each time it starts.

On 22 December 2026 (0.12.1, owner test of 0.12.0) `--bind <IP>` keeps the DNS, HTTP and HTTPS
listeners to one address, IPv4 or IPv6. The default stays every IPv4 address: a target's callback
arrives at whichever address the domain points to, and behind NAT or in a container that is not an
address of the machine itself. On a machine with a private network as well, `--bind` with the
public address keeps the callback ports off the private one. The polling API is apart from this and
stays on loopback by default (`--poll-addr`).
