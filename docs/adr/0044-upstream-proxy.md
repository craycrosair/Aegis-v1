# ADR-0044: Upstream proxy (B4)

Status: **Accepted** (21 December 2026), with decisions 1, 5 and 6 settled as
written below. Independent review before release.

## Context

Pentesters often have to send their traffic through another proxy: a corporate
egress proxy, a jump host's SOCKS port over SSH, a client's VPN gateway, or Burp or
mitmproxy chained behind Aegis. Burp and Caido both offer an upstream proxy with
per-host rules. Aegis has none (BURP_REPLACEMENT_INTEGRATION row 22; work package
B4, "needs an ADR (new dial path)").

What must not change:

- **ADR-0003.** `aegis-net` is the only crate that dials or resolves. Names are
  resolved once; every address is classified (private, loopback, link-local,
  excluded ranges, Aegis's own listeners) before a socket connects to a checked
  address, with SNI set to the name.
- **SEC-1.** Every connect, read and write of scoped traffic happens under the
  project's lease; a scope change stops traffic already running.
- **TLS to targets** is verified end to end against the target's name, with the
  system roots (ADR-0012, ADR-0015).
- **Exact bytes.** The proxy and Repeater write the request as written; nothing
  between Aegis and the target may rewrite it.
- **Secrets** live in the OS keyring, never in a project database, an export, an
  archive or a log.

THREAT_MODEL §6 item 6 already notes the risk: "With an upstream proxy, Aegis
cannot pin DNS resolution."

## Decision

1. **Aegis still resolves and checks the target; the upstream is told the
   checked address.** The target name is resolved by Aegis as today, every
   address is classified and checked against scope, and the upstream is asked to
   connect to that IP literal (`CONNECT 203.0.113.7:443`, SOCKS5 address type
   IPv4/IPv6). SNI and `Host` still carry the name, and TLS is still verified
   against the name. The upstream only relays bytes. This keeps ADR-0003 whole.
   *Cost:* a target that only the upstream's network can resolve (internal DNS
   behind a corporate proxy) does not work in this version; the error says so.
   *Alternative, not proposed for 0.12.0:* let the upstream resolve the name
   ("remote DNS"). That gives up address classification, excluded CIDR ranges
   and the private-address rule for that traffic, and allows DNS rebinding
   through the upstream. If wanted later, it would be a per-rule opt-in, refused
   for rules that allow private addresses, with its own review.

2. **The upstream is its own kind of destination.** It is not a target and is
   never in scope. It is configured by the operator, resolved once and pinned,
   and refused if it is unspecified, link-local, multicast or one of Aegis's own
   listeners (so Aegis can never chain to itself). Loopback and private
   addresses are allowed, since a local SSH SOCKS port or an office proxy is the
   usual case. The connection to it is made by `aegis-net`'s dialer under the
   target's lease, so a scope change still stops it.

3. **Protocols:** HTTP proxy (CONNECT over plain TCP), HTTPS proxy (CONNECT
   inside TLS to the proxy, verified against the system roots and the proxy's
   name), and SOCKS5 (RFC 1928, no authentication or username and password per
   RFC 1929). Not supported: SOCKS4/4a, SOCKS5 UDP or BIND, NTLM, Kerberos,
   PAC files, and proxy settings read from the environment. Written in
   `aegis-net` with no new dependency (both handshakes are small and bounded:
   the CONNECT answer is read up to 8 KiB, 2xx only, no body; SOCKS replies are
   fixed-size).

4. **Every target connection is a tunnel, plain HTTP too.** For `http://`
   targets Aegis also sends CONNECT and writes the exact request bytes through
   the tunnel, rather than handing the upstream an absolute-form request it
   could rewrite, cache or redirect. *Cost:* upstreams that allow CONNECT to port
   443 only (the Squid default) refuse plain-HTTP targets; the error names that.

5. **Credentials** for an upstream are kept in the OS keyring (one entry per
   upstream, per project), never in the database, history, exports or archives,
   and never logged. Sending them in clear text (HTTP proxy `Basic`, SOCKS5
   username and password) to an upstream that is not on loopback is refused
   unless that upstream is marked "accept clear-text credentials" by the
   operator, with the reason shown beside the switch. HTTPS proxies carry them
   inside TLS.

6. **What goes through it:** per-host rules decide, for all traffic to targets:
   the proxy (intercepted, plain HTTP and out-of-scope tunnels alike),
   Repeater, Intruder, the scanner, Crawl, Sequencer, WebSocket replay and
   session macros. Service calls (Aelo's model endpoints, the Collaborator
   poll) do not use it in this version; they keep their own settings.
   *Clarified 23 December 2026:* a request that Aelo or an agent proposed and
   the operator approved is sent as Repeater sends, so it follows the rules
   too. Its card shows the route and the approval is bound to it: if the rules
   would now pick another, the card ends and nothing is sent.

7. **Rules.** Per project, an ordered list, first match wins: a host pattern
   (exact host, `*.example.com`, or any host), an optional port, and an action
   (through upstream *N*, or direct). No match means direct. Rules run after the
   scope decision and can never widen scope. History records which upstream
   carried each exchange.

8. **Errors** are typed (`UpstreamFailure`, each with a stable code) and shown
   as sentences, like `TlsFailure`: the upstream cannot be reached; it asks for
   a user name and password (407, SOCKS method 0xFF with none offered, or
   method 0x02 when none was offered); it accepts neither no password nor a user
   name and password (SOCKS 0xFF after one was offered); the credentials were
   refused; it refused the target (403 or 405 to CONNECT, SOCKS reply 0x02); it
   cannot reach the target (502 to 504, SOCKS 0x03, 0x04, 0x06); the target
   refused the connection (SOCKS 0x05); it does not support the request (SOCKS
   0x07, 0x08); another status or reply code, named in the sentence (SOCKS 0x01
   reads "a general failure"); TLS to the upstream failed; it closed the
   connection early; it answered with something that is not a proxy reply.

9. **Storage.** Migration `project_0017` (0016 is the scanner's) adds `upstream_proxy`
   (name, kind, host, port, the clear-text acknowledgement, at most 10) and
   `upstream_rule` (ordered, at most 100), additive with a down migration.
   Archives (ADR-0041) carry the settings and not the credentials; the importer
   says the credentials have to be entered again. Migration `project_0019` adds
   `upstream_rule.enabled`: a rule that is off is skipped. Rules read from an archive
   arrive off (ADR-0041 rule 6).

## Consequences

- One new dial path inside `aegis-net` (`dial::connect_upstream`, under the
  lease). Routes (`Routes`, `UpstreamRoute`, whose fields are private to
  `aegis-net`) are built only by `Routes::from_settings` from the operator's
  stored settings, and `check-boundaries.py` allows that call only in
  `aegis-net` and the engine's `upstream.rs`; `scripts/test-guards.sh` proves
  the check bites. `aegis-proxy` and the tools gain nothing that dials.
- Target names are still looked up from this machine (decision 1), even when
  traffic goes through a SOCKS jump host: the local resolver and the local
  network see every name, as without an upstream. The settings screen says so.
- Independent review before release (work package E3 covers new egress paths).
- THREAT_MODEL §6 item 6 is replaced: with decision 1, Aegis still pins
  resolution; the remaining risk is that the upstream sees target addresses,
  ports, timing and, for plain HTTP, content.

## Settled

- Decision 1: Aegis resolves and checks scope; the upstream connects to that
  exact address. Resolution by the upstream is not in 0.12.0; a target that
  Aegis cannot resolve fails with a typed error that says so.
- Decision 5: clear-text credentials to an upstream that is not on loopback are
  refused unless the operator ticks the box for that upstream, which shows a
  plain warning. Credentials live in the keyring only, never in exports or
  archives.
- Decision 6: Aelo's model calls and the Collaborator poll keep their own
  settings. The upstream settings screen says so.
