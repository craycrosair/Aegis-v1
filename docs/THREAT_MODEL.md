# Aegis threat model

Method: assets, actors, trust boundaries, then STRIDE-informed threats per
boundary. Review at every phase gate. Built and tested so far: N1 to N4, N8 (the
check; there is no listener yet), N9 (no override exists), M8, D4, C1, C2, and
the WP-1 WebView controls. Everything else is **designed, not built**.

## 1. Assets

| ID | Asset |
|---|---|
| A1 | CA private key (can impersonate any site to a browser that trusts it) |
| A2 | Captured credentials, cookies, tokens |
| A3 | Captured traffic, findings, reports (client-confidential) |
| A4 | The ability to send requests from this machine |
| A5 | Scope, approvals, limits |
| A6 | The host itself |

## 2. Actors

| ID | Actor |
|---|---|
| T1 | Malicious or compromised **target** (controls response bytes, DNS, redirects) |
| T2 | Malicious **web page** in the operator's browser |
| T3 | Other local users and hosts on the network |
| T4 | **AI agent** that is mistaken or steered by injected content |
| T5 | Same-user malicious process |
| T6 | Supply chain (crates, npm, CI actions) |
| T7 | Operator error |

The operator is trusted. Aegis cannot verify that a test is authorised.

## 3. Trust boundaries

B1 network ↔ proxy/engine · B2 engine ↔ WebView · B3 agent ↔ engine ·
B4 engine ↔ disk/keyring · B5 browser and other processes ↔ listeners ·
B6 build ↔ dependencies.

## 4. Threats and controls

| ID | Threat | Actor | Controls | Req |
|---|---|---|---|---|
| **Engine and network** |
| N1 | Redirect leads tool to an out-of-scope or internal host | T1 | no auto-follow; revalidate every hop | SR-01 |
| N2 | DNS rebinding between check and connect | T1 | resolve once, check all addresses, connect to the checked IP | SR-02 |
| N3 | In-scope name resolves to loopback, RFC1918, `169.254.169.254` | T1 | IP classification incl. IPv4-mapped IPv6, NAT64; `allow_private` opt-in | SR-03 |
| N4 | Scope bypass via encoding: trailing dot, IDN homograph, `user@host`, decimal IP, `..` and `%2f` in paths | T1, T4 | one canonicaliser; table and fuzz tests; match the host actually connected to; ambiguous paths count as not matching an include | SR-04 |
| N5 | `Host`, `:authority` or absolute-form target differs from the connect origin (reaches another virtual host) | T4 | agent drafts must agree with the scoped origin; operator mismatches need confirmation and are checked against scope | SR-05 |
| N6 | Parser crash, memory exhaustion, decompression bomb | T1 | size, header, time and ratio limits; fuzzing; no `unsafe` in our crates | SR-06 |
| N7 | Request smuggling confusion inside the proxy desyncs or poisons connections | T1 | strict framing on proxied traffic; no upstream connection reuse across client connections | SR-07 |
| N8 | Proxy used to reach itself or loop | T2, T5 | refuse own listener addresses | SR-08 |
| N9 | TLS verification weakened globally | T7 | no such setting; per-origin certificate-pinned exceptions (not built: a bad certificate cannot be overridden) | SR-09 |
| **WebView** |
| W1 | Captured HTML or header text executes in the UI and calls privileged commands | T1 | text-only rendering; strict CSP; no remote content; minimal Tauri capabilities; no shell/fs/http plugins | SR-10 |
| W2 | Spoofed UI text (bidi, control characters) misleads an approval | T1, T4 | show control and bidi characters escaped; show destination from parsed fields, not from agent text | SR-11 |
| **Agent** |
| M1 | Prompt injection in traffic makes the agent draft harmful requests | T1→T4 | approval in GUI for every send; exact bytes shown | SR-12 |
| M2 | Draft changes after approval | T4 | approval bound to a hash of the content and the upstream route, and to the scope revision; the route is checked again before connecting; single use; expiry | SR-13 |
| M3 | Agent exfiltrates a cookie to another origin via a draft | T4 | placeholders resolve only for their source origin | SR-14 |
| M4 | Agent recovers redacted secrets through search or diff | T4 | redacted index and redacted inputs only | SR-15 |
| M5 | Agent widens its own permissions | T4 | no tool or socket message exists for it | SR-16 |
| M6 | Approval fatigue: many or large requests | T4 | one request to a card; at most 10 cards wait per project, each for 15 minutes; the project's request rate applies to approved sends; no "approve all" | SR-17 |
| M7 | Confidential data sent to the model provider | T7 | per-project access, default off; redaction; audit log | SR-18 |
| M8 | Another local user connects to the agent socket | T3 | runtime dir, 0600, peer UID check | SR-19 |
| **Storage and secrets** |
| D1 | CA key theft | T3, T5 | Secret Service; passphrase-encrypted fallback; unique per install; name and expiry visible; removal guide | SR-20 |
| D2 | Secrets in logs, crash output, exports | T7 | redacting types for secrets; redaction on export by default; log-scan test | SR-21 |
| D3 | Captured data or keys committed to git | T7 | `.gitignore`; secret scanning in CI; synthetic fixtures only | SR-22 |
| D4 | Disk theft or backup exposure of project databases | T3 | 0700/0600; documented reliance on disk encryption; secure delete | SR-23 |
| D5 | Report injection (HTML script; raw HTML or remote images and links in Markdown; JSON consumers; path traversal in names) | T1 | escape by context; no raw HTML or remote resources in reports; serialise JSON with a library; sanitise file names | SR-24 |
| **Listeners and supply chain** |
| L1 | Proxy exposed to the network | T3 | loopback default; non-loopback needs a warning and confirmation | SR-25 |
| L2 | Web page talks to the local proxy as a server | T2 | no control API on the proxy port; reject origin-form requests addressed to it | SR-26 |
| C1 | Malicious or vulnerable dependency | T6 | lockfiles; `cargo deny`, `cargo audit`, `npm audit`; actions pinned by SHA; few dependencies | SR-27 |
| C2 | Development sub-agent reads or alters files outside its task | T4, T6 | bubblewrap jail, repository export only, patch review | SR-28 |

## 5. Verification

Each SR has at least one automated test or a recorded manual check before the
owning WP closes. Fixtures are local servers and intentionally vulnerable
applications bound to loopback or an isolated container network. WP-8 runs a
dedicated security review.

## 6. Accepted residual risks

1. **Same-user processes are inside the trust boundary (T5).** They can read
   databases, query the keyring while it is unlocked, attach to the app (subject
   to `ptrace_scope`) or, on X11, inject input. This includes a Claude Code
   session with shell access: MCP approvals do not constrain its shell.
2. Any local user can use a loopback TCP proxy port while it is running.
3. Redaction misses unfamiliar secret formats.
4. Databases are not encrypted at rest in v1. The protection is file permissions
   (0700/0600) and whatever disk encryption the host has: another user is kept
   out; anything running as the operator, root, or holding the disk or a backup
   can read them. `secure_delete` overwrites freed pages, but cannot reach WAL
   copies, filesystem journals, snapshots or SSD spare blocks.
5. Prompt injection cannot be prevented, only contained by the approval gate.
6. With an upstream proxy (ADR-0044), Aegis still resolves and checks every
   target and asks the upstream for that exact address, so resolution stays
   pinned; the upstream sees target addresses, ports and timing, and can read
   and change plain-HTTP content, a secret that an approval card fills in
   included; the card says so. Target names are looked up from this machine,
   so its resolver and network see them even through a SOCKS jump host.
7. Subdomain include rules are checked against the Public Suffix List compiled
   into the `psl` crate (SEC-2). A suffix added to the list after that build is
   not known until the dependency is updated.
8. Excluding a host name does not stop its address being reached through a rule
   that includes that address or range directly. CIDR excludes apply to both.
9. The audit log is not tamper-evident against same-user processes and is not
   rotated.
10. A trusted CA left installed in a browser stays dangerous after testing; use a
   dedicated browser profile.

## 7. Open gaps, not accepted

These are to be fixed or decided, not lived with. Tracked in
[known gaps](security/KNOWN_GAPS.md).

- **SEC-1:** remediated and independently reviewed (conditional pass, findings
  closed or tracked in [SEC-1.md](security/SEC-1.md)); awaiting the owner's
  acceptance. A change of rules or
  archive state withdraws every earlier authorisation before it is committed;
  no connect, read or write happens under it afterwards. Bytes already handed to
  the kernel and lookups already running are not recalled
  ([detail](security/SEC-1.md)). No feature may send traffic until accepted.
- **SEC-5:** certificate revocation is not checked.

Items 4 and 9 of §6 are tracked there as SEC-4 and SEC-3. Item 7 is the
remaining limit of the SEC-2 fix.
