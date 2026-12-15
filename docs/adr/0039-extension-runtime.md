# ADR-0039: Extension runtime (sandboxed, permissioned)

Status: **Proposed** — awaiting the owner's decision. This ADR scopes the work so it can be
approved and built on its merits, rather than rushed. No runtime is built yet. It is written
instead of a half-finished spike branch: an extension runtime is a trust boundary (it runs
code the user did not write), and the shape of that boundary is a decision to make before
code, not after.

## Context

Burp Suite Pro loads extensions through the Montoya API and a BApp store; they read and
rewrite traffic, add scanner checks, and add UI. It is one of the features that most separates
Pro from the free tools. Aegis has none, and the master plan's D6 anticipated a sandboxed,
permissioned runtime (a Wasmtime Phase-0 spike) rather than a native-plugin model, precisely
because an extension is untrusted code.

The whole of Aegis's security model is built on centralisation and least privilege: only
`aegis-net` opens sockets (ADR-0003), only the proxy listens (ADR-0016), scope gates every
request (S-01/SEC-1), the CA's keys live behind `secret-service` (ADR-0012-era), and the
boundary guard enforces which crate may touch what. An extension runtime cuts across all of
it: an extension that can see traffic sees secrets and scoped target data; one that can send
traffic is a new egress path; one that can touch the filesystem or the project store is a new
way to exfiltrate or corrupt. So the runtime is not a feature that sits beside the security
model — it is a new hole in it unless its boundary is designed first.

## Decision to be made

The approach proposed for the owner's approval:

1. **WebAssembly components under Wasmtime, not native plug-ins.** An extension is a
   `.wasm` component with no ambient authority: no sockets, no filesystem, no clock beyond
   what the host grants. This is the only model that lets Aegis *deny by default* and hand an
   extension exactly the capabilities the user allowed, which a native `.so`/Montoya-style
   model cannot.

2. **A narrow, versioned host API (WIT interface).** The extension sees typed host functions,
   not Aegis internals: read a request/response it is offered, propose a rewrite, raise a
   finding, register a passive check. Sending traffic, if ever allowed, goes **through
   `aegis-net`** and the scope gate like everything else — an extension never gets a socket.
   The interface is a crate of its own with its own boundary-guard entry.

3. **A per-extension permission grant, surfaced to the user.** Each capability (see traffic
   for in-scope hosts, propose rewrites, add findings, persist a little state) is granted by
   the user per extension and shown, mirroring D6 and the AI-approval model (D10/D11). No
   capability is implied by install.

4. **Resource bounds.** Wasmtime fuel/epoch limits and a memory cap, so an extension cannot
   hang or exhaust the host; a misbehaving extension is terminated, not trusted to yield.

5. **No store, no auto-update, no remote fetch in v1.** The user points Aegis at a local
   `.wasm` file. A catalogue or BApp-style store is a later, separate decision (it adds a
   supply-chain trust question of its own).

## Why this waits on the owner

This introduces the first path by which code Aegis did not write runs inside the product. Even
fully sandboxed, the capability design (what an extension may see and do, and how egress stays
behind the scope gate) is a security-model decision at the same bar as SEC-1 and ADR-0038 —
and the project gate is to stop for "major architecture decisions … [and] security-testing
authorization." Building it unattended, without that sign-off and without a second reviewer of
the trust boundary, would be the wrong order. The honest state for the morning is: the design
is scoped here and ready to approve; no extension runtime, and no partial one, is in the tree
or the release.

## Consequences

Approving this is approving a multi-week work package (the WIT interface, the Wasmtime host,
the permission UI and store, and a reviewed set of example extensions), landed behind an
off-by-default switch and kept out of any release until the trust boundary has been
independently reviewed. Until then, Aegis ships with no extension mechanism, which is a
deliberate, documented gap (see `docs/security/KNOWN_GAPS.md`).
