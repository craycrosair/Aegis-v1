# ADR-0039: Extension runtime (sandboxed, permissioned)

Status: **Accepted** (15 December 2026). The owner asked for ADR-0039 to be resolved "using
technical evidence" when the Burp replacement research became the baseline; the research
recommends the same model. The decision, its evidence and the constraints that bind the
build are in **Decision (15 December 2026)** at the end. Points 1–5 below are kept as the
design that was approved.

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

## Decision (15 December 2026)

Points 1–5 are accepted, with these technical choices.

### Evidence

1. **Isolation without ambient authority.** A Wasm component can call only the functions the
   host links into its world. If the host links no WASI interfaces at all, the component has
   no file, socket, clock, random or environment access to restrict; denial is structural,
   not a policy check that could be missed. A native `.so` or a JVM (Montoya) runs with the
   full rights of the Aegis process, which the boundary guard and the socket-ban lints cannot
   see.
2. **Resource bounds exist in the runtime.** Wasmtime offers fuel metering
   (`Config::consume_fuel`), epoch interruption (`Config::epoch_interruption`) and a
   per-store `ResourceLimiter` for linear memory and tables, so a hostile extension can be
   stopped deterministically (research R-12: "cannot hang the engine").
3. **Licence fits.** Wasmtime is `Apache-2.0 WITH LLVM-exception`, already on the allow list
   in `deny.toml`.
4. **Competitors.** Caido runs JavaScript plugins in QuickJS; the research recommends Wasm
   for language choice and a stronger sandbox. Burp's Montoya extensions are not a model to
   copy (they hold full process rights), and binary compatibility with them is out of 1.0.

### Constraints the build keeps

1. **Runtime:** `wasmtime` with the component model; the host links **no WASI** in v1. The
   only imports are the Aegis WIT world in a new crate `aegis-ext` (host) with its own entry in
   `scripts/check-boundaries.py`. `aegis-ext` gets no socket, process or filesystem exception.
2. **Host API v1 (WIT `aegis:extension@1.0.0`):** passive check over an offered exchange
   (read-only request and response bytes, host, path), raise a finding, propose a request
   rewrite for match-and-replace, and a small key-value state (≤ 64 KiB) stored in the
   project database. **No send in v1.** When send is added it is one host call that enters
   `aegis-net::Egress::send` with the project's policy as origin `Extension`, so scope and
   lease apply as to every other tool.
3. **Grants:** every capability is granted per extension by the user in the window and
   shown on the extension's row; install grants nothing. A call the extension was not granted
   traps.
4. **Bounds:** fuel per call, an epoch deadline of 1 s per call, linear memory capped at
   64 MiB and the component size capped at 16 MiB; a trap disables the extension for the
   project until the user re-enables it.
5. **Packages:** a local `.wasm` file the user picks, stored with its SHA-256 and shown
   before it is enabled; no store, no update, no network fetch. Signing (research D1) is
   a later decision with the store.
6. **Off by default** and kept out of release notes as a feature until the trust boundary has
   had the independent review (research E3) recorded in `docs/evidence/`.
