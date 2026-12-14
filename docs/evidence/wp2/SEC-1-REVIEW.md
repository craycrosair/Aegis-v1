# SEC-1 differential review

Baseline `a3d2af2`; the change is the SEC-1 remediation on top of it. Made by
Claude, the author of the change, so it is **not** the independent review: that
is the two `agy` reviews in [SEC-1.md](../../security/SEC-1.md#review).

Method: the `differential-review`, `aegis-egress-review`, `aegis-rust-review`,
`aegis-ipc-mcp-review` and `property-based-testing` skills. No property library
was added; the lease model is checked by enumerating every order of operations.

## Risk and reach

| Changed | Risk | Callers in production code |
|---|---|---|
| `Egress::run`, `dial::connect`, `tls::handshake` | high: makes connections | none outside `aegis-net`; nothing constructs `Egress` |
| `Inner::changing` and the four permission writes | high: decides permission | desktop commands, through `Aegis` |
| `ProjectPolicy::current` | high | only through `Aegis::policy`, which nothing calls |
| `Store` directory lock | medium | application start |

## Removed code

Every removed production line came from `83b875e` (WP-2). Each was moved, not
dropped:

| Removed | Now |
|---|---|
| plain `TcpStream` connect and handshake | the same calls under the lease |
| rate wait and slot wait | the same, raced against revocation |
| resolver call | `Egress::resolve`, started under the lease |
| hop record, log line, redirect rules, body collection | inside `while_leased`, unchanged in order |
| permission writes and the rule-count check | inside `changing` |
| policy reads | inside `read_under_lease` |

## Egress checklist

| Item | Result |
|---|---|
| One path to the network | unchanged; boundary check and netns tests |
| Checked address equals connected address | unchanged; peer check kept |
| Matched name is the sent name and TLS name | unchanged |
| Scope read again after waits | yes, and a change now ends the wait |
| Redirects decided afresh | yes, each with its own lease |
| Fail closed | unleased or stale scope sends nothing |
| Listeners, TLS settings, limits | unchanged |

## Rust, IPC and MCP

- No `std` guard is held across `.await`; `Lease::run` takes a closure.
- Dropping a request at any `.await` leaves no waiter registered.
- Policy reads still block an async worker (open since WP-2).
- No dependency added.
- No change to `aegis-mcp`, `aegis-ipc`, the desktop shell, the frontend, Tauri
  capabilities or CI. The only agent tool is `aegis_status`.

## Coverage limits

- Concurrency is tested by controlled ordering, enumeration and repetition, not
  by a model checker over the memory model.
- The last round of fixes had no further independent review.
