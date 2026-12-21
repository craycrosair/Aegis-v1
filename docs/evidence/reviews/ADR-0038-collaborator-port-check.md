# ADR-0038 check of the fourth amendment: port-aware poll address

Target: `96b9d3504678a1a064d39d78d3d093bf7f2d8c3e` on `claude/project-thread-48re2n`
(built on `4e35ee3` of `claude/project-thread-765j5h`). Checked 2026-12-21,
read-only, by the reviewer session that wrote the earlier ADR-0038 reviews in
this folder and did not write C4 or this change.

**Verdict: PASS. The fourth amendment may ship.** No combination of port
form, default port, scheme, IPv6 form or DNS answer lets a poll reach a host
and port that the scope covers. The cases that do reach a target on the poll
port (below) existed under the earlier rule too, and in each of them the
target receives one `/challenge` request with a random nonce and nothing else.
No new finding is Medium or higher.

## What changed

Rule 3 used to refuse a poll address whose host any include rule named, on any
port. It now refuses one when an include rule covers that host **on that port**
(a rule without a port covers every port; scheme and path limits are ignored),
both for the written host (`Scope::names_host_on_port`) and for every dialled
address (`Scope::included_addresses_on_port`, inside `ServiceCall::refuse`).
The poll address is also accepted as `host:port`, `[::1]:port`, `http://…` or
`https://…`, and stored as one canonical URL; `aegis-oob --poll-addr` takes the
same forms.

The amendment rests on one premise: since the second amendment the secret
never crosses the connection, so a program that is not `aegis-oob` gets one
nonce request and nothing usable. That premise is now tested. Removing the
client's proof check fails
`a_wrong_server_proof_or_a_wrongly_signed_page_is_refused`, added in `280db19`
after my last check.

## How it was checked

- Read the diff of `96b9d35` in `aegis-scope/src/{lib,rules}.rs`,
  `aegis-core/src/oob.rs`, `aegis-oob/src/{config,main}.rs`, the tests and the
  ADR, ADR-0037 and KNOWN_GAPS text.
- `cargo test --workspace --exclude aegis-desktop` at `96b9d35`: 546 passed, 0
  failed, 5 ignored, across 62 test binaries. The UI tests and `aegis-desktop`
  were not run in this workspace.
- Probes against the engine (scratch tests, not committed; results below).
- Five mutations (table below).

## Probes

Scope `127.0.0.1` on port 8000 (the owner's lab):

| Poll address written | Result |
|---|---|
| `http://127.0.0.1:8000`, `https://127.0.0.1:8000` | Refused (out of scope) |
| `127.0.0.1:08000`, `http://127.0.0.1:8000.` | Refused (not a valid address) |
| `http://0177.0.0.1:8000`, `http://2130706433:8000` | Refused (ambiguous IPv4 forms) |
| `http://[::ffff:127.0.0.1]:8000` | Refused (IPv4-mapped literal) |
| `localhost:8000` | Saved, then refused at the dial: `localhost` resolves to 127.0.0.1, which the rule covers on 8000 |
| `127.0.0.2:8000`, `[::1]:8000`, `http://[0:0:0:0:0:0:0:1]:8000` | Saved and polled (see P-1) |

Default ports (scope `127.0.0.1` on 80 and `::1` on 443):

| Poll address written | Result |
|---|---|
| `http://127.0.0.1` (port 80 by default) | Refused |
| `https://127.0.0.1:80` (scheme and port disagree) | Refused: the port decides, not the scheme |
| `http://[::1]:443`, `https://[::1]` (443 by default) | Refused |
| `http://[::1]` (port 80), `https://127.0.0.1` (port 443) | Allowed: those ports are not covered for those addresses |

The written check and the dialled check use the same parser
(`Destination::parse`) and so the same default ports, and the port that
`refuse_for` checks is taken from the URL actually sent (`poll_get`).

DNS (scope `127.0.0.0/8` on the poll port):

- `callback.test:<port>`, resolving to 127.0.0.1, is saved (a name cannot be
  judged before it resolves), and the poll is refused at the dial with **no
  connection made**. On another port the same name is allowed.
- Rebinding between check and connect is not possible: the refusal runs inside
  `service_call` on the exact addresses that `dial::connect_service` connects
  to, as before.

## Mutations

| Change made to the source | Caught by |
|---|---|
| `port_matches` always false (no rule covers any port) | `a_poll_host_covered_on_its_port_is_refused_whatever_scheme_or_path`, `a_poll_name_resolving_into_an_in_scope_range_is_refused_before_it_is_dialled`, `poll_checks_are_port_aware_and_agree_across_address_forms`, `prop_poll_check_covers_everything_the_scope_admits` |
| `port_matches` always true (back to the port-blind rule) | `a_lab_on_loopback_and_aegis_oob_on_another_loopback_port_work_together` |
| `refuse_for` given no addresses | `a_poll_name_resolving_into_an_in_scope_range_is_refused_before_it_is_dialled` |
| Client proof check removed | `a_wrong_server_proof_or_a_wrongly_signed_page_is_refused` |

The property test has the right direction: whatever `Scope::admit` would send
to on a host, port, scheme and path, the poll check names. So the poll can
never go somewhere the scope sends traffic.

## Residuals (Low, none new)

- **P-1: other loopback addresses on a covered port.** Rules match addresses,
  not listening sockets. With `127.0.0.1:8000` in scope, `127.0.0.2:8000` and
  `[::1]:8000` are allowed, and a lab that listens on all loopback addresses
  (or on `0.0.0.0` / `[::]`) receives the poll there. A lab named only by name
  (scope `juice.test:8000`, poll `127.0.0.1:8000`) is the same case, as review
  RR-2 found; a scratch test showed the poll reaching such a program. The
  port-blind rule had the same gap. In every case the program receives one
  `GET /challenge?client=<nonce>` and nothing else: it cannot answer the proof,
  so no authenticated request, page or secret reaches it. A cheap tightening
  is possible: when the poll address is on loopback, treat every loopback
  address and `localhost` as one host for the port check, so any loopback or
  `localhost` include rule on the poll's port refuses it. Not required for
  release.
- **P-2: a name that the dial will refuse is saved.** `localhost:8000` with
  `127.0.0.1:8000` in scope saves, then every poll is refused. That is safe,
  but the operator learns it only at the first poll. Resolving the name once at
  save time and showing the same refusal would be clearer.
- **The relay note (C-3) still applies, and no more widely.** A program on the
  poll port that can also reach the real poll port could forward the handshake
  and read pages, still without the secret and without being able to change a
  page. The port-aware rule does not let a poll reach a covered port, so this
  amendment does not widen it.

## Does the amendment weaken ADR-0038?

Not in what it promises today. The old rule kept the poll off every port of a
named host. That mattered while the secret was sent in a header, and it
stopped mattering once the second amendment replaced the header with
challenge-response. What the reviews asked for, "the secret never reaches a
target", still holds. No authenticated exchange reaches a target either: a
target gets at most a nonce request, and anything it answers fails the proof.
The scope admits traffic to a covered port of a host, and the poll check names
that port, as the property test shows. The rest of the first amendment stands:
loopback only, checked on dialled addresses, and excludes do not make a host
safe. Rule 4 (the payload domain) stays port-blind, which is right, because
payload hosts are reached by targets on any port.

## Release decision

C4, with this amendment, may ship. P-1 and P-2 can be recorded in
`docs/security/KNOWN_GAPS.md` beside the relay note, or P-1 tightened as
described.

## Addendum, 2026-12-21: the fixes for P-1 and P-2 (`2538ede`)

Checked `2538ede` on `claude/project-thread-48re2n`. The fixes are correct,
tested, and loosen nothing. Every new check is added with a logical OR, so a
poll that was refused before is still refused.

- **P-1 fixed.** An include rule naming any loopback address or range, IPv4,
  `::1` or IPv4-mapped, or `localhost` or a name below it, now refuses a poll on
  its port, whichever loopback form the poll uses
  (`Scope::names_loopback_on_port`). This applies at save time and at dial time.
  The earlier probes now give these results with `127.0.0.1:8000` in scope:
  - `127.0.0.2:8000`, `[::1]:8000`, `localhost:8000` and
    `[0:0:0:0:0:0:0:1]:8000` are refused.
  - With `127.0.0.1:80` in scope, `http://[::1]` (port 80) is refused too.
  - Other ports still work.
- **P-2 fixed.** Save now resolves the poll name through
  `Egress::service_check`, which runs the same endpoint checks and the same
  refusal hook as a poll without connecting. A name that resolves into a
  covered range is refused at Save. Each poll still checks the addresses it
  dials.
- **Mutations caught.** Removing the loopback rule fails
  `every_loopback_address_and_localhost_count_as_one_host_on_a_covered_port`
  and the live lab test. Removing the Save check fails two live tests.
- **Workspace tests:** 553 passed, 0 failed (excluding `aegis-desktop`).
- **One narrow case remains.** A lab named in scope only by an ordinary name
  (`juice.test:8000`, mapped to 127.0.0.1 by `/etc/hosts`) does not stop a
  poll written as `127.0.0.1:8000`, because scope names are not resolved. As
  before, such a program receives one nonce request and nothing usable, so this
  stays an Info note for KNOWN_GAPS.

The verdict stands: PASS.

## Project-level polling (`b1df85c` on `claude/project-thread-48re2n`)

Reviewed 21 Dec 2026, read-only, against ADR-0038 rule 5 and the port-aware poll check
reviewed above. **Releasable.**

- `useCollaboratorPoller` runs once, in the app shell, for the open project; the
  Collaborator tab and the Scanner use it and no longer call `oob_poll` themselves.
  Each tick first reads the project's settings (local) and calls `oob_poll` only when the
  client is on. Every 10 s; after failures 20 s, 40 s and so on up to 5 minutes; back to
  10 s after a poll that works. A tick never starts a poll while one waits.
- Rule 5 holds. Closing or switching the project ends the effect (`stopped`, timer
  cleared), so nothing more is asked for it. Turning the client off or editing its settings
  bumps a generation: a late answer is not shown and the next tick reads the new settings.
  The window can drop an answer but cannot recall a request already sent, and it does not
  need to: the engine runs `oob_ready` again before **each** page (`oob.rs`, up to ten
  pages a poll), so the client being off, the project closed, a poll address now in scope
  or a changed payload domain stops the poll at the next page. The port-aware loopback
  check and the scope check are untouched by this commit.
- Nothing new reaches the network: same command, same egress path
  (`Egress::service_call`), same 5 s deadline, a loopback poll address only. The rate is
  one request every 10 s to the operator's own machine at most.
- A poll that adds callbacks bumps `findingsSeq`, and the Scanner then reads its findings
  again; the status bar shows the last good poll or the failure with the next try's time.
- Tests run here: `collaboratorPoller.test.tsx`, `CollaboratorView.test.tsx`,
  `ScannerView.test.tsx` and `Projects.test.tsx`, 91 tests, all pass.

Info: each poll reads the callback secret from the keyring. On a desktop whose keyring is
locked this could ask to unlock it on each try; the back-off spaces those out to one every
5 minutes. Worth a line in the owner's test notes, not a fix.
