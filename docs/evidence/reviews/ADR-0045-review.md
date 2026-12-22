# ADR-0045 review: sending without asking, and approving cards together

Independent review, 23 December 2026, of `docs/adr/0045-sending-without-asking.md` at
`91d5d03` (branch `claude/project-thread-k7ai1l`). The claims the record makes about today's
code were checked against that commit, whose code is 0.12.1 (`970f815`).

**Verdict: accept with changes.** Build Part A first, with changes R-3 and R-8. Part B only
after Part A's measurement, with changes R-1, R-2 and R-4 to R-7, and only once the owner has
accepted the change to ADR-0006, ADR-0027 and the threat model. Nothing found makes the idea
unsound. The record assumes a fully steered model and keeps every decision in the engine, on
the bytes that are sent. Two gaps, upstream proxies and crawled addresses, are the ones to
close before Part B.

## Claims about today's code, checked

| Claim | Found at `91d5d03` |
|---|---|
| A proposal becomes the exact bytes before its card, and those bytes are sent | `ai.rs` builds `as_sent` (with references filled in for the send, and shown as references on the card); `send_tab(.., variables: false)` sends the tab as it stands |
| Aelo's sends get no cookies, session rules, variables or match-and-replace | True: with `variables` false, `send_tab` calls `repeater::send_as` directly, not `send_with_session`, and expands no environment |
| Aelo's sends do not follow redirects | True: `follow_on_their_own` runs only for the operator's send |
| `send_tab` makes its own cancellation token | True (`CancellationToken::new()` inside it) |
| Scope at connecting, with addresses checked | True: `Egress::open_now` admits, resolves once under the lease, decides on the answer and connects to the checked address, so DNS cannot change between the check and the connection |
| Tool rows are told apart | Only by the `tool` column: Intruder, scanner, Sequencer and crawler rows are stored with source `repeater` (`ExchangeSource::columns`) |
| **Not in the record:** upstream proxies | Aelo's sends go through `egress.open`, which takes the project's upstream routes (`policy.routes()` → `upstream::routes`). ADR-0044 decision 6 routes Repeater traffic, and Aelo's target sends are Repeater sends |

## Findings

**R-1, Medium: upstream proxies are not covered.** After the engine has judged a request,
the project's upstream rules still decide how it travels. An upstream can add what the check
was meant to keep out:

- An authenticating gateway or a second intercepting proxy can add a sign-in or a header.
- A SOCKS or VPN upstream into a client network puts the request "inside" that network. The
  address Aegis resolved and called public may then be reached from a trusted position: the
  trust-by-network-position case of the residual risks, now hidden.

The bar, the cards and the History row would all say "no sign-in". Change: in the first
version, decision 11 asks whenever a route picks an upstream for the destination, and the
upstream rules count among the "network settings" whose change ends the mode (decision 9).
Add both to the tests.

**R-2, Medium: crawled addresses let a page choose what is known (open question 5).** The
crawler follows every `href`, `src` and `action` on every page it reads
(`aegis-proxy/src/crawl.rs`, `LINK_ATTRS`), form targets included, with no person looking at
any address. That is the source decision 12 already refuses: "an address that only stands in
a page". It differs from the browser case:

- With a browser, a page's links become rows only when the operator browses.
- A crawl, "Scan this host" included, turns every link of a hostile in-scope page into a known
  address in one run.

This widens the choice channel the residual risks measure. It also brings in form targets and
pages the operator never saw. A crawl that runs under session rules (`SessionTool::Crawler`) may
already have sent them signed in. Change: crawler rows do not count in the first version. If
the measurement shows they matter, count only crawled addresses that the operator later opened
in the browser or in Repeater.

**R-3, Medium: the review sheet ticks new addresses by itself.** Decision 3 starts a plain read
ticked "if it is a plain read", even when its address is new. A new address with a query is the
way the record itself names for carrying data out: a steered model picks a hostile in-scope
host and writes data into `?d=...`. "Approve all 4" then sends it with one click, and that is
the approval fatigue M6 was written against. Change: a request starts ticked only if it passes
the whole check of decision 11, known address included. Everything else starts unticked and is
ticked one at a time. That costs a click for a new address and keeps Part A useful for what Part B
would send anyway.

**R-4, Low: the word lists read names, not values.** `GET /api?action=delete&id=4`,
`?do=logout` and `?op=remove` pass, because only path segments and parameter names are
compared. Change:

- Compare parameter values the same way.
- Add to the change list: `cancel`, `destroy`, `drop`, `purge`, `revoke`, `archive`, `send`,
  `submit`, `checkout`, `order`, `buy`, `transfer`, `vote`, `like`, `follow`, `toggle`, `run`,
  `exec`, `trigger`, `publish`, `restore`, `rotate`.

It stays a subtraction from an allowlist, as the record says.

**R-5, Low: loopback reached through a name.** Decision 11 allows loopback and asks for other
private addresses. A public name in scope with "private allowed" can be pointed at 127.0.0.1 by
whoever runs its DNS. A known path is then repeated against a service on the tester's own
machine. Change: allow loopback only when the destination is itself a loopback address or
`localhost`. A name that resolves to loopback asks.

**R-6, Low: queued proposals at an ending other than Stop.** Decision 17 says what Stop does
with the queue. Decisions 9 and 16 do not say what happens to proposals queued when a limit,
the time or another ending is reached. Change: they become ordinary waiting cards, never sent
and never dropped without a word. Only Stop clears them, with "Stopped. Nothing was sent".
Say too that Part A's batch sends do not count against the mode, and that they and the mode's
sends go one at a time through the same queue.

**R-7, Low: HTTP/2.** A proposal may ask for HTTP/2. The check reads the HTTP/1.1 text, but
what goes out is the header list `as_sent` makes for HTTP/2: lower-cased, some headers left
out, `Host` becoming `:authority`. The record's "the bytes checked are the bytes sent" does not
hold there. Change: the mode sends HTTP/1.1 only in the first version. HTTP/2 asks.

**R-8, Low: what the sheet renders.** Decision 2 says the sheet shows the whole request as it
goes out. Make it explicit:

- The sheet renders the bytes and digest of the engine's snapshot, fetched by sheet id, not the
  window's copy of each card.
- The host shows in ASCII (punycode) beside its display form.
- The sheet opens with the focus on Close, so a held Enter does nothing even after the
  one-second delay.

**R-9, Info: capability addresses.** A share or invite link with a token under 16 characters, or
of 12 digits or fewer, passes the secret check. Repeating it acts with whatever right the link
carries. Name it under "Residual risk" and in the dialog's sentence.

**R-10, Info: tool rows.** Decision 12 must read the `tool` column, because the scanner's,
Intruder's, Sequencer's and the crawler's rows all have source `repeater`. Add a test with one
row of each.

**R-11, Info: repeats.** "At most twice since the mode was turned on" starts again each time
the mode is turned on. That is an operator act, but say so in the record.

## The coordinator's questions

- **Getting an address onto the list.**
  - **Import and archive:** they don't count. The highest-number rule handles an archive's rows,
    and fails closed if ids start again.
  - **Model:** it can add an address only through an approved card. That is by design, and R-3
    keeps the sheet from making it one click.
  - **Hostile page:** it can add an address through the operator's browser, as the record says.
  - **Crawl:** a page can add an address through a crawl (R-2).
  - **Other local programs:** any program that talks to the proxy port can add rows, as the
    browser does. That is the same-user limit of the threat model. On a shared machine it is any
    local user. Name it.
- **A harmful GET repeated.** Yes, at most twice, as the record says. R-4 narrows it.
- **Sign-in or change after the check.**
  - Cookies, session rules, variables and match-and-replace: none applies to Aelo's sends
    (checked).
  - Upstream proxies: they do apply (R-1).
- **Redirects, DNS and per-hop scope.**
  - Redirects: not followed (checked). Each next request is a new proposal.
  - DNS: one resolution, checked and connected to under the lease (checked).
  - Scope: admitted when waiting and again when connecting.
  - The one gap is loopback reached through a name (R-5).
- **Stop, limits, restart and the queue.**
  - Stop, the count taken first, the boot-time clock, memory only and endings that never come
    back are sound.
  - Stop needs the change to `send_tab` that the record lists.
  - The gap is the queue at other endings (R-6).
- **The review sheet.**
  - The frozen snapshot, the digest bound to each card, the one lock, one use and no late cards
    hold.
  - The changes are R-3 and R-8.
- **The engineering standard.** It meets the standard, with gate 2 left to the owner, as the
  record says. Add a row for gate 5 (model output is a hypothesis): decision 11 is that
  independent check.

## Open questions

| # | View |
|---|---|
| 1 | Agree: only the owner can accept the change to ADR-0006, ADR-0027, M1, M6 and §6 item 5. Put the residual risks and R-1 to R-3 to them in plain words |
| 2 | Keep it narrow. Do not widen to numbers in known parameters: a number the model chooses carries far more data than a choice among known addresses. Widen only after Part A's measurement |
| 3 | Yes, Part A first, with R-3 and R-8 |
| 4 | Keep it, with R-5. A lab on 192.168.x.x asking every time is the right cost for now |
| 5 | No, leave crawled addresses out (R-2) |
| 6 | A reasonable start. Also keep two per address per mode, and consider a cap per host |
| 7 | Keep it |
| 8 | End on lock where the desktop reports it. Not on focus. Sleep is already covered by the boot-time clock |

## Tests to add to the record's table

- **R-1:** an upstream rule for the destination means it asks. Adding, changing or removing an
  upstream rule ends the mode.
- **R-2:** a crawled row does not make an address known.
- **R-3:** a new address starts unticked on the sheet.
- **R-4:** a change word in a parameter value means it asks.
- **R-5:** a name resolving to 127.0.0.1 asks, while `127.0.0.1` itself may go.
- **R-6:** at a limit, the queued proposals become waiting cards.
- **R-7:** an HTTP/2 proposal asks.
- **R-10:** one row each of scanner, Intruder, Sequencer and crawler does not count.

## Second look: revision `62235cd`

Checked on 23 December 2026 against the code at `62235cd`.

**R-1 to R-11 are all in as meant.**

| Finding | Where it went |
|---|---|
| R-1 | The route row of the check; decision 11 (any upstream change ends the mode); decision 16 (the route is picked again at connecting, and only "direct" goes) |
| R-2 | Decision 2: crawled rows do not count; one the operator later opens counts by that row |
| R-3 | Decision 5: only what passes the whole check starts ticked |
| R-4 | Values are compared too, and the change list is longer. `?order=asc` asking is named as the cost |
| R-5 | The address row and decision 16: loopback only as a loopback address or `localhost` |
| R-6 | Decision 12: queued requests become waiting cards; only Stop clears them |
| R-7 | The version row: HTTP/1.1 only |
| R-8 | Decisions 4 and 6: drawn from the engine's snapshot, punycode beside the host, focus on Close |
| R-9 | Residual risk, and the dialog's sentence (decision 9) |
| R-10 | Decision 2 reads the `tool` column and refuses any value in it, also an unknown one; tested |
| R-11 | Decision 18 |

**The two additions hold.**

- *The route on the sheet.* It sits in the snapshot as (card, digest, route), and the sheet draws
  it. A changed route makes the whole approval fail (decision 7), and a batch stops before a
  request that would take another route (decision 8). Today's single card shows no route. The
  record names that as a finding of its own, which the trust thread is fixing.
- *Sources that do not count.* Checked in the code:
  - session macro steps are recorded as `Origin::Repeater` (`session.rs`);
  - WebSocket replays are recorded as `Origin::Repeater` (`ws_replay.rs`);
  - nothing but a note tells them from the operator's own Repeater sends.

  A new mark, written when the row is sent, is the right fix. An older Repeater row without it
  does not count, which fails closed. Leaving out rows carried by an upstream closes the
  last way to seed the list through a route.

**The record's claims are checked:**

- M6 does say "max 3 pending operations", and `MAX_PENDING_ACTIONS` is 10.
- ADR-0027 was accepted by the owner on 14 December.

**The owner's section is honest, but it leaves out three risks** (Low). Its "what can go wrong"
for Part B names GETs that change something and the small data channel. It leaves out three
risks that the residual-risk section carries, which the owner would not find without reading
on:

- a share or invite link already visited acts with its own right when repeated;
- a VPN or gateway outside Aegis can give a request rights that Aegis cannot see;
- answers reach the AI before the operator sees them.

Each is one line in plain words. Also, "for a few minutes" should say "for up to 30 minutes",
the most the dialog allows.

**Info.** One example uses `http://127.0.0.1:8080`, which is Aegis's own proxy port. The proxy
closes a request there unanswered, so it could never be a known address. Another port would
make the example read true.

**Verdict on the revision:**

- **Part A: accept as written.** It keeps every approval bound to requests the operator sees
  whole, and pre-ticks only what the check passes. Changing ADR-0027's note and M6 is still the
  owner's to accept, as the record says.
- **Part B: accept with one change.** Add the three risks above to the owner's section. The design
  is otherwise sound as written. It still needs Part A's measurement and the owner's own yes
  before anything is built, as the record says.

## Third look: `2d89775`

**Merge it.** Part B's owner section now names everything the residual-risk section carries,
in plain words:

- links that act again;
- private links acting with their own rights;
- a VPN or gateway outside Aegis;
- answers reaching the AI first;
- the small data channel.

It says "up to 30 minutes". The example port is now 3000, and the notes on M6 and the card route
match what `07790ee` did. Nothing in the section promises more than the decisions hold.
