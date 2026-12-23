# ADR-0045: Aelo may repeat low-risk reads without asking, and cards can be approved together

Status: **Proposed** (23 December 2026). Nothing here is built. Revised the same day after the
independent review (`ADR-0045-review.md`, verdict "accept with changes"): R-1 to R-11 are taken
in, and "Settled in review" lists them. What is left is the owner's own decision, which can be
different for each part.

## For the owner, in plain words

**The rule you have now.** Aelo never sends anything until you press Approve on that one
request. You accepted that rule on 14 December, and Aegis was built around it. It is also what
protects you when a web page tricks the AI.

There are two separate changes here. **You can accept the first and refuse the second.**

**Part A, the review sheet: one click for several requests.**

- *What changes:* today each request needs its own click. With the sheet you see all waiting
  requests in full on one screen, tick the ones you want, and press one button.
- *What stays:* nothing is sent that was not on the screen when you pressed. A request that
  arrives later cannot join. Only plain repeats of addresses already sent before are ticked for
  you. New addresses, sign-ins, changes and anything with a secret wait for your own tick.
- *What can go wrong:* a list is easier to skim than a single card, so you could approve a
  request without reading it.
- *What you accept:* one click may approve several requests that you were shown.

**Part B, the mode: Aelo repeats plain reads without asking.**

- *What changes:* for one project and up to 30 minutes, if you turn it on, Aelo may send a
  request that you did not see first.
- *What stays:* it is off until you turn it on in the window, and off again after every restart. It
  only repeats addresses this computer has already sent, with no sign-in and no secret. It has a
  limit, a bar you can always see, and Stop. Everything else still asks.
- *What can go wrong:*
  - Aegis cannot know what a link does at the server. If a link you already visited deletes,
    votes or sends mail without a sign-in, Aelo can set it off up to twice more.
  - A share or invite link carries its own rights. If you already visited one and Aelo repeats it,
    it acts with those rights again.
  - A VPN or a company gateway outside Aegis can give a request rights that Aegis cannot see.
  - Answers reach the AI before you see them.
  - A hostile site can learn a very small amount from which known page Aelo repeats.
- *What you accept:* for that time, Aegis's fixed rules decide for these requests in
  your place.

**Recommendation:** accept Part A. Decide about Part B later, when Part A has shown on your own
projects how often it would have helped.

## Context

The owner's 0.12.0 test asks for two things (improvement 3 of the report): an opt-in mode,
per project, in which Aelo sends low-risk in-scope requests without a click each time, with
limits and a Stop button, and an "Approve all" for a batch of waiting cards.

Both are ruled out today, in part or in whole:

| Where | What it says | Part A | Part B |
|---|---|---|---|
| [ADR-0006](0006-approval-model.md) (accepted) | "There is no auto-approve setting"; each send needs a single-use approval in the window, bound to the hash of the exact requests | fits as written | changes it |
| [ADR-0027](0027-d10-ai-defaults.md) (accepted by the owner) | "every network-touching AI action needs a click in the desktop app" | one click may cover several | changes it |
| [Threat model](../THREAT_MODEL.md) M1 | approval in the window for every send, exact bytes shown | fits | changes it |
| Threat model M6 | against approval fatigue: 'no "approve all"' | changes it | changes it |
| Threat model §6, item 5 | prompt injection "cannot be prevented, only contained by the approval gate" | fits | changes it |

(M6 also said "max 3 pending operations", while the code lets ten cards wait. That line has been
corrected on its own.)

So Part B is not a new button. For some requests it replaces the control that contains prompt
injection with another one, which must hold when the model is completely steered by a page.

What the code gives us (0.12.1, `970f815`):

- A proposal is turned into the exact bytes that go out before its card is shown
  (`as_sent`), and those bytes are sent unchanged. Aelo's sends get no cookies, session
  rules, variables or match-and-replace: only what is in the proposal.
- An approval is a digest over those bytes, the target, the project, the scope revision and
  an expiry. A card is decided once.
- Aelo's sends do not follow redirects.
- **Aelo's approved requests do use the project's upstream proxies.** ADR-0044 decision 6 routes
  Repeater traffic, and an approved card is sent as Repeater sends. Only Aelo's *model calls*
  never use an upstream. The card does not show the route, and neither its digest nor its expiry
  notices a change of the upstream rules: a card shown before such a change goes out by the new
  route (seen in a test run on this code). History does show it, as "via" and the name. This was
  corrected afterwards, apart from this record: the card shows the route and holds to it.
- History stores more than the operator's own sends as plain Repeater rows: session macro steps,
  followed redirects and WebSocket replays too. A macro step is told apart only by a note, which
  can be edited.
- `send_tab` makes its own cancellation token, so nothing outside can stop an approved send
  once it has started. Stop needs that changed.
- History stores Aelo's sends as Repeater sends. The window has an "Aelo" source
  (`operation`) that nothing writes yet.
- The project's rate limit is per host and at most 100 a second. What limits how many
  requests a model causes today is the operator's click, and nothing else.
- A project from an archive (ADR-0041) brings its own history rows, marked with whatever
  source they had on the other machine.

## The problem with "low risk"

**The engine cannot tell what a request does at the server.** `GET /report/7` may show a
report or delete it. Nothing in the bytes says which, and the model's opinion is worth
nothing here, because a hostile page can write it. A list of dangerous words helps against
accidents and does nothing against a page that names its delete link `/go/x7`.

So this record does not try to recognise harmless requests. It asks a question the
engine can answer from its own records:

> Is this a plain read, with no sign-in or secret on it, of an address that the operator's
> browser, the operator or an approved card has already sent a GET to, from this computer, by the
> same direct route, in this project?

Repeating such a request can still have an effect, but only one that whoever can reach the
server from this network could cause without an account, and that the operator's own browsing
or approval has already caused once. That is the whole claim. What remains is under
"Residual risk".

The cost is stated plainly: Aelo still asks for every new address, every changed parameter
and everything signed in. What it gets is the check testers repeat most, "does this page
answer without a login?", over pages already visited.

## Proposed decision

The check comes first because both parts use it: Part A to decide which boxes start ticked,
Part B to decide what may go without asking. In Part A it never sends anything.

### The check

1. **The engine decides from the final bytes and its own records.** The check takes the bytes
   after `as_sent`, the parsed destination, the project's upstream rules and its database. It
   does not take the model's reason, the chat or any label. A request passes only when every row
   below says yes. An unknown, an error, a database that does not answer or a redaction vault
   that is not ready means it does not pass. The check itself sends nothing and looks up no name.

   | Row | Must hold |
   |---|---|
   | Method | exactly `GET` or `HEAD` |
   | Version | HTTP/1.1. For HTTP/2 the header list that goes out is made from the text and differs from it, so the bytes checked would not be the bytes sent |
   | Route | no upstream rule picks an upstream for this host and port. A gateway can add a sign-in or a header, and a SOCKS or VPN upstream can put the request inside a trusted network |
   | Body | none, and no `Content-Length`, `Transfer-Encoding`, `Expect`, `Upgrade` or `Range` |
   | Target | a path that starts with `/`; one `Host`, equal to the destination |
   | Headers | only `Host`, `User-Agent`, `Accept`, `Accept-Language`, `Accept-Encoding`, each at most once. Except for `Host`, a value must be one that a row that counts (decision 2) already sent to this host, and at most 200 characters of letters, digits, space and `/ . , ; : ( ) _ + * = -` |
   | Path and query | at most 1,024 characters of letters, digits and `. _ ~ - /`, and one `?` followed by the same with `= &`. No `%`, `+`, `;`, `\`, `//`, or segment made only of dots |
   | Secrets | no `{{secret:…}}` reference; no value the project's vault knows; no name the redaction boundary treats as secret; no path segment or value that looks like a token: 16 or more characters mixing letters and digits, 32 or more of any kind, or more than 12 digits |
   | Words | no path segment, parameter name **or parameter value** with a word from two fixed lists, compared word by word after splitting at `. _ -` and at capitals, so `/assets` is not `set` and `/orders` is not `order`. Sign-in: `login`, `signin`, `oauth`, `sso`, `saml`, `callback`, `reset`, `verify`, `confirm`, `invite`, … Change: `logout`, `delete`, `remove`, `create`, `update`, `set`, `enable`, `pay`, `approve`, `unsubscribe`, `cancel`, `destroy`, `drop`, `purge`, `revoke`, `archive`, `send`, `submit`, `checkout`, `order`, `buy`, `transfer`, `vote`, `like`, `follow`, `toggle`, `run`, `exec`, `trigger`, `publish`, `restore`, `rotate`, … |
   | Known address | a `GET` with the same scheme, host, port, path and query, character for character, stands in a row that counts (decision 2). Or it is one of `/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `/.well-known/security.txt` on a host that has such a row |
   | Address | the destination is a loopback address or `localhost`, or the row that made it known was answered from a public address. A name that led to loopback does not pass: whoever runs its DNS could point it at a service on the tester's own machine. Other private addresses do not pass |

   The character rules are a list of what is allowed, not of attacks. That is how attack payloads
   are kept out: quotes, angle brackets, braces, `$`, `|`, `%` and `../` do not pass, whatever
   they would have meant. The word lists only take away from that. They cost something:
   `?order=asc` does not pass either.

2. **Which rows count.** A row counts when it was sent from this computer in this project, was
   answered, went directly and not through an upstream, and is one of these:

   - a request of the operator's browser through the proxy;
   - a request the operator sent from Repeater;
   - an approved card.

   **These do not count:** a row from an imported file; a row that came with an archive; a row of
   the scanner, Intruder, Sequencer or crawler; a session macro step, a followed redirect or a
   WebSocket replay; a row sent under Part B; an address that only stands in a page, a response or
   the chat. The crawler is out because it follows every link and form target of every page it
   reads, so one hostile page could make a thousand addresses known in one run. A crawled address
   that the operator later opens in the browser or Repeater counts by that row.

   Tool rows carry the source `repeater`, so the check reads the `tool` column and refuses any
   value in it, also one it does not know. Macro steps, redirects and replays have no tool, so a
   new column says at the time of sending whose request it was. A Repeater row without that mark,
   as every older one is, does not count. Rows from an archive look like the machine's own, so
   importing one records the highest exchange number that came with it, and only later rows count.

### Part A: approving several cards together

Part A stands on its own. It needs the check, but nothing of Part B.

3. **A review sheet, not a blind button.** "Review all" on the waiting cards opens a sheet
   with the send requests waiting in this project from one author. Aelo's cards, a hosted
   agent's and an outside agent's are never on one sheet. Scope rules and an agent's own tool
   use are not on it: they are decided one by one, as now.
4. **What it shows before anything is sent.** For each request: the method and the
   destination parsed by the engine, with the host in ASCII (punycode) beside its display form;
   the route, "direct" or "through" and the upstream's name; the whole request as it goes out;
   each secret it fills in (by reference, field and origin); and in plain words what the check
   found, such as "changes something (POST)", "new address", "part of a login", "fills in a
   secret". Control and bidirectional characters are shown escaped. The model's reason is
   labelled as the model's. A request over 16 KiB is left off and keeps its own card, because
   nobody reads it in a list. The sheet says how many were left off and why.
5. **Only what passes the whole check starts ticked**, the known address included. Everything
   else is ticked by hand, one at a time, and nothing ticks all of those at once. So a new
   address, which could carry data in its query, never goes with a click that was meant for
   something else. The button names its effect: "Approve all 4" when every request is ticked,
   "Send 3 of 4" when not.
6. **The batch is frozen in the engine.** Opening the sheet makes a snapshot: a random sheet
   id and an ordered list of (card number, digest, route). The window draws the sheet from that
   snapshot, fetched by the sheet's id, and not from its own copy of the cards. A card that
   arrives later is not in the snapshot. The window lists it below the sheet as "arrived since you
   opened this", and it cannot join: approval sends the sheet id and the ticked (card, digest)
   pairs, and the engine refuses a pair that is not in the snapshot. The list and the button do
   not move when a card arrives. The sheet opens with the focus on Close, so a held Enter sends
   nothing, and the button works only one second after the sheet opens.
7. **Each approval stays bound to its exact request.** The engine takes all ticked cards
   under one lock. If any is no longer pending, has expired, has another digest or was
   proposed under another scope revision, or if its route is no longer the one shown, none is
   approved and the sheet says which one changed. A sheet is used once. Closing it, or a change of
   the scope or the upstream settings, ends it.
8. **Then they are sent one after another**, each through the scope gate, the project's rate
   and its own history row. If one is refused by scope, would take another route or fails inside
   Aegis, the rest are not sent. A server's error answer does not stop the batch.
   While it runs, the sheet shows Stop. It cancels the request under way and sends none of the
   rest: those read "Stopped. Nothing was sent", and the one under way reads "It may have been
   sent".

### Part B: sending without asking

**Turning it on**

9. **Off by default, one project, in the window only.** It is turned on by its own window
   command, which only the main window may call. The agent socket, the model's tools, project
   settings, `ai.json`, an archive and a file import have no field or message for it. The
   dialog names the project, says what will and will not be sent, shows the limits, and has the
   focus on Cancel. One sentence in it says: "If a page or a private link you already visited does
   something when opened, Aelo may set it off again."
10. **It lives in memory only**: a random id, the project, the scope revision, the chosen
    model, the limits and a cancellation token. Nothing is written that could turn it on again,
    and the dialog does not remember a past "yes".
11. **It ends** at Stop; at a limit; when another project is opened, or this one is closed,
    archived or deleted; when the scope or the project's network settings change, which includes
    adding, changing or deleting an upstream proxy or rule; when the model changes, cloud models
    are disallowed or the chat is cleared; after a failure inside Aegis; on 429 or 503, or three
    failed requests in a row; when the screen locks, where the desktop reports it; and when Aegis
    closes. Losing the focus does not end it: testers work in the browser beside Aegis. It never
    comes back by itself.
12. **What happens to the queue at an ending.** Requests not yet started become ordinary waiting
    cards. They are never sent, and none disappears without a word. Two cases follow today's
    rules instead: after a change of scope the cards expire and say so, and with the chat cleared,
    the project closed or Aegis closed, the chat and its cards are gone. Only Stop clears the queue
    itself (decision 19). Queued requests count towards the ten cards that may wait, so there is
    always room for them.
13. **Aelo only.** Hosted agents and outside agents cannot use it, and picking a hosted agent
    ends it. A hosted agent runs its own loop with its own tools and its own way to the
    internet, so a count in Aegis does not bound what it does. Any program of the same user
    can speak on the outside socket, so a permission there would be a permission for all of
    them. `docs/MCP_INTEGRATION.md` keeps its rule: no level permits execution without
    approval.

**What may go**

14. **Only what passes the check of decision 1**, and only while the limits of decision 18 allow
    it. Everything else asks.
15. **What is decided is what is sent.** The check returns the only value the unasked send
    accepts, holding the bytes it read, their digest, the scope revision and the mode's id.
    No other code can make one. So the rule that an approval is bound to the exact request
    stays; what changes is that the engine gives it, under a permission the operator gave for a
    short time.
16. **Scope applies as always, and more strictly at connecting.** The connection is made under a
    copy of the scope that allows loopback only when the destination is itself a loopback address
    or `localhost`, and no other private address. So a name that has turned to one since is
    refused, and asks. The route is picked again there too, and anything but "direct" is refused.
17. **No redirect is followed.** The answer goes to the model. Its next request is a new
    proposal and passes every check, scope first. Since the new address must be known too, a
    page cannot use a redirect to choose where the next request goes.

**Limits, sign and Stop**

18. **Limits**, chosen in the dialog and refused, not adjusted, when out of range. There is no
    "unlimited" and no zero.

    | Limit | Default | Most |
    |---|---|---|
    | Requests | 20 | 100 |
    | Requests to one host, all its ports together | 10 | 50 |
    | Rate, all hosts together | 1 a second | 2 a second, and never above the project's own limit |
    | Time | 10 minutes | 30 minutes |
    | The same address | 2 | 2, fixed |

    These are judgements, not measurements. At the host or address limit, only that host or
    address asks; at the others the mode ends. The counts start again when the operator turns the
    mode on again, so "at most twice" means twice each time it is turned on.

    One request is under way at a time. A batch from Part A uses the same queue, so the two never
    send side by side, but it does not count against the mode. The count is taken before sending
    and never given back, whatever the outcome. Time is measured on the clock that counts sleep
    and that nobody can set (`CLOCK_BOOTTIME`). It is checked again after waiting for the rate,
    just before connecting.
19. **Stop** is in the bar of decision 20 and in the panel, and has a shortcut. It ends the
    mode, cancels the request under way, and ends the queue, a batch included, and Aelo's turn:
    the model is not called again until the operator writes. A request that had not started reads
    "Stopped. Nothing was sent". One under way reads "It may have been sent", because bytes
    already handed to the system are not recalled (SEC-1). Stop does not wait for the model or the
    server.
20. **A sign that cannot be missed.** While the mode is on, a bar stands above every tool,
    with the Aelo panel open or closed: "Aelo is sending without asking in Acme. 12 of 20
    left, 6:40." with Stop. It shows the engine's state. If the window cannot reach the
    engine, it says so and does not show the mode as off.
21. **Every request is marked.** It gets a card in the chat, already decided, with the whole
    request and "Sent without asking". History stores it with Aelo as its source and a mark in
    the column of decision 2, not in the note, that can be shown and filtered. An approved card
    gets the mark "approved", so the two can be told apart later. Reports and exports carry the
    mark. The audit log records turning on, each send and the end with its reason, all with
    the mode's id, and each send with its digest. It holds no request content.
22. **When the engine asks instead**, the card is the usual one, with the reason: "Not sent
    on its own: this address is new here." The limits are not touched. Aelo waits for that
    card as it does today, so nothing passes a waiting question.

## Examples

`app.test` is in scope, reached directly, and the operator has browsed it through the proxy. The
result is Part B's. On Part A's sheet, "sent" reads "starts ticked" and "asks" reads "starts
unticked".

| Request | Result | Why |
|---|---|---|
| `GET /account/orders`, visited while signed in, now without a cookie | sent | known address, plain read, no sign-in |
| `GET /products?page=2`, visited before | sent | the same query was sent before |
| `HEAD /static/app.js`, fetched by the browser | sent | known by its GET |
| `GET /robots.txt` | sent | on the fixed list, and the host is known |
| `GET /products?page=3`, never visited | asks | new address |
| `GET /admin`, never visited | asks | new address, however plain it looks |
| `GET /account/orders` with a cookie | asks | carries a secret |
| `GET /products?page=4`, seen only by a crawl | asks | crawled addresses do not count |
| any of the above, when a rule sends `app.test` through an upstream | asks | the route could add rights |
| the same request as HTTP/2 | asks | HTTP/1.1 only |
| `GET /api?action=delete&id=4`, visited before | asks | a word from the change list, as a value |
| `GET /products?order=asc`, visited before | asks | `order` is on the change list: a false alarm, and the price of the list |
| `GET /status` on `http://127.0.0.1:3000`, visited before | sent | a loopback address written as one |
| `GET /status` on `dev.app.test`, which leads to 127.0.0.1 | asks | loopback through a name |
| `GET /item?id=1'` | asks | a character outside the list; also new |
| `GET /cart/remove?id=4`, visited before | asks | a word from the change list |
| `GET /reset/9f3ac1d2e4b5a6978812`, visited before | asks | looks like a token; sign-in word |
| `GET /search?q=shoes%20red`, visited before | asks | `%` is not read; the engine cannot be sure |
| `POST /search`, `OPTIONS /`, anything with a body | asks | not a plain read |
| `GET /` with `X-HTTP-Method-Override: DELETE` | asks | header not on the list |
| `GET /go/x7`, a link that deletes something, visited before | **sent** | the engine cannot tell; see "Residual risk" |

## How a hostile page or a steered model could try to get past it

Assume that the model does exactly what the page wants and that the page knows these rules.

| Attempt | What stops it |
|---|---|
| Persuade the model that a request is harmless, or put that in the reason | the reason is not an input |
| Give Aelo a link to an address that does something | an address in a page is not known; it asks |
| Make it known first by loading it in the operator's browser (an image, a script, a redirect) | nothing: the check passes. But the browser has then already sent it, with the operator's cookies, so the page gains only a repeat without them, at most twice |
| Get the operator to approve it once, then have it repeated | at most twice, and never with a secret |
| Seed the addresses with an import or an archive | those rows do not count |
| Seed them through a crawl, "Scan this host", a session macro or a redirect Repeater followed | those rows do not count |
| Seed them with a program on this computer that sends through the proxy port | nothing: its rows look like the browser's. See "Residual risk" |
| Name a change in a value, as in `?action=delete` | values are compared with the lists too |
| Point a name in scope at 127.0.0.1 or an internal address | the check asks unless the address was public before, and the connection refuses it again |
| Have a gateway add a sign-in on the way | any upstream asks; a change of the upstream settings ends the mode |
| Use HTTP/2, where the sent headers differ from the text | asks |
| Send data out in an address, to a hostile host that is in scope | the whole address must be known and header values must have been sent before, so the model cannot write data into either. It can still choose between known addresses (see "Residual risk") |
| Hide a payload with encoding, a second `Host`, an override header or a smuggled body | outside the allowed characters, headers or shape |
| Use a parsing difference: the engine reads one address, the server another | encoding, `;`, `\`, `//` and dot segments are refused, and the bytes checked are the bytes sent |
| Redirect to another host or address | not followed; the next request is checked anew |
| Keep the model busy to flood the target | count, count per host, rate, one at a time, time, two per address, end on 429 or 503 |
| Reach a limit so that queued requests slip out or vanish | they become waiting cards |
| Get the limits raised, or the mode turned on again | no tool, message, file or setting exists for it |
| Hide one bad request in a batch of many | it starts ticked only if it passes the whole check; otherwise it is unticked, with its reason and whole text. At most 10 cards wait in a project |
| Pass off a look-alike host on the sheet | the punycode form stands beside it |
| Change the route between the sheet and the click | the route is in the snapshot; nothing is sent |
| Slip a card into an open batch, or move the button under the pointer | the snapshot is in the engine; the list and button stay still; focus on Close; one-second delay |
| Change a card after it was shown | the digest differs, and nothing in the batch is sent |

## Residual risk

With Part A only:

- **A list is skimmed more easily than one card.** A request can be approved unread. The ticks,
  the reasons and the whole text make that less likely, not impossible.

With Part B as well:

- **A GET that changes something is sent again.** If a known address deletes, votes or sends
  mail on a plain GET without a sign-in, the mode can trigger it up to twice more each time it is
  turned on. The word lists catch the usual names and nothing else. The dialog says this in one
  sentence.
- **A private link is a right in itself.** A share or invite link with a token under 16
  characters, or of 12 digits or fewer, passes the secrets row. Repeating it acts with whatever
  right the link carries. The dialog's sentence names such links.
- **Trust by network position.** A server may treat this computer as signed in because of
  its address, a VPN on the system or a certificate at a gateway. Then "no sign-in on it" does not
  mean "no rights". Upstreams set in Aegis are excluded. A VPN or gateway outside Aegis is not
  visible to it.
- **A choice can carry a little data.** A hostile host in scope can have the operator's
  browser load a thousand of its addresses, and a steered model can then say something by
  which one it repeats: about 10 bits a request, some 12 bytes with the default of ten to a host,
  and more if several hosts in scope are hostile. The vault keeps recognised secrets from the
  model in the first place.
- **Other programs on this computer can make addresses known**, by sending through the proxy
  port as the browser does. On a shared machine that is any local user, not only the operator.
- **More is read before the operator sees it.** Answers reach the model without a click in
  between: redacted as always (ADR-0042) and, for a cloud model, only where the project allows
  one.
- **The operator watches less.** The short limits exist for this reason.
- **Same-user programs** can click in the window or change the database, as today (threat
  model §6, item 1).

## Tests that would prove each limit

The rows marked A are needed for Part A alone; Part B needs all of them. Each test must fail when
its check is removed, and each check gets an entry in
`scripts/mutate-security.py`. Send tests count requests at a real local server, not calls.

| Part | Claim | Test |
|---|---|---|
| B | Off by default; not in any file | a new, reopened, imported or restarted project is off; no file under the data folder changes in a way that turns it on; a crafted `ai.json`, archive and settings message leave it off |
| B | Only the window turns it on | the socket protocol and the model's tools have no such message (checked over the whole list); `security_config.rs` allows the command for the main window only |
| B | Never for agents | a hosted and an outside agent propose a request that passes every check while it is on: a card waits, nothing arrives |
| A | Asks when it cannot tell | a table of must-ask requests, one or more per row of decision 1; a property test: any byte outside the grammar in an accepted request gives *ask*; a fuzz target that never sees *send* for a request the reference grammar refuses; a database error and an unready vault give *ask* |
| A | Words in values | a word from each list as a path segment, a parameter name and a parameter value: each asks; `/orders` and `/assets` do not ask for that reason |
| A | Version | an HTTP/2 proposal asks |
| A | Route | a rule that picks an upstream for the host asks, also when its password is missing; a rule for another host does not |
| A | Address | a name whose known row was answered from 127.0.0.1 or a private address asks; `127.0.0.1`, `[::1]` and `localhost` may pass |
| A | The model's words do not count | the same bytes with different reasons, chats and names give the same answer |
| A | Known address | for each source that counts and each that does not, one row and one proposal, with one row each of scanner, Intruder, Sequencer, crawler, session macro, followed redirect, WebSocket replay, import, archive, a row carried by an upstream, an older row without the mark and a tool value the check does not know; an address differing by one character, in case, port, scheme or parameter order asks |
| A | Secrets | a reference, a vault value, a secret name and a token-shaped segment each ask, after encoding too |
| B | Exact request | the bytes the server gets equal the card's and the digest's; a build test shows that nothing else can make the value the send accepts |
| B | Scope and redirects | an exclusion added between deciding and sending: nothing arrives, the mode ends; a name that turns to a private address or to 127.0.0.1 is refused; a 302 to an out-of-scope host, an in-scope new address and a known address: no request follows by itself |
| B | Count | with a limit of 3 and ten proposals at once, exactly 3 arrive, also when some fail or time out; with 2 to a host, the third to that host on another port asks and another host still goes; the third repeat of one address asks |
| B | Rate | arrival times at the server for two hosts together; the project's slower limit wins |
| B | Time | with a test clock: nothing after the end, also for one waiting for the rate; sleep and a changed wall clock do not extend it |
| B | Values out of range | zero, negative, not a number and above the most are refused, and it stays off |
| B | Every ending | one test per item of decision 11: the next proposal asks. Adding, changing and deleting an upstream proxy, and changing its rules, each end it |
| B | The queue at an ending | at each limit, with three queued: none arrives and three waiting cards stand, which can be approved; after a change of scope they read as expired |
| B | Route at connecting | an upstream rule added between deciding and sending: nothing arrives at the target or the upstream |
| B | Stop | with one held at the server and others queued: no further request arrives, no further model call is made, and the cards read as in decision 19; also when the server and the model never answer |
| B | Failure inside Aegis | a panic while deciding or sending ends the mode; the card reads "may have been sent", never "not sent" |
| B | Marks | each send has its column, source, card and audit entries; an approved one has the other mark; the filter and the export show it |
| B | Sign | the bar is there on every tool, with the panel closed, at 760 × 480 and by keyboard; with the engine silent it does not say "off" |
| B | A batch beside the mode | with both under way: never two requests at once, the batch leaves the mode's counts alone, and one Stop ends both |
| A | Batch | a late card, a changed digest, an expired card, another scope revision, a changed route, another author's card and a second use of the sheet: nothing is sent; a new address, and every other card that fails the check, starts unticked; the sheet draws the engine's snapshot also when the window's copy of a card was changed; a look-alike host shows its punycode; Enter held down while it opens sends nothing; every byte of every request is on the sheet |
| A | Whose request a row was | a browser request, an operator's Repeater send, an approved card, a macro step, a followed redirect and a replay each get their own mark when written; editing a note changes none of them |
| A | Batch order | the third of five is refused by scope: two arrive, two read "not sent"; Stop in the middle likewise |

A person then checks on Kali that the bar is noticed and Stop is found without being told.

## Against the project's standard

| [Agent Engineering Standard](../AGENT_ENGINEERING_STANDARD.md) | Here |
|---|---|
| Keep security-critical decisions deterministic | decision 1: fixed rules over bytes and records, no model |
| Least privilege, enforce scope and authorisation | GET and HEAD, no sign-in, known addresses, scope at both ends |
| Gate 1, authorisation and scope before testing | the operator's scope rules, unchanged |
| Gate 2, approval before intrusive or externally visible actions | a request is externally visible. The approval is the operator's, for one project and a short time, for a kind of request this machine has already sent. **Whether that satisfies the gate is for the owner to say.** Part A meets it as it stands: the operator approves what is on the screen |
| Gate 3, protect credentials | anything with a secret asks; redaction unchanged |
| Gate 4, observable, attributable, interruptible | bar, cards, History mark, audit entries, Stop |
| Gate 5, model output is a hypothesis until independently validated | decision 1 is that independent check: the model proposes, and nothing it says is an input |
| Gate 6, stop unsafe retries on failure | ends on three failures, 429, 503 or a failure of Aegis |
| No autonomous high-impact actions | writes, logins, secrets, payloads and scope changes always ask |

ADR-0043 is unchanged: a hosted agent still only proposes, and its own tool use still waits for
its own card.

## If accepted

**Part A alone:**

- ADR-0027 gets a note: one click may cover several requests, each shown whole. Threat model M6
  is rewritten: a sheet instead of 'no "approve all"'.
  ADR-0006, M1 and §6 item 5 stay as they are.
- One additive migration with a down step: the mark on an exchange (decision 2) and the
  archive's highest exchange number.
- The sheet shows the route and holds to it, as the single card already does.
- Every card gets a line saying whether it "would not need asking" under Part B. It changes
  nothing that is sent. It shows on real projects how often the check says yes and whether it is
  ever wrong.
- `send_tab` takes its cancellation token from its caller, so that Stop works.

**Part B as well**, reviewed and released by itself, only after Part A's line has shown that it is
worth having, and only with the owner's own acceptance of it:

- ADR-0006 and ADR-0027 get a note that this record amends them. Threat model M1, M6 and §6
  item 5 are rewritten to describe both controls, and the residual risks above are added.

## Left out of a first version

- New addresses, even when a known page links to them, and changed parameters or numbers.
- Anything signed in, even as a test account the operator marks as safe.
- POST searches, GraphQL queries, `OPTIONS`, WebSockets, and following redirects.
- Hosted and outside agents.
- Percent-encoded and non-Latin addresses.
- Crawled addresses, HTTP/2, and anything that goes through an upstream proxy.
- Operator-written rules ("always allow `/api/v1/*`") and remembered choices.
- Approving scope rules or an agent's own tool use in a batch, and batches across projects or
  authors.
- Any form of "until I turn it off".

## Alternatives not taken

- **Let the model label the risk.** A page can write the label.
- **A list of dangerous patterns, everything else goes.** It fails open on whatever nobody
  thought of. Here the word lists only take away from what an allowlist permits.
- **Every GET in scope goes.** Simple and useful, but one planted link then makes the
  tester's machine send a request of the page's choice, and an address can carry data out.
- **"Approve all" as one click on whatever is waiting.** It approves requests nobody saw,
  including one that arrives as the button is pressed.

## Still open: the owner's decision

| # | Question | Recommendation |
|---|---|---|
| 1 | Accept Part A, with the changes to ADR-0027 and M6? | Yes |
| 2 | Accept Part B, with the changes to ADR-0006, ADR-0027, M1, M6 and §6 item 5? | Not yet. Decide after Part A's measurement. The request in the test report is a reason to ask, not the answer |

## Settled in review

| Review | Where it went |
|---|---|
| R-1, upstream proxies | decision 1 (route), 11 (ending), 16 (again at connecting). Added here: the route is part of Part A's sheet and snapshot (decisions 4, 6, 7), and rows carried by an upstream make nothing known |
| R-2, crawled addresses | decision 2. Added here: session macro steps, followed redirects and WebSocket replays are out too, for the same reason |
| R-3, new addresses on the sheet | decision 5 |
| R-4, words in values | decision 1 |
| R-5, loopback through a name | decisions 1 and 16 |
| R-6, the queue at an ending | decisions 12 and 18 |
| R-7, HTTP/2 | decision 1 |
| R-8, what the sheet draws | decisions 4 and 6 |
| R-9, private links | residual risk, and the dialog's sentence (decision 9) |
| R-10, tool rows | decision 2 and its test |
| R-11, repeats | decision 18 |

| Question of the first draft | Answer |
|---|---|
| Is the known-address rule too narrow? | Keep it. It may be widened only after Part A's measurement, and not to numbers in a known parameter: a number the model picks carries far more data than a choice among known addresses |
| Build Part A without Part B? | Yes, first |
| Loopback allowed, other private addresses ask? | Yes, with R-5. A lab on `192.168.x.x` always asks for now |
| Do crawled addresses count? | No |
| Are the limits right? | A reasonable start, with a limit per host added |
| Do cards with a secret start unticked? | Yes |
| End on lock or on losing the focus? | On lock, not on focus |
