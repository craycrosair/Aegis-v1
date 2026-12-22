# ADR-0045: Aelo may repeat low-risk reads without asking, and cards can be approved together

Status: **Proposed** (23 December 2026). Nothing here is built. It changes two accepted
decisions, so it needs the owner's own acceptance as well as the independent review
(open question 1).

## Context

The owner's 0.12.0 test asks for two things (improvement 3 of the report): an opt-in mode,
per project, in which Aelo sends low-risk in-scope requests without a click each time, with
limits and a Stop button, and an "Approve all" for a batch of waiting cards.

Both are ruled out today:

| Where | What it says |
|---|---|
| [ADR-0006](0006-approval-model.md) (accepted) | "There is no auto-approve setting"; each send needs a single-use approval in the window, bound to the exact request |
| [ADR-0027](0027-d10-ai-defaults.md) (accepted by the owner) | "every network-touching AI action needs a click in the desktop app" |
| [Threat model](../THREAT_MODEL.md) M1 | approval in the window for every send |
| Threat model M6 | against approval fatigue: 'no "approve all"' |
| Threat model §6, item 5 | prompt injection "cannot be prevented, only contained by the approval gate" |

So this is not a new button. For some requests it replaces the control that contains prompt
injection with another one, which must hold when the model is completely steered by a page.

What the code gives us (0.12.1, `970f815`):

- A proposal is turned into the exact bytes that go out before its card is shown
  (`as_sent`), and those bytes are sent unchanged. Aelo's sends get no cookies, session
  rules, variables or match-and-replace: only what is in the proposal.
- An approval is a digest over those bytes, the target, the project, the scope revision and
  an expiry. A card is decided once.
- Aelo's sends do not follow redirects.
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

So the first version does not try to recognise harmless requests. It asks a question the
engine can answer from its own records:

> Is this a plain read, with no sign-in or secret on it, of an address this computer has
> already sent a GET to in this project?

Repeating such a request can still have an effect, but only one that whoever can reach the
server from this network could cause without an account, and that the operator's own browsing
or approval has already caused once. That is the whole claim. What remains is under
"Residual risk".

The cost is stated plainly: Aelo still asks for every new address, every changed parameter
and everything signed in. What it gets is the check testers repeat most, "does this page
answer without a login?", over pages already visited.

## Proposed decision

### Part A: approving several cards together

1. **A review sheet, not a blind button.** "Review all" on the waiting cards opens a sheet
   with the send requests waiting in this project from one author. Aelo's cards, a hosted
   agent's and an outside agent's are never on one sheet. Scope rules and an agent's own tool
   use are not on it: they are decided one by one, as now.
2. **What it shows before anything is sent.** For each request: the method and the
   destination parsed by the engine, the whole request as it goes out, each secret it fills
   in (by reference, field and origin), and in plain words what part B's check found, such as
   "changes something (POST)", "part of a login", "fills in a secret". Control and
   bidirectional characters are shown escaped. The model's reason is labelled as the model's.
   A request over 16 KiB is left off and keeps its own card, because nobody reads it in a
   list. The sheet says how many were left off and why.
3. **Plain reads start ticked, everything else does not.** A request with a finding is
   ticked by hand, one at a time; nothing ticks all of those at once. An address that is new
   here is said to be new but starts ticked if it is a plain read. The button names its
   effect: "Approve all 4" when every request is ticked, "Send 3 of 4" when not.
4. **The batch is frozen in the engine.** Opening the sheet makes a snapshot: a random sheet
   id and an ordered list of (card number, digest). A card that arrives later is not in the
   snapshot. The window lists it below the sheet as "arrived since you opened this", and it
   cannot join: approval sends the sheet id and the ticked (card, digest) pairs, and the
   engine refuses a pair that is not in the snapshot. The list and the button do not move
   when a card arrives, and the button works only one second after the sheet opens.
5. **Each approval stays bound to its exact request.** The engine takes all ticked cards
   under one lock. If any is no longer pending, has expired, has another digest or was
   proposed under another scope revision, none is approved and the sheet says which one
   changed. A sheet is used once, and closing it, or a change of scope, ends it.
6. **Then they are sent one after another**, each through the scope gate, the project's rate
   and its own history row. If one is refused by scope or fails inside Aegis, the rest are
   not sent. A server's error answer does not stop the batch. Stop ends the rest as under
   decision 17.

### Part B: sending without asking

**Turning it on**

7. **Off by default, one project, in the window only.** It is turned on by its own window
   command, which only the main window may call. The agent socket, the model's tools, project
   settings, `ai.json`, an archive and a file import have no field or message for it. The
   dialog names the project, says what will and will not be sent, shows the three limits, and
   has the focus on Cancel.
8. **It lives in memory only**: a random id, the project, the scope revision, the chosen
   model, the limits and a cancellation token. Nothing is written that could turn it on again,
   and the dialog does not remember a past "yes".
9. **It ends** at Stop; at a limit; when another project is opened, or this one is closed,
   archived or deleted; when the scope or the project's network settings change; when the
   model changes, cloud models are disallowed or the chat is cleared; after a failure inside
   Aegis; on 429 or 503, or three failed requests in a row; and when Aegis closes. We see no
   reason to let it outlive any of these. It never comes back by itself.
10. **Aelo only.** Hosted agents and outside agents cannot use it, and picking a hosted agent
    ends it. A hosted agent runs its own loop with its own tools and its own way to the
    internet, so a count in Aegis does not bound what it does. Any program of the same user
    can speak on the outside socket, so a permission there would be a permission for all of
    them. `docs/MCP_INTEGRATION.md` keeps its rule: no level permits execution without
    approval.

**What may go**

11. **The engine decides from the final bytes and its own records.** The decision takes the
    bytes after `as_sent`, the parsed destination and the project's database. It does not take
    the model's reason, the chat or any label. It answers *send* only when every check below
    says yes. An unknown, an error, a database that does not answer or a redaction vault that
    is not ready is an *ask*.

    | Check | Must hold, otherwise ask |
    |---|---|
    | Method | exactly `GET` or `HEAD` |
    | Body | none, and no `Content-Length`, `Transfer-Encoding`, `Expect`, `Upgrade` or `Range` |
    | Target | a path that starts with `/`; one `Host`, equal to the destination |
    | Headers | only `Host`, `User-Agent`, `Accept`, `Accept-Language`, `Accept-Encoding`, each at most once. Except for `Host`, a value must be one that the browser or an approved request already sent to this host, and at most 200 characters of letters, digits, space and `/ . , ; : ( ) _ + * = -` |
    | Path and query | at most 1,024 characters of letters, digits and `. _ ~ - /`, and one `?` followed by the same with `= &`. No `%`, `+`, `;`, `\`, `//`, or segment made only of dots |
    | Secrets | no `{{secret:…}}` reference; no value the project's vault knows; no name the redaction boundary treats as secret; no path segment or value that looks like a token: 16 or more characters mixing letters and digits, 32 or more of any kind, or more than 12 digits |
    | Words | no path segment or parameter name with a word from two fixed lists, compared word by word after splitting at `. _ -` and at capitals, so `/assets` is not `set`: sign-in (`login`, `signin`, `oauth`, `sso`, `saml`, `callback`, `reset`, `verify`, `confirm`, `invite`, …) and change (`logout`, `delete`, `remove`, `create`, `update`, `set`, `enable`, `pay`, `approve`, `unsubscribe`, …) |
    | Known address | a `GET` with the same scheme, host, port, path and query, character for character, was already sent from this computer in this project and answered, by the browser through the proxy, by the operator, by an approved card or by a crawl the operator started. Or it is one of `/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `/.well-known/security.txt` on a host that has such a row |
    | Address | loopback or public. The connection is made under a copy of the scope that allows no other private address, so a name that turns to one is refused and asked |
    | Repeats | sent this way at most twice since the mode was turned on |

    The character rules are a list of what is allowed, not of attacks. That is how attack
    payloads are kept out: quotes, angle brackets, braces, `$`, `|`, `%` and `../` do not
    pass, whatever they would have meant.

12. **What does not make an address known**: a row from an imported file; a row that came
    with an archive; a row of the scanner, Intruder or Sequencer, whose addresses are built to
    attack; a row sent under this mode; an address that only stands in a page, a response or
    the chat. Rows from an archive look like the machine's own, so importing one records the
    highest exchange number that came with it, and only later rows count.
13. **What is decided is what is sent.** The check returns the only value the unasked send
    accepts, holding the bytes it read, their digest, the scope revision and the mode's id.
    No other code can make one. So the rule that an approval is bound to the exact request
    stays; what changes is that the engine gives it, under a permission the operator gave for a
    short time.
14. **Scope applies as always**, when deciding and again when connecting, address checks
    included.
15. **No redirect is followed.** The answer goes to the model. Its next request is a new
    proposal and passes every check, scope first. Since the new address must be known too, a
    page cannot use a redirect to choose where the next request goes.

**Limits, sign and Stop**

16. **Three limits**, chosen in the dialog and refused, not adjusted, when out of range. There
    is no "unlimited" and no zero.

    | Limit | Default | Most |
    |---|---|---|
    | Requests | 20 | 100 |
    | Rate, all hosts together | 1 a second | 2 a second, and never above the project's own limit |
    | Time | 10 minutes | 30 minutes |

    One request is under way at a time. The count is taken before sending and never given
    back, whatever the outcome. Time is measured on the clock that counts sleep and that
    nobody can set (`CLOCK_BOOTTIME`). It is checked again after waiting for the rate, just
    before connecting.
17. **Stop** is in the bar of decision 18 and in the panel, and has a shortcut. It ends the
    mode, cancels the request under way, and ends the queue and Aelo's turn: the model is not
    called again until the operator writes. A request that had not started reads "Stopped.
    Nothing was sent". One under way reads "It may have been sent", because bytes already
    handed to the system are not recalled (SEC-1). Stop does not wait for the model or the
    server.
18. **A sign that cannot be missed.** While the mode is on, a bar stands above every tool,
    with the Aelo panel open or closed: "Aelo is sending without asking in Acme. 12 of 20
    left, 6:40." with Stop. It shows the engine's state. If the window cannot reach the
    engine, it says so and does not show the mode as off.
19. **Every request is marked.** It gets a card in the chat, already decided, with the whole
    request and "Sent without asking". History stores it with Aelo as its source and a mark in
    a column of its own, not in the note, that can be shown and filtered. An approved card
    gets the mark "approved", so the two can be told apart later. Reports and exports carry the
    mark. The audit log records turning on, each send and the end with its reason, all with
    the mode's id, and each send with its digest. It holds no request content.
20. **When the engine asks instead**, the card is the usual one, with the reason: "Not sent
    on its own: this address is new here." The limits are not touched. Aelo waits for that
    card as it does today, so nothing passes a waiting question.

## Examples

`app.test` is in scope and the operator has browsed it through the proxy.

| Request | Result | Why |
|---|---|---|
| `GET /account/orders`, visited while signed in, now without a cookie | sent | known address, plain read, no sign-in |
| `GET /products?page=2`, visited before | sent | the same query was sent before |
| `HEAD /static/app.js`, fetched by the browser | sent | known by its GET |
| `GET /robots.txt` | sent | on the fixed list, and the host is known |
| `GET /products?page=3`, never visited | asks | new address |
| `GET /admin`, never visited | asks | new address, however plain it looks |
| `GET /account/orders` with a cookie | asks | carries a secret |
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
| Send data out in an address, to a hostile host that is in scope | the whole address must be known and header values must have been sent before, so the model cannot write data into either. It can still choose between known addresses (see "Residual risk") |
| Hide a payload with encoding, a second `Host`, an override header or a smuggled body | outside the allowed characters, headers or shape |
| Use a parsing difference: the engine reads one address, the server another | encoding, `;`, `\`, `//` and dot segments are refused, and the bytes checked are the bytes sent |
| Redirect to another host or address | not followed; the next request is checked anew |
| Keep the model busy to flood the target | count, rate, one at a time, time, two per address, end on 429 or 503 |
| Get the limits raised, or the mode turned on again | no tool, message, file or setting exists for it |
| Hide one bad request in a batch of many | a finding leaves it unticked, with its reason and whole text; at most 10 cards wait in a project |
| Slip a card into an open batch, or move the button under the pointer | the snapshot is in the engine; the list and button stay still; one-second delay |
| Change a card after it was shown | the digest differs, and nothing in the batch is sent |

## Residual risk

- **A GET that changes something is sent again.** If a known address deletes, votes or sends
  mail on a plain GET without a sign-in, the mode can trigger it up to twice more. The word
  list catches the usual names and nothing else. The dialog says this in one sentence.
- **Trust by network position.** A server may treat this computer as signed in because of
  its address, a VPN or a certificate at a gateway. Then "no sign-in on it" does not mean "no
  rights". This matters most for private addresses (open question 4).
- **A choice can carry a little data.** A hostile host in scope can have the operator's
  browser load a thousand of its addresses, and a steered model can then say something by
  which one it repeats: about 10 bits a request, some 25 bytes with the default limit. The
  vault keeps recognised secrets from the model in the first place.
- **More is read before the operator sees it.** Answers reach the model without a click in
  between: redacted as always (ADR-0042) and, for a cloud model, only where the project allows
  one.
- **The operator watches less.** The short limits exist for this reason.
- **Same-user programs** can click in the window or change the database, as today (threat
  model §6, item 1).

## Tests that would prove each limit

Each must fail when its check is removed, and each check gets an entry in
`scripts/mutate-security.py`. Send tests count requests at a real local server, not calls.

| Claim | Test |
|---|---|
| Off by default; not in any file | a new, reopened, imported or restarted project is off; no file under the data folder changes in a way that turns it on; a crafted `ai.json`, archive and settings message leave it off |
| Only the window turns it on | the socket protocol and the model's tools have no such message (checked over the whole list); `security_config.rs` allows the command for the main window only |
| Never for agents | a hosted and an outside agent propose a request that passes every check while it is on: a card waits, nothing arrives |
| Asks when it cannot tell | a table of must-ask requests, one or more per row of decision 11; a property test: any byte outside the grammar in an accepted request gives *ask*; a fuzz target that never sees *send* for a request the reference grammar refuses; a database error and an unready vault give *ask* |
| The model's words do not count | the same bytes with different reasons, chats and names give the same answer |
| Known address | for each source that counts and each that does not, one row and one proposal; an address differing by one character, in case, port, scheme or parameter order asks |
| Secrets | a reference, a vault value, a secret name and a token-shaped segment each ask, after encoding too |
| Exact request | the bytes the server gets equal the card's and the digest's; a build test shows that nothing else can make the value the send accepts |
| Scope and redirects | an exclusion added between deciding and sending: nothing arrives, the mode ends; a name that turns to a private address is refused; a 302 to an out-of-scope host, an in-scope new address and a known address: no request follows by itself |
| Count | with a limit of 3 and ten proposals at once, exactly 3 arrive, also when some fail or time out |
| Rate | arrival times at the server for two hosts together; the project's slower limit wins |
| Time | with a test clock: nothing after the end, also for one waiting for the rate; sleep and a changed wall clock do not extend it |
| Values out of range | zero, negative, not a number and above the most are refused, and it stays off |
| Every ending | one test per item of decision 9: the next proposal asks |
| Stop | with one held at the server and others queued: no further request arrives, no further model call is made, and the cards read as in decision 17; also when the server and the model never answer |
| Failure inside Aegis | a panic while deciding or sending ends the mode; the card reads "may have been sent", never "not sent" |
| Marks | each send has its column, source, card and audit entries; an approved one has the other mark; the filter and the export show it |
| Sign | the bar is there on every tool, with the panel closed, at 760 × 480 and by keyboard; with the engine silent it does not say "off" |
| Batch | a late card, a changed digest, an expired card, another scope revision, another author's card and a second use of the sheet: nothing is sent; a card with a finding is unticked; every byte of every request is on the sheet |
| Batch order | the third of five is refused by scope: two arrive, two read "not sent"; Stop in the middle likewise |

A person then checks on Kali that the bar is noticed and Stop is found without being told.

## Against the project's standard

| [Agent Engineering Standard](../AGENT_ENGINEERING_STANDARD.md) | Here |
|---|---|
| Keep security-critical decisions deterministic | decision 11: fixed rules over bytes and records, no model |
| Least privilege, enforce scope and authorisation | GET and HEAD, no sign-in, known addresses, scope at both ends |
| Gate 1, authorisation and scope before testing | the operator's scope rules, unchanged |
| Gate 2, approval before intrusive or externally visible actions | a request is externally visible. The approval is the operator's, for one project and a short time, for a kind of request this machine has already sent. **Whether that satisfies the gate is for the owner to say** (open question 1) |
| Gate 3, protect credentials | anything with a secret asks; redaction unchanged |
| Gate 4, observable, attributable, interruptible | bar, cards, History mark, audit entries, Stop |
| Gate 6, stop unsafe retries on failure | ends on three failures, 429, 503 or a failure of Aegis |
| No autonomous high-impact actions | writes, logins, secrets, payloads and scope changes always ask |

ADR-0043 is unchanged: a hosted agent still only proposes, and its own tool use still waits for
its own card.

## If accepted

- ADR-0006 and ADR-0027 get a note that this record amends them. Threat model M1, M6 and §6
  item 5 are rewritten to describe both controls, and the residual risks above are added.
- One additive migration with a down step: the mark on an exchange and the archive's highest
  exchange number.
- `send_tab` takes its cancellation token from its caller.
- Order of work, each step reviewed and released by itself:
  1. **Part A**, plus the check of decision 11 in a "would not need asking" line on cards. It
     sends nothing. It shows on real projects how often the rule says yes and whether it is
     ever wrong.
  2. **Part B**, only if step 1 shows that it is worth having.

## Left out of a first version

- New addresses, even when a known page links to them, and changed parameters or numbers.
- Anything signed in, even as a test account the operator marks as safe.
- POST searches, GraphQL queries, `OPTIONS`, WebSockets, and following redirects.
- Hosted and outside agents.
- Percent-encoded and non-Latin addresses.
- Operator-written rules ("always allow `/api/v1/*`"), per-host limits, remembered choices.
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

## Open questions

| # | Question | Recommendation |
|---|---|---|
| 1 | Does the owner accept amending ADR-0006, ADR-0027 and M6, as set out under gate 2 above? | Ask the owner directly, with this record. The report's request is a reason to ask, not the answer |
| 2 | Is the known-address rule too narrow to be useful? | Keep it for the first version and let step 1 measure it. If it is widened, first to numbers in a known parameter, never to addresses found in pages |
| 3 | Build part A without part B? | Yes. It keeps every approval bound to a request the operator can see, and may remove most of the clicking |
| 4 | Loopback is allowed and other private addresses ask (decision 11). Right for labs on another virtual machine? | Keep it for the first version, because of trust by network position. The cost is that a lab on `192.168.x.x` always asks |
| 5 | Do addresses from a crawl count as known? | Yes: the operator started it and they were already sent. If the reviewer sees a way for a page to profit from that, leave them out |
| 6 | Are 20 requests, 1 a second and 10 minutes right? | Start there. They are a judgement, not a measurement; step 1 can inform them |
| 7 | On the review sheet, cards that carry a secret start unticked, so a signed-in batch needs a tick for each. Too much? | Keep it. A cookie is what gives a request its rights, and at most 10 cards wait |
| 8 | Should the mode end when the window loses focus or the screen locks? | End on lock where the desktop reports it. Not on focus: testers work in the browser beside Aegis |
