# Approval cards show their upstream route: review of `07790ee`

Independent review, 23 December 2026, of `07790ee` on `claude/project-thread-k7ai1l`, on top
of `970f815`. It is for the release after 0.12.1. It answers the upstream finding of
`ADR-0045-review.md` (R-1).

**Verdict: merge it.** I found no way to get an approved request out by a route its card did not
show. Neither the agent's reason nor the History row names the proxy. The card reads well with a
long name at 760x600. Two Info notes follow.

## What changed

- The card carries an `AiRoute`: "direct", or the upstream's name, kind, host and port.
- `readable` is set when the request is plain HTTP; the user name and password are never part of
  it.
- The route is in the approval's digest (`aegis-action-4`).
- `save_upstream_proxy` and `set_upstream_rules` sweep the waiting cards at once.
- Deciding compares the route again (`routes_for_waiting`).
- `send_tab` sends an approved request under an `ApprovedPolicy`. Its `accepts_route` is asked
  in `Egress::open_now`, after scope and address checks and under the lease. A different route
  there gives `NetError::RouteChanged`, and nothing is connected.

## Trying to send by a route the card did not show

| Attempt | Result |
|---|---|
| Rule added, changed, switched off or replaced by an "every host" rule while the card waits | Card ends at once, with the reason (test `a_card_ends_when_its_request_would_go_another_way`). In the built app I switched a rule from the proxy to "Directly": the card read "Expired" with the reason straight away |
| Proxy edited while the card waits: address in the test; name only in the app | Card ends. A rename is enough, because the name is part of the route |
| Proxy deleted while the card waits | Refused while a rule names it (`delete_upstream_proxy_now`), so a route cannot change that way |
| Rules re-ordered | Ends the card if the first match changes; `pick` is the same code for the card and for the send |
| Change between approval and connecting | `accepts_route` refuses it. The card reads "approved but not sent"; the server and the proxy get nothing (test `a_route_change_between_approval_and_connecting_sends_nothing`). **With `accepts_route` short-circuited to `true`, that test fails**, so the check at connecting carries the weight |
| Change during connecting | `inner.changing` revokes the lease, so `while_leased` ends the connection. A connection already under way keeps the route it was checked against, which is the card's |
| Sweep fails (settings unreadable) | Only a warning, but deciding reads the routes again and fails if they cannot be read; at connecting the route is checked again. Fails closed |
| Card's target cannot be parsed for the comparison | Treated as rerouted (`is_none_or`): the card ends |
| Archive import | Makes a new project whose rules arrive off. Turning them on goes through `set_upstream_rules`, which sweeps |
| Project switch | Cards and routes are per project; switching changes neither |

Tests: `aegis-core --test ai` 36 passed; `aegis-net --test upstream` 12 passed.

## What a refused send leaves

- **Agent.** It reads "expired; nothing was sent." with the same reason as the card, and no proxy
  name or address (checked over MCP against the built app). The agent's history text does not
  include the upstream column either.
- **History row of a late refusal.** It holds the request the card showed, no status, no upstream,
  and the error "the upstream proxy settings changed, so it would go another way than approved.
  Nothing was sent". Nothing names the proxy.
- **Log.** "upstream proxy saved" with the project id, the proxy's number and kind. No name and no
  address.

## The card in the running app

I built the desktop app from `07790ee` (`tauri build --no-bundle`) and drove it under Xvfb. For
each proposal an outside agent went through `aegis-mcp` to the shared project.

- **Route line.** It reads "Route: through your upstream proxy *name* (SOCKS5,
  127.0.0.1:3128)."
- **Plain HTTP warning.** For plain HTTP: "This is plain HTTP, so that proxy can read and change
  the request and its answer." in the caution colour.
- **Approval line.** It says "Approval covers exactly this request, by this route, …".
- **Long name.** The name field keeps 64 characters. A 64-character name with no spaces wraps
  inside the card at 1100x720 and at 760x600.
- **Fit at 760x600.** Approve and Reject stay visible in the pinned card area.
- **Hidden characters.** A right-to-left override in the name shows escaped on the card, as
  `\u{202E}`.

## Info

- **The route leaves out the proxy's sign-in.** It covers name, kind, host and port, not the
  user name, the password or "send them unencrypted". So changing only the proxy's account,
  or that box, leaves a waiting card standing. The request still goes to the proxy the card
  names. Worth a line in ADR-0044 if the proxy's account matters to an approval.
- **Settings shows the name raw.** The Upstream proxies list shows a name with a right-to-left
  override as written, so the text reads reversed there, while the card escapes it. Escape it in
  Settings too.
