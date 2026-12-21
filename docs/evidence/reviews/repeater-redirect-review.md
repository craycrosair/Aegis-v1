# Repeater "Follow redirect" review

Target: `5dc9036` on `claude/project-thread-m3x86k` (feature `3a9727b`, merge of
`765j5h` `4878ef5` as `48c641d`, UI test mock `5dc9036`), migration `project_0020`.
Reviewed 21 Dec 2026, read-only, by the independent reviewer.

## Verdict

**Releasable, with one Low (R-1) worth fixing before or soon after 0.12.0.**

## What was checked

- **Scope and pacing on every hop.** Each hop, by a press (`repeater_follow`) or on its
  own (`follow_on_their_own`), is sent by `send_hop` through `send_with_session` and
  `repeater::send_as`: the same scope gate and per-host pacing as any Repeater send. An
  out-of-scope target is refused before any packet and nothing is recorded (live test: one
  request seen, `OutOfScope`, no new row). On its own, a hop is not even tried when
  `check_scope` says no or, for "same host", when it leaves the host; the note says why.
  The project's `max_redirects` bounds the chain; the live test runs a loop to that limit
  and checks the wait between hops.
- **Method and body.** 303 becomes GET (HEAD stays HEAD); 301 and 302 turn POST into GET;
  307 and 308 keep method and body. When the body goes, `Content-Type` and
  `Content-Encoding` go with it; `Content-Length` and `Transfer-Encoding` are always
  rebuilt. A truncated recorded body is refused rather than resent short.
- **Headers across hosts.** `Cookie` goes when the host changes; `Authorization` and
  `Proxy-Authorization` go when the origin (scheme, host or port) changes. `Host` is
  rewritten to the new authority.
- **Location handling** (scratch unit probe, not committed): a user-info URL is refused;
  `javascript:` is refused; `%0d%0a` stays encoded in the request target, so no header can
  be injected; two different `Location` headers are refused; a trailing-dot host and a
  different letter case count as the same host; a scheme-relative `//other.test/x`
  leaves the host.
- **Cookies a redirect sets** are added only when the setting is ticked, and only where
  RFC 6265's Domain, Path and Secure rules allow; a cookie whose Domain does not cover
  the host that set it is dropped; `Max-Age=0` removes one.
- **Agents never trigger it.** Following on its own runs only when `send_tab` is called
  with `variables = true`, which is the operator's Repeater send; Aelo and agent actions
  call `send_tab(.., false)`. `repeater_follow` is a page command only; no agent or MCP
  tool reaches it.
- **Settings and archives.** `repeater_settings_set` is audited. Archive import sets
  `follow = 'never'` and `cookies = 0` (ADR-0041 rule 6) in the same transaction as A-1's
  resets.
- **Migration 20** (`repeater_settings`, one row, `CHECK`ed values, default never and
  off) and its down migration (drops the table only; every exchange stays). With 18 and
  19 present the chain is 17, 18, 19, 20 with no gap; the step-down tests from `80d9487`
  run through all of them.
- **Commands.** `repeater_follow`, `repeater_settings` and `repeater_settings_set` are
  declared, registered and granted (the `security_config` count was updated).
- **Tests run here:** `aegis-store` 96 passed; `redirect` unit tests 7 passed; `live.rs`
  `repeater_follows_redirects_by_hand_or_as_the_project_allows` passed; `tools`,
  `Settings` and `Projects` UI tests, 91, passed.

## R-1 (Low): an https to http redirect on the same host keeps the Cookie header

`next_hop` keeps the recorded `Cookie` header whenever the host is the same, whatever the
scheme. The unit test `a_scheme_change_on_the_same_host_keeps_cookies_but_not_credentials`
asserts this. A browser would rebuild the header and leave out every `Secure` cookie on an
`http://` request; Aegis cannot tell which recorded cookies were `Secure`, so it sends
them all in cleartext. With "same host" or "in scope" following and a scope that admits
plain http for that host, this happens with no press. Anyone on the network path then sees
the session cookies. Fix: drop `Cookie` (as `Authorization` already is) when the scheme
goes from https to http; keep it on an upgrade. Low because it needs the target to
redirect to plain http and the scope to allow http.

## Info

- Custom credential headers such as `X-API-Key` are carried to another host. Only an
  in-scope host can receive them, so they stay inside what the operator authorised, as in
  curl. The redirect line already shows where it goes.
- A redirect-set cookie with `Domain` set to a public suffix (for example `com`) is not
  refused; the scope still limits where it can go.

## Follow-up: `6fdf688` (Set-Cookie Expires)

Reviewed 21 Dec 2026, read-only. **Releasable; R-1 is still open** (this commit does not
touch it).

- `cookie_date` follows RFC 6265 section 5.1.1: tokens split on the RFC's delimiter set,
  first time, day, month and year found in any order; two-digit years 70 to 99 and 0 to 69
  mapped; a year before 1601, a time out of range or a day the month does not have is
  refused. `Max-Age` wins over `Expires`; a malformed value of either is ignored. A cookie
  whose expiry is at or before this computer's clock removes that name from the next hop,
  only where Domain, Path and Secure say it applies.
- Scratch probe (not committed): 200,000 random strings of mixed ASCII and non-ASCII
  through `cookie_date` and `parse_set_cookie`, no panic; slicing is only at ASCII digit
  boundaries. Edge dates: `00:00:00 01 Jan 1970` gives 0, `23:59:59 31 dec 9999` gives
  the right second, 31 April and a five-digit year are refused.
- Tests run here: `redirect` unit tests 11 passed; the live redirect test passed.
- Info: with the cookie setting unticked, a redirect that clears a cookie (for example a
  logout) is not applied either, so the recorded cookie still goes on a same-host hop.
  That is how the setting is described; noted so it is not mistaken for a bug.

## Re-check of R-1 (`f7a824a` on `claude/project-thread-m3x86k`)

Reviewed 21 Dec 2026, read-only. **R-1 is fixed. Repeater "Follow redirect" is
releasable with no open finding from this review.**

- `next_hop` now keeps the recorded `Cookie` header only when the host is the same **and**
  the hop is not https to http (`keep_cookies = same_host && !downgrade`). On a downgrade
  the whole header goes, as `Authorization` already did. Cookies the redirect itself sets
  still pass `cookie_applies`, so a `Secure` one never goes to http and a plain one may, as
  in a browser. An http to https upgrade keeps the recorded cookies.
- Session handling cannot put them back: the cookie jar adds a cookie only through
  `cookie_matches`, which takes the scheme of the hop and leaves `Secure` cookies off an
  http request.
- Tests: `a_downgrade_to_http_on_the_same_host_sends_no_cookie_or_credentials` (recorded
  cookie gone, `Secure` redirect cookie gone, plain redirect cookie kept, nothing with the
  setting unticked) and `an_upgrade_to_https_on_the_same_host_keeps_cookies_but_not_
  credentials`. Here: `redirect` unit tests 11 passed, the live redirect test passed.
