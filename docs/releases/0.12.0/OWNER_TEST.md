# Aegis 0.12.0: owner test checklist

For the owner's hand test of the 0.12.0 package on Kali, in the same setup as the 0.11.0 run (XFCE on
X11, VMware, a lab of your own on this machine). Every step stays on this machine: targets are local
services on `127.0.0.1`, and nothing is sent to a host you do not own. Results go in the "0.12.0 on
Kali" column of `VALIDATION.md` and in its findings table.

Each section says what to do and what you should see. Everything listed here passed independent
review and is marked releasable in `VALIDATION.md` at `1380e55`.

## Before you start

1. Install the package: `sudo apt install ./Aegis_0.12.0_amd64.deb`. Note the package's sha256.
2. Start a lab on this machine, for example `python3 -m http.server 8000 --bind 127.0.0.1` in an
   empty folder, plus your own lab with a `/search?q=` page that echoes `q` unencoded (the one used
   for 0.11.0).
3. Start Aegis. A dialog "New in Aegis 0.12" should appear once, because you used 0.11.0 on this
   account. Close it with Got it, quit, start again: it does not come back.
4. Open your 0.11.0 project, or make one with a scope rule for `127.0.0.1` port `8000` and private
   addresses allowed. The proxy starts on `127.0.0.1:8080`.

## Findings from the 0.11.0 test

**F-01: secrets in bodies reach Aelo and agents only as references**

1. From a terminal: `curl -x http://127.0.0.1:8080 -d 'user=admin&pass=password123' http://127.0.0.1:8000/login`
   (the lab answers 501; the request is still recorded).
2. Select it in HTTP history. Open Aelo (Ctrl+L) > Models and access > Preview the selected exchange.
   Expected: the body shows a reference in place of `password123`; History still shows the value.
3. With Claude Code connected over MCP (Agents tab) and the project shared, ask it to read that
   exchange. Expected: the same reference, never `password123`.

**F-02: file dialogs**

Export HAR and Export Burp XML (History), Export HTML, XML and Burp issues (Scanner), and Import
traffic each open the desktop's own dialog. Cancel says nothing. Saving into a read-only folder
(`mkdir ro && chmod 555 ro`) gives one plain sentence. Projects > Save archive and Choose archive
open dialogs too (archive import is checked under "New in 0.12.0").

**F-03: Chromium and Firefox reach loopback targets through Aegis**

Proxy > Proxy settings > Open Chromium (and Open Firefox ESR if installed). In each, load
`http://127.0.0.1:8000/`. Expected: the page loads and appears in HTTP history.

**F-04: resize leaves no dead region**

Narrow the window to about 1024x600, then widen it to full screen, on the VMware machine. Expected:
the whole window redraws, with no grey or stale area, on every tab you try.

**F-05: Collaborator poll address**

Follow "Owner checks for F-05 and F-10", part F-05, in `VALIDATION.md`. Expected: `127.0.0.1:8666`
and `http://127.0.0.1:8666` are accepted; the lab's own port is refused with a sentence; the DNS,
HTTP and HTTPS callbacks sent by hand show against their payload.

Collaborator now polls the whole time a project is open, not only while its tab is open. If the
desktop keyring is locked, a poll may ask you to unlock it; after a failed attempt it asks at most
once every 5 minutes.

**F-06: scope wording**

Read the start screen and Proxy > Proxy settings. Expected: they say that traffic to hosts outside
scope passes through the proxy unrecorded and undecrypted, and that Aegis's own tools send only to
hosts in scope; this matches what you see in History.

**F-07: History's Path column**

Resize the window to about 1100x720 and open HTTP history. Expected: Path is visible and takes the
spare width; columns that give way first are listed in the column chooser.

**F-08: multi-line payload editors**

Intruder: paste a request in Positions, press Enter inside it (a new line, nothing sent), mark a
position, type three payloads one per line. Sequencer: the same Enter test in Base request.
Ctrl+Enter runs the tool.

**F-09: time held in Intercept**

Turn on request intercept, load a page, wait about two minutes, then forward it. Expected: History's
ms column shows the server's time, and Flags says it was held about 2 minutes.

**F-10: one finding per issue and place**

Follow "Owner checks for F-05 and F-10", part F-10, in `VALIDATION.md`. Expected: one "Input
reflected" issue seen 5 times; a second active scan adds nothing new; your 0.11.0 findings are kept.

**F-11: command line, shutdown and logs**

`aegis-desktop --version` and `aegis-desktop --help` print and exit without a window. Close the
window, then start and quit with Ctrl+Q. Expected: no `agent.sock` left in `$XDG_RUNTIME_DIR/aegis`;
`~/.local/state/aegis/logs/aegis.log` records the run and an orderly shutdown.

**F-12: approvals appear at once**

With Aelo open and Claude Code connected, ask Claude Code to propose a request to
`http://127.0.0.1:8000/`. Expected: the approval card appears in Aelo without reopening the panel.
Approve it: it is sent and recorded.

**F-13: Aelo chat**

Add your local model (Ollama on this machine) in Aelo's options and ask about the project's traffic.
Expected: an answer, or a sentence saying what to fix (for example that Ollama is not running).
Your own agents in Aelo are checked under "New in 0.12.0".

If you keep a cloud model, edit its base URL to another address without typing its key again
(review K-1). Expected: Aegis does not keep the stored key for the new address; it asks for the key
before that model is used.

**F-15: Dashboard and History agree**

While a page loads repeatedly through the proxy, compare Dashboard's "recorded" count with History's
exchange count. Expected: the same number once traffic stops.

## New in 0.12.0

**Chat with your own agent in Aelo** (releasable)

1. Install Claude Code and its ACP adapter, or Gemini CLI, and sign in to it in a terminal. Aelo >
   Models and access > Your agents lists it as Found; Antigravity and Codex show "Not yet verified
   with Aegis", and an agent that is not installed shows "Not installed" with its setup steps.
2. Pick the agent in Aelo's picker and ask it about the project. Expected: its answers are labelled
   with its name, and a line says it is running in its sandbox. If it has no modes Aegis can set, a
   framed notice says it decides for itself when to ask before using its own tools.
3. Ask it to read an exchange with a password in its body (the F-01 request). Expected: it sees a
   reference, not the value.
4. When it asks to use one of its own tools, a card asks you; Allow once runs it inside the sandbox.
   When it proposes a request, nothing is sent until you approve the card.
5. Press Cancel this turn while it works: the turn stops and the agent stays running. Press Stop:
   the agent and its sandbox end, and the next message starts it again.
6. Quit Aegis and use the agent in a terminal: its sign-in is as you left it (Aegis gave it a copy
   and wrote nothing back).

**Upstream proxy** (releasable)

1. Open an SSH SOCKS port to a lab machine you own: `ssh -D 1080 -N you@lab-host`, or run a local
   SOCKS proxy on `127.0.0.1:1080`.
2. Settings > Upstream proxies: add SOCKS5 `127.0.0.1:1080` with a rule for every host.
3. Send a request from Repeater to your lab. Expected: it arrives, and History's Flags says it went
   via that proxy. Remove the rule: the next send goes direct.

**Scanner: dismiss, reopen and "Not found in last scan"** (releasable)

1. Run the F-10 scan. Select a finding and Dismiss it: the row is dimmed and tagged Dismissed, and
   the counts above leave it out. Reopen it: it returns.
2. Fix the reflection in your lab (encode `q`) and run Active scan GET history again. Expected: the
   reflected issue is tagged "Not found in last scan" with the time; it is never called fixed, and
   its sightings are kept.
3. Export Burp issues: dismissed issues are left out unless "Include dismissed issues" is ticked.

**Scanner: live progress and new passive checks** (releasable)

During an active scan, the card under the actions shows "Request n of N", a bar, the probe counts and
the request being probed; Pause, Resume and Stop act at once. A URL such as
`http://127.0.0.1:8000/?password=Lab-Pass-42` loaded through the proxy gives a "password in the URL" finding naming the
parameter, not the value.

**Scan this host** (releasable)

1. In Target > Site map, select the in-scope host `http://127.0.0.1:8000` at the top of the tree and
   choose Scan this host. Set the page limit and link depth, and start.
2. Expected: the Scanner crawls the host within scope, then runs the active scan on exactly the
   requests the crawl recorded, with the places and depth chosen; the progress card shows each part.
3. Start it again and press Stop during the crawl: no active scan runs.
4. With a scope that admits only a folder of the host (say `/app`), the crawl starts from the
   in-scope page nearest the root that the site map knows, and stays inside the folder. A host with
   no in-scope page in the site map has no Scan this host button (SEC-14, fixed in `02f4277`).

**Repeater: Follow redirect** (releasable from 0.12.1)

In 0.12.0 the button sent nothing (owner test F4, fixed in 0.12.1 by `492b6fc`); check it with the
0.12.1 package.

1. In Repeater, send `GET /redirect` to a lab page that answers with a redirect to another page of
   the same host (your lab's `/redirect` to `/landing`).
2. Expected: under the answer, a line names where it redirects and a Follow redirect button. Press
   it: one request goes to `/landing`, its answer shows, and "Sent" and "Redirect 1" buttons above
   the answer switch between the two. History has both, the second noting the exchange it came from.
3. A redirect to a host or port the scope does not allow is shown with "which the scope does not
   allow, so it is not sent", the button is turned off, and nothing is sent.

**Archive import** (releasable)

1. Give a project an upstream proxy, a match-and-replace rule and a session rule, and save it as an
   archive (Projects > Save as archive).
2. Add it back with Choose archive. Expected: before the project opens, Aegis lists what came with
   it, each upstream with its host and port; the match-and-replace, upstream and session rules and
   the Collaborator setting are off until you turn them on; scope is as saved.

**Keyboard and display**

1. Text size: Settings > General > Text size 200%, or Ctrl + five times. The whole window scales and
   reflows; Ctrl 0 puts it back.
2. Keyboard only: Tab through the start screen and a few tools. Every control shows a visible ring,
   including the filled primary buttons and ticked checkboxes. In Target > Site map, the tree and the
   endpoint list are one Tab stop each and move with the arrow keys.
3. Hidden characters: in Repeater, paste a line containing a right-to-left override (for example
   from `printf 'a\u202Eb' | xclip`). Outside the text it shows as `\u{202E}` in amber, and the
   toggle reads "1 non-printing"; the request sent is unchanged.

## Paths that must keep working

Repeat the "Paths that must keep working" table in `VALIDATION.md` (project, proxy, CA, HTTPS
interception, History, Intercept, Repeater, Intruder, Sequencer, Comparer, scans, Collaborator,
shortcuts, Claude Code over MCP) and fill its 0.12.0 column.

## Not covered by this list

A screen-reader (Orca) pass and a forced-colours (high-contrast) session have not been done anywhere
yet; try them if you can, and say what you saw.
