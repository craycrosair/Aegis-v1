<!-- SPDX-FileCopyrightText: 2026 The Aegis Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copied as written from the project's shared folder, 22 Dec 2026. Evidence only. -->
# Aegis 0.12.0 release test on Kali

**Decision: NO-GO for 0.12.1.** Gate tests G7, G8 and G15 failed, and the rules make any one of those a NO-GO. No blocker was found: no crash was seen, no data was lost, nothing went outside scope or without approval, and no agent was shown a secret.

## Environment

| | |
|---|---|
| Date | 2026-12-22 |
| System | Kali Rolling 2026.3, kernel 7.1.5+kali-amd64, VirtualBox VM |
| Desktop | XFCE on X11, 1920x982 |
| Graphics | VMware SVGA II; no DRI3 (MESA warning at start) |
| RAM | 7.8 GiB |
| Aegis | 0.12.0, upgraded from 0.11.0 |
| Package SHA-256 | `0f94529fe9b80413ab1c2b120c6e55fe71986a02c4cde6842d9a98d41c3765ed` (matches) |
| Sandbox tools | bubblewrap 0.12.0-1, passt 0.0~git20261204.a39d958-1 |

## How it was run

- The user first ran the window steps, then allowed the test agent to drive the window with xdotool, and later to click approval cards. The user approved all of the Gemini requests; the G6 clicks were scripted.
- G5 and G6 used the test session itself, not a separate fresh Claude Code session.
- The backup was taken at 08:17, after app data last changed at 08:14 to 08:15, so it may postdate the first 0.12.0 start. G1 had no pre-upgrade count to compare with.
- One earlier session (08:24, pid 12251) has no shutdown lines in its log. The cause is unknown and the user was asked but did not say. It is not counted as a crash.

## Counts

| PASS | FAIL | PARTIAL | NOT TESTED |
|---|---|---|---|
| 22 | 6 | 1 | 4 |

## Results

| ID | Result | Evidence |
|---|---|---|
| G1 | PASS | Old project aegis-lab (created 2026-12-21) opens in 0.12.0: History 13 exchanges, Logger shows 119, matching highest id 119; 9 findings (2 High, 1 Medium, 1 Low, 5 Info); Collaborator callbacks still listed. Scope has 0 rules at revision 4: user confirmed removing them, so not an upgrade loss. No pre-upgrade count exists, so completeness rests on the id/count match. Second old project opens with scope; its only 5 exchanges date from today. Shots 02-10. |
| G2 | PASS | `aegis-desktop --version` printed `aegis-desktop 0.12.0` (exit 0, no window) both before and after configure; `aegis-desktop --help` printed usage/options/files (exit 0, no window). |
| G3 | PASS | Window close (pid 4536, 11:20 IST) and Ctrl+Q (pid 4946, 11:21 IST) both logged "agent socket closed and removed", "shutdown complete", "Aegis exited". No agent.sock found after the Ctrl+Q exit; after the window close, removal is shown by the log only. Logs: evidence-G3-*.log. OBS-1 still unexplained. |
| G4 | PASS | Exchange 1 in lab-gate: preview shows `user=admin&pass={{secret:...}}`; History raw request still shows the test value. Shots 28, 33, 34. See OBS-3. |
| G5 | PASS | MCP entry was already present. lab-gate shared under Agents; Claude Code aegis_get_exchange(1) returned `pass={{secret:...}}`, never the value; aegis_search_history for the real value: "No exchanges match". Shot 59. Read by this test session, not a separate fresh one. |
| G6 | PASS | Actions 38 and 40 showed as cards at once with Aelo open; port 9999 refused (`out_of_scope`); lab.log had 0 g6 requests before a decision; rejected /?g6=reject never reached the lab; /?g6=approve arrived only after approval. Clicks were scripted with user permission. Shots 60-62. |
| G7 | FAIL | 5 exports non-empty and parsed (HAR 23 entries, Burp XML 23 items, HTML, XML, Burp issues 16); Cancel silent; read-only folder: "Aegis is not allowed to save t.har. Choose a folder you can write to. (permission_denied)". HAR CONNECT rows have a malformed URL `https://127.0.0.1:8000127.0.0.1:8000` (see OBS-2). HAR import into lab-import: 23 of 23 rows, 20 match; the 3 CONNECT rows return with host `127.0.0.1:8000127.0.0.1:80...` and path `/`. Everything else in G7 passed. Shots 79-92. |
| G8 | FAIL | Chromium and Firefox ESR open from Aegis, pages load and appear in History. But plain ws:// messages are NOT recorded: only a CONNECT 127.0.0.1:8000 row with no WebSocket tab (Chromium 2 of 2, Firefox 1 of 1), though lab.log shows the upgrade and "hello". Over wss:// (8444) /ws is recorded with a WebSocket tab. Browsers tunnel ws:// through CONNECT; Aegis appears to pass that tunnel blind. Shots 65-77. |
| G9 | PASS | CA unlocked. https://127.0.0.1:8444/ loads in Chromium with no warning page; History exchange 14 shows the decrypted request. Firefox loads https://127.0.0.1:8444/ws-page with no warning. Shots 66, 70, 77. |
| G10 | PASS | Held request edited to q=EDITED: lab received it and curl got "Results for EDITED". Held 2 min: ms = 5, Flags "held 2 min 8 s". Response edited: curl received the added text with Content-Length 27. Shots 114-120. |
| G11 | PASS | 1024x600 on Dashboard, Target, Proxy, Repeater, Sequencer; full screen 1920x982 on Dashboard, Target, Crawl, Repeater, Intruder: no dead or stale area. 1100x720 History: Path visible. The blank window of UR-1 is separate and is triggered by scrolling Aelo. Minor: Intercept URL column shrinks to "http..." at 1100 and below. Shots r*, f*, h1. |
| G12 | PASS | Repeater sends and shows the response. Intruder: 3 payloads on separate lines arrived as `a%20b`, `%3Ci%3E%26`, `plain`. Enter adds lines. Sequencer on /token: 200/200 collected, "Poor: the tokens vary little ... may be predictable". Comparer shows one changed line between two pasted response bodies. Shots 96-106. |
| G13 | PASS | /search?q=one..five browsed; Scan history then Active scan GET history (Normal) twice: one "Input reflected into HTML without encoding" on /search, parameter q, seen 6 times. Second scan: same totals (1/2/5/8), 42 probes both times. Shots 85-87. |
| G14 | PASS | Saved with `127.0.0.1:8666` and `http://127.0.0.1:8666`; `127.0.0.1:8000` refused: "this project's scope includes 127.0.0.1 on port 8000, so the poll would go to a target ... (out_of_scope)". One DNS, one HTTP and one HTTPS callback shown against payload g14. The secret was passed by script with the user's permission and never displayed. Shots 172-177. |
| G15 | FAIL | Adapter installed; Claude Code shows "Found" and the sandbox line shows. Every message fails: "Claude Code could not start: The agent's network could not be set up (pasta: Couldn't switch to pasta namespaces: Operation not permitted). Aegis does not start agents without their own network." 3 of 3. It fails closed, so nothing was exposed. Steps 3 to 6 could not be run. Shots 178-190. |
| G16 | PASS | Ctrl+L toggles Aelo; Ctrl+K opens the command search ("repeat" finds Repeater); Ctrl+1..9 open Dashboard, Target, Proxy, Crawl, Repeater, Intruder, Access, Session, Sequencer, in sidebar order. Shots k1-k11. |
| N1 | PASS | Full run: 5 pages (/, /search?q=hello, /about, /redirect, /ws-page), then active scan of exactly those 5; progress shown. Stop crawl (lab paused to hold it open): "Stopped before the active scan; nothing more was sent"; 1 request in lab.log, no probes. The crawler reported /redirect but not /landing. Shots 128-135. |
| N2 | FAIL | GET /redirect gives 302 and offers Follow redirect; pressing it shows "invalid args `exchangeId` for command `repeater_follow`: command repeater_follow missing required key exchangeId". Nothing sent, /landing not reached. 2 of 2 (tab made by Aelo, and a new tab). Workaround: request /landing by hand. Shots 102, 108. |
| N3 | NOT TESTED | No proxy on 127.0.0.1:1080. |
| N4 | FAIL | Dismiss: Medium 3 to 2, "Dismissed 1" shown; Reopen restores 3. With `fixed` in place (lab encodes q, checked with curl) and the active scan rerun twice, the reflected issue stays "Open", High, Firm, and does not say "Not found in last scan". The rescan added an "Information, Tentative" occurrence for the encoded text to the same issue, which appears to keep it open. It never says "fixed". 2 of 2. Shots 141-156. |
| N5 | PASS | Finding "Password in the URL", `/ · parameter password`; evidence and occurrence show `/?password=[hidden]`. The raw exchange under the finding still shows the captured value, as History does. Shots 136-139. |
| N6 | PASS | lab-gate archived with one enabled match-and-replace rule and imported as "lab-gate (3)": summary lists 2 scope rules in force and "Match and replace, turned off: 1 rule", with where to turn it on. Shown by the import summary; the imported project was not opened. Shots 160-163. |
| P3-setup | NOT TESTED | Not run. |
| P3-port8080 | PASS | With 8080 taken: "port 8080 is already used by another program on this computer; choose another port, or close that program (invalid_input)". Shot 110. |
| P3-decoder | PASS | Decode URL: `a%20b%3Cx%3E` became `a b<x>` in a new pane. Shot q1. Only this transform tried. |
| P3-logger | PASS | Lists tool traffic with a Tool column (519 rows incl. Sequencer, Repeater). Shots 07, 103. |
| P3-organizer | NOT TESTED | Not run. |
| P3-sessions | NOT TESTED | Page opens (shot k8); no rule, macro or cookie jar tried. |
| P3-themes | PASS | Night and Day both readable on Settings and History; set back to Day. Shots q2-q4. |
| P3-ws-intercept | FAIL | wss:// /ws: message held, edited to "changed", lab received "changed". Plain ws://127.0.0.1:8000/ws with WebSocket hold on: nothing held, "hello" reached the lab directly (1 of 1). Same cause as G8. Shots 122-125. |
| P3-zoom200 | PASS | Ctrl++ to the largest step (about double, percentage label not read) reflows without overlap on Dashboard and Settings; Ctrl+0 returns to 100%. Shots p6, p7, q5, q6. |
| P3-keyboard | PARTIAL | Tab shows a visible focus ring; Ctrl shortcuts work. A full task by keyboard alone was not tried. Shots p5, q6. |
| P3-counts | PASS | Dashboard "31 recorded" and History "31 exchanges" after traffic stopped. Shots p3, p4. |
| Extra: Gemini | PASS | Outside the gate. Antigravity models through the user's local aegis-agy bridge, added as an OpenAI-compatible model. It proposed lab requests, nothing was sent before approval, it found the reflected XSS on /search, and saw the password and cookies only as references. The Antigravity agent entry itself is NOT TESTED. |

## Failures

### F1. Plain ws:// WebSockets are neither recorded nor held (G8, P3-ws-intercept). High

- **Steps:** open `http://127.0.0.1:8000/ws-page` in the Aegis Chromium or Firefox. Then turn on Intercept, WebSocket, and load it again.
- **Expected:** `/ws` in History with its messages; with hold on, the message waits.
- **Actual:** only a `CONNECT 127.0.0.1:8000` row with no WebSocket tab. With hold on, "hello" still reached the server. `wss://` works for both.
- **How often:** recording 3 of 3 (Chromium 2, Firefox 1); hold 1 of 1.
- **Likely cause:** browsers tunnel ws:// through CONNECT, and Aegis passes a tunnel that is not TLS without reading it.
- **Log:** lab `11:54:11 8000 ws b'hello'` while hold was on; nothing in aegis.log.
- **Workaround:** use wss:// where the target offers it.

### F2. Claude Code cannot start in Aelo (G15). High

- **Steps:** install `@agentclientprotocol/claude-agent-acp`, pick Claude Code in Aelo, send any message.
- **Expected:** an answer.
- **Actual:** "The agent's network could not be set up (pasta: Couldn't switch to pasta namespaces: Operation not permitted)."
- **How often:** 3 of 3.
- **Likely cause:** outside Aegis, pasta gives the same error on a bwrap sandbox made with `--dev /dev` and works without it. Aegis's own arguments were not seen.
- **Log:** journal `pasta: Couldn't switch to pasta namespaces: Operation not permitted`; nothing in aegis.log.
- **Workaround:** connect Claude Code from outside through aegis-mcp (G5 and G6 pass).

### F3. CONNECT rows are exported with a broken address (G7). Medium

- **Steps:** export History with a CONNECT row as HAR, then import it into another project.
- **Expected:** the same exchanges.
- **Actual:** the HAR URL is `https://127.0.0.1:8000127.0.0.1:8000`; after import, the host is wrong and the path is `/`. The Dashboard and Site map show the same doubled host, and the Site map lists an `https://127.0.0.1:8000` that does not exist.
- **How often:** 3 of 3 CONNECT rows; the other 20 rows matched.
- **Log:** `traffic imported format=HAR imported=23 skipped=0`.
- **Workaround:** ignore or remove CONNECT rows.

### F4. Follow redirect never works (N2). Medium

- **Steps:** Repeater, send `GET /redirect`, press Follow redirect.
- **Expected:** one request to `/landing`.
- **Actual:** "invalid args `exchangeId` for command `repeater_follow`: command repeater_follow missing required key exchangeId". Nothing is sent.
- **How often:** 2 of 2, in an old tab and a new one.
- **Log:** nothing in aegis.log.
- **Workaround:** request the new address by hand.

### F5. A fixed issue stays Open and High after a rescan (N4). Medium

- **Steps:** find the reflected issue, make the lab encode the value, run Active scan GET history again.
- **Expected:** "Not found in last scan".
- **Actual:** still Open, High, Firm. The rescan added the harmless encoded text to the same issue as an "Information, Tentative" occurrence, which appears to keep it open.
- **How often:** 2 of 2.
- **Workaround:** check the occurrences by hand.

## Other problems, outside the test IDs

| Problem | Severity | Seen |
|---|---|---|
| Scrolling past the end of a long Aelo chat moves the whole app out of view and leaves a blank window. It was also found displaced after approvals, which hid cards still waiting. Scrolling far up brings it back. | High | 2 of 2 by scrolling, 2 of 2 approval rounds |
| Aelo stops with "stopped after 8 steps without a final answer" while approvals are waiting, so another message or approval is needed. | Medium | 1 of 1 |
| "Preview the selected exchange" shows its result in a box one line tall. | Medium | 2 of 2 window sizes |
| A loopback bridge to a cloud model counts as "Local", so "Allow cloud models" does not cover it. | Note | - |
| Aelo shows raw Markdown, and its chat is empty after a restart. | Low | - |
| The proxy is off after switching to another project and back. | Low | 1 of 1 |
| aegis-oob listens on all network interfaces for DNS, HTTP and HTTPS. | Note | - |

## Five most useful improvements (opinion)

1. Read ws:// inside CONNECT tunnels, and warn when a tunnel cannot be read or held.
2. Keep Aelo's scrolling inside its own panel, and pin waiting approvals where they cannot scroll away.
3. Add an opt-in, per-project mode that sends low-risk in-scope requests on its own, with limits and a Stop button, and still asks for logins, writes, secrets and attack payloads. The user asked for this. Also offer "Approve all" for a batch.
4. Check the agent sandbox when an agent is listed, so it says "Found, but cannot start here" and why, before the first message.
5. Write failed commands to aegis.log. F2 and F4 left nothing there.
