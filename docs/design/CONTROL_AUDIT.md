# Control audit: does every control do what it says?

Status: written by Claude on 20 December 2026 after the user reported that many options in
0.10.0 could not be used. The user's own list had not arrived when this was written. Each row
below says how it was found and what was done.

## How it was checked

1. **Wiring.** Every engine command the interface calls (94 in `src/api.ts`) was matched
   against three things: the command list in `src-tauri/build.rs`, the permissions in
   `src-tauri/capabilities/main.json`, and the handlers registered in `src-tauri/src/main.rs`.
   All 94 appear in all three, and nothing is registered that the interface does not use. So
   no button fails because its command is missing or not permitted.
2. **Walk.** A unit test opens a project with no traffic and visits every tool and every
   sub-tab. It records what each screen says and which controls it shows, enabled or
   disabled. The keyboard audit (`test/keyboardAudit.ts`) runs on each screen.
3. **Code read** of each disabled state, to see whether the screen says why it is disabled.

Nothing was run in the real app window: this workspace has no WebKitGTK. The user tested 0.10.0,
which predates all the design work on the branch.

## Findings

| # | What the user meets | Cause | Done |
|---|---|---|---|
| 1 | The proxy runs and the browser loads pages, but History, the site map, Scanner and Logger stay empty. Repeater, Intruder, Crawl, Sequencer, Access, Session and active scans refuse to send. | With no include rule in scope, the engine refuses every request a tool sends. The proxy passes all traffic through without recording it (ADR-0010 to ADR-0012). Only the Scope screen said so. | **Fixed.** Those nine tools now show a notice: "Nothing is in scope yet", what that means for the tool, and an **Add targets** button that opens Target, Scope. Tested in `Projects.test.tsx`. |
| 2 | The Session tab shows "Open a project in the Projects tab to use this tool" above itself while a project is open. | The view was missing from the shell's list of tools that stay mounted. | **Fixed.** The walk test now fails if any tool shows that line with a project open. |
| 3 | HTTPS sites never appear even with scope set. | Without a created or unlocked certificate, in-scope HTTPS cannot be read. The first-engagement checklist did not mention the certificate. | **Fixed.** The certificate is now offered at the moment it matters: while the proxy runs without one, the traffic screens and the Dashboard show Create certificate or Unlock. The checklist that first carried this step was removed on 20 December. |
| 4 | Export HTML, Export XML and Export Burp issues in Scanner, and Export HAR and Export Burp XML in History and Logger, seem to do nothing. | They use a browser-style download. On Linux, Tauri is reported to save such downloads straight to the Downloads folder with no notice, replacing a file of the same name. That report is from a Tauri 1 issue thread and was not verified on Aegis. | **Engine side.** Needs a command that saves the export and returns its path. The interface then says where the file went. Proposed to the research thread. |
| 5 | The Dashboard keeps showing 0 recorded exchanges while traffic is captured. | The count is read when the project opens. Re-reading it through `project_open` resets the project's handle, which a running proxy may be using. | **Engine side.** Needs a read-only refresh of the project summary. Proposed to the research thread. |
| 6 | A screen reader announced Intruder's request template as an unnamed text box. | It had no label. | **Fixed.** Found by the keyboard audit. |

## Disabled controls that already explain themselves

Each of these was checked to show its reason on the same screen:

- **Project tools with no project open:** the tool bar and the palette say "Open a project first".
- **Intercept's hold switches** while the proxy is off: "The proxy is not running" with Open Proxy.
- **Access, Run access test:** "Add requests from history first."
- **Sequencer, Start collection:** "Set the target host."
- **Open browser:** "Not installed. Install the … package."
- **Aelo with no model:** "Add a model".
- **Decoder, Apply** with empty input.
- **Match and replace, Save** with nothing changed.

## Still to check

- The user's own list of options they could not use. Each item gets a row here.
- Everything above, in a real window on a build that includes this branch. Kali runs stay
  deferred at the user's word until the app is useful to pentesters. The user's own install is
  the only real-window check available.
