# Aegis information architecture

Status: proposed by Claude on 15 December 2026. It works inside the accepted decisions:
D18 (Aelo panel on the right, closed by default, Ctrl+L), D19 (every tool its own top-level
tab, no Guided/Expert switch), D20 (project start-up, landing on Target), D10 and D11
(approvals bound to the request digest, scope gate always applies). Nothing here reopens them.

## How testers work, and what the structure must serve

A web engagement moves through five stages, and testers loop between them many times an
hour:

1. **Set up:** open or make a project, define scope, start the proxy, trust the CA, open a
   browser.
2. **Discover:** browse the application through the proxy, crawl, import API definitions;
   the site map fills in.
3. **Test:** pick a request and work on it by hand (Repeater), with payloads (Intruder), as
   other users (Access), or for token quality (Sequencer). Most time is spent here.
4. **Analyse:** scanner findings, the traffic every tool sent (Logger), requests set aside
   (Organizer), notes and highlights.
5. **Report:** confirm findings with evidence and export.

Two things cut across every stage: **utilities** that work on any text (Decoder, Comparer)
and the **workspace** itself (projects, agents, settings).

Burp orders its tabs by when each tool was added; Caido uses a sidebar grouped by function
(feature inventory, "Workspace and UX"). Aegis keeps D19's top-level tabs, so a Burp user
finds everything in one row, and orders and groups them by the stages above, so the bar
reads as the engagement does.

## The shell

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Top bar   Aelo·Aegis │ Project ▾ │                 Go to… Ctrl K │ Aelo Ctrl L│
├──────────────────────────────────────────────────────────────────────────────┤
│ Tool bar  Dashboard │ Target Proxy Crawl │ Repeater Intruder Access Session   │
│           Sequencer │ Scanner Logger Organizer │ Decoder Comparer │ Projects …  │
├──────────────────────────────────────────────────────────┬───────────────────┤
│ Sub-tabs (Target: Site map, Scope; Proxy: Intercept, …)   │                   │
│                                                          │  Aelo panel (D18) │
│ Open tool: tables, editors, split panes                  │  closed by default│
│                                                          │                   │
├──────────────────────────────────────────────────────────┴───────────────────┤
│ Status bar  Agent channel · Project · Scope · Proxy/intercept · Aelo · ver.  │
└──────────────────────────────────────────────────────────────────────────────┘
```

| Region | Holds | Rule |
|---|---|---|
| Top bar | Aelo and the product name, the project switcher, Go to (palette), the Aelo button with pending approvals | Nothing else; it is the same on every screen |
| Tool bar | The top-level tool tabs, in five groups | One tab stop; arrows move between tools; groups are separated, not labelled, to save space |
| Sub-tabs | A tool's own views | WAI-ARIA tabs; restored per project |
| Main pane | The open tool | Tools that hold work (Decoder, Comparer, Access, Intruder, Scanner, Crawl, Sequencer, Organizer) stay mounted so their work survives a tab change |
| Aelo panel | The assistant (D18) | Right side; never covers an intercept decision or an approval card |
| Status bar | Always-visible state (master plan principle 4) | Each item names its state in words, not colour alone |

## Tool order and groups

| Group | Tabs | Stage | Needs a project |
|---|---|---|---|
| Overview | Dashboard | all | no (shows "No project open" with the next step) |
| Discover | Target (Site map, Scope), Proxy (Intercept, HTTP history, Match and replace, Proxy settings), Crawl | set up, discover | yes |
| Test | Repeater, Intruder, Access, Session, Sequencer | test | yes |
| Analyse | Scanner, Collaborator, Logger, Organizer | analyse, report | yes |
| Utilities | Decoder, Comparer | any | no |
| Workspace | Projects, Agents, Settings | any | no (Settings shows the app-level sections without a project) |

Changes from 0.10.0: the groups and the order above (Crawl moves beside Proxy; Access beside
Intruder; Scanner opens the Analyse group), Settings no longer needs a project, and four tools
get their own icons (Sequencer, Comparer, Organizer, Decoder). A tab still appears only once its
tool ships, as D19 requires. Future tools take their place by stage: WebSockets history is a Proxy
sub-tab; Findings with evidence, and Reports, join Analyse; Workflows and Plugins join
Workspace when they ship.

Session (session-handling rules, macros and the cookie jar) was added by the feature thread
after this was written. It sits in Test beside Access, because both decide which identity a
request is sent with. It moves Scanner to tenth place, out of reach of Ctrl+1 to Ctrl+9;
Scanner stays one Ctrl+K search away.

Collaborator (the out-of-band client, ADR-0038) was added by the feature thread on 20 December.
It sits beside Scanner in Analyse, because its callbacks are evidence of blind issues. WebSockets
did not become a Proxy sub-tab after all: recorded messages and replay live in the WebSocket tab
of the upgrading exchange in HTTP history and Logger, and holding WebSocket messages is one of
the three choices in Intercept's Hold group. Both places keep a message beside the handshake it
belongs to.

The order above is the default. Since 20 December the operator can reorder tools within their
stage and hide tools in Settings, Tool bar (E4). Stages stay in this order and keep their
dividers, so a customised bar still reads from discovery to reporting. Dashboard, Projects and
Settings cannot be hidden, and every hidden tool stays in Ctrl+K.

## Getting anywhere

### Keyboard map

One registry (`ui/shortcuts.ts`) defines every global shortcut; the palette, tooltips and the
shortcut sheet all read it, so a shortcut is never shown in one place and missing in another.

| Keys | Action |
|---|---|
| Ctrl+K | Go to: the command palette |
| Ctrl+L | Open or close Aelo (D18) |
| Ctrl+1 … Ctrl+9 | The first nine tool tabs, in bar order |
| Ctrl+, | Settings |
| Alt+← | Back to the previous tool (after a "Send to" jump, for example) |
| Ctrl+/ or F1 | The keyboard shortcut sheet |
| Esc | Close the palette, the sheet, a menu or Aelo, and return focus |
| Shift+F10 or the Menu key | Open the context menu of the focused row, where one exists |
| Ctrl+Enter | Send (Repeater) or forward (Intercept), as today |
| Arrows, Home, End | Move within tables, tabs, the tool bar and menus |

Shortcuts are ignored while focus is in a text field, except Ctrl+K, Ctrl+L, Ctrl+/ and Esc, so
typing in an editor never switches tools.

### Command palette (Go to)

The palette is the one place that reaches everything. It lists, in sections:

1. **Tools and views:** every tool and sub-tab ("Proxy: HTTP history", "Target: Scope").
2. **Actions:** open Aelo, switch theme (Night, Day, match the system), change density,
   turn guidance on or off, show keyboard shortcuts, go back.
3. **Projects:** open any active project by name.
4. **Settings:** each settings section by name and keyword.
5. **Search:** when a project is open and the query has three or more characters, "Search
   HTTP history for …" opens Proxy, HTTP history with that full-text search applied (the
   engine's own `history_query`; the palette sends nothing itself).

Matching is case-insensitive over the label and keywords, best match first. Unavailable entries
(a project tool with no project open) are listed with the reason and cannot be picked, so the
palette never pretends a tool is ready. The palette is a dialog with a combobox and a listbox,
as today.

### Universal search, staged

Search grows with the engine, never ahead of it:

| Stage | Scope | Status |
|---|---|---|
| 1 | Places, actions, projects, settings, and a jump into HTTP history full-text search | Built in this work |
| 2 | Inline results from history (top matches shown in the palette) | Needs a bounded `history_query` call from the palette; planned |
| 3 | Findings, Organizer items, notes and tags | Needs those queries to accept text; planned with the Findings tool |
| 4 | Project-wide search with saved, watched searches (feature inventory gap 10) | Engine work, M5 |

## Moving work between tools

"Send to" is how a tester moves a request from where they found it to where they test it.

- **Where:** the History and site map detail bar shows the most common action, Send to
  Repeater, as a button, and the rest in one "Send to" menu (Access, Intruder, Scanner,
  Sequencer, Comparer, Organizer). The same menu opens with Shift+F10 on the focused row.
- **Feedback:** every Send to either lands on the target tool or shows a toast that says what
  failed. None fails silently.
- **Return:** Alt+← goes back to the tool you came from, with its sub-tab and selection intact.

## Findings and evidence

A finding links to the exchange it came from (`ScanIssue.exchange_id`). The Scanner detail pane
shows that exchange's request and response inline and offers Send to Repeater, so confirming a
finding never needs a search. When the Findings tool ships (master plan screen inventory), it
inherits this pattern.

## Remembered state

Kept in the webview's local storage under one versioned key (`aegis.ui.v1`). It holds UI state
only: theme, density, guidance, the Aelo panel's width, and per project the open tool and the
Proxy and Target sub-tabs. It never holds captured data, secrets, scope rules or anything the
engine owns. Clearing it resets the interface and loses no work.

| State | Scope | Restored when |
|---|---|---|
| Theme, density, guidance | app | the app starts |
| Aelo panel width | app | the panel opens |
| Open tool, Proxy sub-tab, Target sub-tab | per project | that project opens |

## Guidance layer

As set in the design philosophy: on by default, switchable, never hides a control.

- **Dashboard, "First engagement":** four steps that tick themselves from real state: scope has
  an include rule; the proxy is running; traffic is recorded; scanner findings reviewed (at
  least one scan has produced findings). Each step has the action that completes it.
- **Hints:** the existing `Hint` blocks show only while guidance is on.
- **Errors:** always explain themselves, guidance or not.

## Status bar

| Item | Shows | Why |
|---|---|---|
| Agent channel | Listening, disabled or error | An agent can act only through it |
| Project | Name, or "No project" | Where traffic is recorded |
| Scope | "Scope: N include rules", or "Scope: none, nothing will be sent" | The safety frame, always visible |
| Proxy | Address or "Stopped"; "intercept on, N held" | Red means act: held traffic waits on the tester |
| Aelo | "N approvals waiting" when there are any | Approvals must not be missed |
| Version | Version | Support |
