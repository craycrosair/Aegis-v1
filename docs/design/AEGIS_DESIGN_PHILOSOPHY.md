# Aegis design philosophy

Status: proposed by Claude on 15 December 2026 for the design mandate of the same day. It
adds to the approved decisions; where it touches one, it says so and does not change it.

## The idea in one line

**Aegis is an instrument, not a dashboard.** A tester spends eight hours a day reading HTTP.
Everything on screen either helps them read, decide or act on traffic, or it is not there.

Personality lives at the edges, as the master plan already says: in the ink-and-electric-blue
colour world and in Kiro, the white companion who keeps watch. It never lives inside a table,
an editor or a report.

## Where the principles come from

The mandate names five products to learn from. Aegis takes one discipline from each, not
their look.

| From | What Aegis takes | How it shows in Aegis |
|---|---|---|
| Apple | Consistency as a contract | One component per job, the same states everywhere, every control the same height in a row, no one-off styles |
| Anthropic | Clarity and honest conversation | Plain words, problems first, no claim that something happened before it did; Kiro speaks like a careful colleague |
| OpenAI | Intelligence in context | Kiro sees what is open and selected, and offers a next step there; it never takes over the screen |
| Google | Accessibility as engineering | Contrast tested in CI for both themes, full keyboard operation, screen-reader names, forced colours, 200 % zoom |
| Linear | Speed through the keyboard | One palette that reaches every place and action, a key for every frequent action, instant navigation, remembered state |

## Principles

These extend the six principles in the master plan's UI section (data first, one window,
every action has a key, state you can see, red means act, no dead ends). They are the tests a
screen must pass.

1. **The data is the interface.** Tables and editors get the space; chrome is thin and quiet.
   Default density is compact: 26 px rows, 28 px controls, 12 to 13 px text, monospace for
   anything a tester copies. Decoration that costs a row of data is removed.

2. **One signal at a time.** Electric blue is the only brand fill, and a screen has one primary
   action. Red is reserved (master plan principle 5): critical and high severity, intercept
   holding traffic, destructive confirmation, approvals waiting. Everything else is ink and
   text.

3. **State you can see, never state you must remember.** Project, scope, proxy, intercept,
   Kiro's pending approvals and the agent channel are always in view. The open tool and its
   sub-tabs come back when the project reopens.

4. **Every action has a key and a place.** Each action lives where its data is (a button or a
   context menu on the row), has an entry in the command palette, and, when it is frequent, a
   shortcut that the palette and the tooltip both show.

5. **Honest by construction.** A control exists only if it works. Loading says what it is
   waiting for, empty says what to do next, errors say what failed and where. No mock,
   sample or demo data ever appears as real. A feature that is not built has no tab.

6. **Safety is the frame, not an interruption.** The scope gate is visible in the status bar
   and named where it applies ("Only in-scope traffic is held"). Anything Kiro or an agent
   would send waits on an inline approval card bound to the request digest (D10, D11). Modal
   walls are kept for irreversible acts only.

7. **Guidance is a layer, not a mode.** Explanations, progress through the first engagement
   and concept notes can be turned off; no control is ever hidden by that switch. This is how
   the mandate's Guided and Professional modes fit D19 (see "Two experiences, one tool").

8. **Motion explains a change, then gets out of the way.** 120 to 180 ms, one easing, used for
   panels opening and state changes. Off under reduced motion. Kiro's breathing and blinking
   belong to Kiro alone.

9. **Calm under load.** 100,000 rows scroll like 100. Lists are virtualised, polls are bounded,
   and the interface never blocks on the engine.

## Two experiences, one tool

The mandate asks for a Guided Mode and a Professional Mode that share the same capabilities
and security boundaries. D19 (accepted 14 December) removed the Guided/Expert switch because
it hid controls and split the product in two. The reconciliation, recorded here and not a
change to D19:

- **Professional** is the product itself: every tab, every control, keyboard-first, dense.
  There is no separate professional UI.
- **Guided** is the *Guidance* layer over the same screens, on by default for a new install
  and switched in Settings, General or from the palette. It adds and never removes:
  - the `Hint` explanations beside controls;
  - concept notes in empty states and in Kiro's suggestions;
  - helpful error explanations, which are shown whatever the setting.
- Both share one set of components, one scope gate and one approval model. Turning Guidance off
  changes what is explained, never what can be done.

## Kiro in the product

Kiro is the companion who keeps watch (ADR-0032, master plan "Brand idea").

- **Where Kiro appears:** the top-bar button, the assistant panel, the start screen, empty
  states that start a workflow, and the launch error screen. Mood matches the moment: idle,
  content when the panel is open, curious when approvals wait, worried on failure.
- **Where Kiro never appears:** inside tables, editors, request or response views, or reports.
- **How Kiro speaks:** first person, plain, short; problems before greetings; never says an
  action happened before it did; names the rule where it applies.
- **What Kiro can do:** read and explain what is open, propose a next test, draft a finding;
  any send or configuration change waits on an approval card, and the scope gate applies after
  approval (D10, D11). Kiro is useful without being in the way: the panel is closed by default
  (D18) and nothing requires it.

## What Aegis avoids

From the mandate, made testable:

- No gradient except the start-screen backdrop and the app-icon tile; no glass or blur.
- No card wider or taller than its content needs; no "stat tiles" that show a number without
  a next action.
- No animation that is not a state change; no spinner where words and a progress bar fit.
- No colour as the only signal; no icon without a name.
- No new runtime dependency for a visual effect.

## Copy

- Sentence case everywhere. Buttons name the outcome ("Start proxy", "Send to Repeater").
- An ellipsis means another step follows ("Delete project…").
- Errors: what failed, where, and what to do ("The proxy could not start: port 8080 is in use.
  Try 8081.").
- Numbers carry units and are honest about estimates.

## Decisions of 20 December 2026: a flow that just happens

The user tried 0.10.0 and asked for three things: remove the fake examples, remove the setup
steps, and make the transitions smoother. They also gave the design full creative freedom, with
Claude, Apple and Google products as the bar. These decisions follow from that.

1. **No sample data anywhere.** A field is empty until the operator fills it. No placeholder
   shows a host, a URL, a request, a token, a cookie or a name, because a reader can mistake one
   for data that is already there. A placeholder may only instruct ("Search URLs, headers and
   bodies"), and any format help goes under the field as a hint. Sequencer no longer starts
   with a request; it says it needs one.
2. **No forced setup steps.** The three-step wizard and the first-engagement checklist are
   gone. The start screen is one form: a project name and the first target in one field, which takes a
   host, an address or a URL, with `*.` for subdomains (`ui/target.ts`). Start creates both and
   lands on HTTP history. A project with no target lands on its scope. An opened project goes
   where it was left, or to its traffic.
3. **The proxy starts itself.** Once a project has a target, the proxy starts on 127.0.0.1:8080.
   It does this once per project per session, so a proxy stopped by hand stays stopped. If it
   can't start, a notice says why and where to change the port.
4. **The certificate is offered when it matters.** While the proxy runs without a usable
   certificate, the traffic screens and the Dashboard offer **Create certificate**, kept in the
   desktop keyring, or **Unlock**. The passphrase route stays in Proxy settings. Nothing asks
   for it before then.
5. **Land on live traffic.** Empty history offers **Open Chromium** or **Open Firefox** through
   the proxy, on the first target, so the next thing the operator sees is their own requests
   arriving.
6. **The Dashboard is live, not a guide.** It shows the newest traffic, the recorded count
   (`project_summary`), findings by severity and the scope, read from the engine while it is
   open. It holds no "next step" and no ticks.
7. **Motion explains a change and nothing else.** The workspace after the start screen, each
   tool as it is shown, the Kiro panel, first results and notices enter over 160 ms with a 4 px
   rise. Motion tokens go to zero under reduced motion, and every entrance is switched off there
   as well.
8. **Setup is optional, never in the way** (the user's correction the same day: "setup steps
   are optional, but it is needed"). One form and **Start** stay the fast path. **Set up step by
   step** on that form, **Set up** on the Dashboard, **Open setup** in Settings, Project, and "Set
   up this project" in Ctrl+K all open the same screen (`views/SetupView.tsx`). It has five
   steps: scope, the proxy listener and its port, the certificate (keyring or passphrase), a
   browser through the proxy, and request limits. The steps can be taken in any order, and any of
   them skipped or left. Each step's mark comes from the engine's own state, so reopening setup
   shows where things stand, and nothing is stored about the setup itself. The proxy still
   starts by itself and the certificate is still offered when HTTPS needs it, so skipping setup
   costs nothing. No field in it is pre-filled or shows sample data.
