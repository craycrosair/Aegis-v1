# Aegis design system

Source of truth: `apps/desktop/src/design/tokens.css` (tokens),
`apps/desktop/src/styles.css` (shell and components), `apps/desktop/src/kiro/`
(mascot and panel) and `apps/desktop/src/tools/workbench.css` (Decoder and
Comparer). Shared components live in `apps/desktop/src/ui/`.

The Day theme, density, the severity, diff and highlight tokens, contrast for both themes, and
the shell components added in December 2026 (preferences, toasts, menu, shortcut sheet,
grouped palette, checklist, Kiro panel edge) are documented in
[`docs/design/AEGIS_DESIGN_SYSTEM.md`](../design/AEGIS_DESIGN_SYSTEM.md). Everything below
still holds; the contrast table below is for Night.

## Identity

Kiro is the theme (ADR-0032, D15). Kiro is the owner's Elvyn mascot drawn
white: a white body with an ink outline, a blue collar and blue-rimmed eyes. It
is an original drawing on a 64 by 64 grid; the paths are in
`src/kiro/mascot.ts` and nowhere else. The app renders Kiro with
`KiroMascot.tsx`, and `scripts/make-icons.py` reads the same paths to draw the
app icon, so the icon and the UI cannot drift apart.

The palette is dark only (`color-scheme: dark`): near-black ink surfaces, one
electric blue for brand and interaction, a lighter violet for accent text,
amber for caution, red for errors and green for success. Depth is a one-notch
change in surface colour and a 1px border. The only gradients are the start
screen backdrop and the app icon tile; the only glow is Kiro's.

| Role | Colour |
|---|---|
| Page (`--bg-app`) | `#0A0A0E` |
| Surface | `#131419` |
| Raised | `#1B1C23` |
| Hover | `#24252E` |
| Border | `#262833` |
| Primary text | `#EDEDF3` |
| Brand blue (`--accent`, `KIRO_BLUE`) | `#1B00FF` |
| Accent text | `#A7A0FF` |
| Kiro sheen (`--kiro-sheen`, `KIRO_RIM`) | `#4A38FF` |
| Caution | `#F2C46D` |
| Error | `#FF7A86` |
| Success | `#6FE3B8` |

Kiro has six moods, each a set of eyes: `idle`, `content`, `curious`, `sleepy`,
`focused` and `worried`. The shell uses `idle` in the top bar, `content` when the
panel is open, `curious` when actions wait for approval and on the new-project
form, and `worried` on the launch error screen. Kiro is decorative
(`aria-hidden`) unless a `label` is passed.

### App icon

`python3 -I scripts/make-icons.py` writes `src-tauri/icons/` (16 to 1024 px and
`icon.png`): a rounded tile with a radial blue gradient (sheen to brand blue to a
deep edge), a soft white glow, then Kiro in white with the `content` eyes. The
ink outline is drawn from 32 px up; below that it would fill the shape. Shapes
are supersampled (8x at 64 px and below, 4x above) with Pillow only.

## Tokens

| Group | Tokens |
|---|---|
| Surface | `--bg-app`, `--bg-sidebar` (tab bar), `--bg-topbar`, `--bg-surface`, `--bg-raised`, `--bg-code`, `--bg-hover`, `--bg-active`, `--bg-selected`, `--backdrop` |
| Text | `--text-primary`, `--text-secondary`, `--text-tertiary`, `--text-on-accent` |
| Accent | `--accent`, `--accent-hover`, `--accent-dim`, `--accent-text`, `--border-focus` |
| Kiro | `--kiro-sheen`, `--kiro-glow`, `--kiro-panel-width` (400px) |
| Caution | `--caution`, `--caution-bg`, `--caution-border`, `--caution-text` |
| Status | `--status-ok`, `--status-error`, `--status-muted`, `--bg-error`, `--border-error`, `--border-ok`, `--text-error` |
| HTTP syntax | `--syn-method`, `--syn-header-name`, `--syn-header-value`, `--syn-status-ok`, `--syn-status-redirect`, `--syn-status-error` |
| Type | the desktop's own sans and mono (`system-ui`, `ui-monospace`, DejaVu fallbacks); 11 / 12 / 13 / 15 / 20 px. No web font is bundled (CSP `font-src 'self'`). |
| Space | 4px grid: 4, 8, 12, 16, 20, 24, 32 |
| Size | control 28px, table row 26px, top bar 46px, tab bar 38px, status bar 26px, Kiro panel 400px |
| Motion | 120 ms and 180 ms, one easing; 0 ms under `prefers-reduced-motion`. Used for hover and the Kiro panel. |

### Contrast (computed, WCAG 2.x relative luminance)

| Pair | Ratio |
|---|---|
| primary on surface | 15.8 |
| secondary on surface | 9.0 |
| tertiary on surface, app, hover and code (lowest) | 5.7 |
| tertiary on selected row | 6.2 |
| accent text on surface | 8.0 |
| accent text on active | 7.0 |
| white on brand blue button | 8.4 |
| caution text on caution background | 9.3 |
| error text on error background | 8.4 |
| error text on surface | 7.3 |
| success text on surface | 11.7 |
| HTTP syntax colours on code background (lowest) | 8.4 |
| input outline against surface (non-text) | 3.6 |
| focus ring against app (non-text) | 8.6 |
| Kiro sheen against app (non-text, current tab underline) | 3.1 |

All text pairs clear 4.5:1 and non-text boundaries clear 3:1. Brand blue on the
page is 2.3:1, so it is never used for text or as the only mark of a state; the
focus ring uses `--accent-text`.

## Components

| Component | File | Notes |
|---|---|---|
| `KiroMascot` | `kiro/KiroMascot.tsx` | Inline SVG from `mascot.ts`; `mood`, `size`, optional `label`. |
| `KiroPanel` | `kiro/KiroPanel.tsx` | Right-side chat, model picker, approval cards. See UI_ARCHITECTURE.md. |
| `AiModelsManager` | `kiro/AiModelsManager.tsx` | Add, edit and remove models; keys go to the OS keyring through the backend. |
| `Icon` | `ui/Icon.tsx` | 30 stroke icons, `aria-hidden`; the button carries the name. |
| `Hint` | `ui/primitives.tsx` | Short guidance in a `role="group"` named "Guidance". |
| `EmptyState` | same | Icon, one sentence on why it is empty, one action. |
| `Tabs` | same | WAI-ARIA tabs: arrows, Home, End, one tab stop. Used for the Proxy sub-tabs. |
| `SplitPane` | same | Draggable and keyboard separator (`role="separator"`, arrows, Home, End). Size is a CSS variable set through the DOM, which the strict `style-src` allows. |
| `DataTable` | `ui/DataTable.tsx` | Dense, sticky header, one tab stop, Up/Down/Home/End selection, selected row marked by fill and an accent edge (not colour alone: `aria-selected`). |
| `HttpView` | `ui/HttpView.tsx` | Raw HTTP with line numbers and syntax colour. Builds React text nodes only; no HTML parsing, so hostile captures cannot inject markup (unit-tested). |
| `CommandPalette` | `ui/CommandPalette.tsx` | Ctrl+K, combobox/listbox. |
| Buttons, inputs, badges, notices, kv-list, form panels | `styles.css` | Shared class names across views. |

## Interaction contracts

- Ctrl+K go-to; Ctrl+L opens and closes Kiro (also the Kiro button in the top bar, whose tooltip names the shortcut); Esc closes Kiro and returns focus to the main pane; arrows in tables, tabs and splitters.
- Every tool is its own top-level tab (D19). There is no beginner or expert mode: nothing is hidden behind a switch.
- The Kiro panel is closed by default. While it is closed and a project is open, the Kiro button shows how many actions wait for approval.
- No confirmation dialog is added for anything reversible. Destructive flows (archive, delete a project) keep their inline confirmations. Anything Kiro would send or change waits on an approval card bound to the request digest (D10, D11).
- The tab bar scrolls sideways inside itself when the window is narrower than the tabs; tab labels stay as the accessible name.

## Accessibility contracts (WP-UI-7)

- Selected, current or pressed state is always carried by an attribute (`aria-current`, `aria-selected`, `aria-pressed`) and, under forced colours, by a Highlight fill plus bold, underline or border, never by an accent colour alone. New components with such a state (the tool tabs and the Kiro button included) add themselves to the `@media (forced-colors: active)` block at the end of `styles.css`.
- Focus: one 2px ring (`:focus-visible`) everywhere; no `outline: none` without an equivalent. Dialogs return focus to their opener; choosing a section or destination moves focus to the new content's heading or the main pane; deleting the focused element moves focus to a stable heading.
- A button group in a list (Settings sections) is one tab stop and moves with arrows.
- `EmptyState` takes the heading level that follows the heading above it; no landmark is nested inside `main` (hints are `role="group"`).
- Controls that repeat in a table or a pane are told apart by `aria-describedby` or a specific `aria-label` ("Apply to pane 2"), not by changing the visible name.
- `aria-controls` is set only when the target exists.
- Decoder and Comparer stay mounted under `hidden` so their work survives a tab change; hidden content is outside the accessibility tree.
- Kiro and agent text is rendered as text only, never as HTML.
- Verification: `npm run e2e:scan` (rule engine), `npm run e2e:a11y` (behaviour, zoom, forced colours).
