# Aegis design system

Source of truth: `apps/desktop/src/design/tokens.css` (tokens) and
`apps/desktop/src/styles.css` (components). Components live in
`apps/desktop/src/ui/`.

## Identity

Interim neutral theme (owner, 2026-12-14: "make the app perfect with basic theme
and ui after that we make the apps logo, ui and ux and theme"). Plain greys and
one system-like blue that means *interactive or selected*. Amber is kept for
caution only (a risky scope setting). No artwork, no gradients, no glass; depth
is a one-notch change in surface colour and a 1px border. Dark by default; the
light palette applies when the desktop asks for it (`prefers-color-scheme`).
The product logo, mascot and final theme are later work (M2) and replace this.

The app icon is a plain text-mark drawn by `scripts/make-icons.py`: the word
"Aegis" in Inter Bold on a neutral rounded square, and the letter "A" alone below
48 px, where the word is not legible.

## Tokens

| Group | Tokens |
|---|---|
| Surface | `--bg-app`, `--bg-sidebar`, `--bg-topbar`, `--bg-surface`, `--bg-raised`, `--bg-code`, `--bg-hover`, `--bg-active`, `--bg-selected` |
| Text | `--text-primary`, `--text-secondary`, `--text-tertiary`, `--text-on-accent` |
| Accent | `--accent`, `--accent-hover`, `--accent-dim`, `--accent-text`, `--border-focus` |
| Caution | `--caution`, `--caution-bg`, `--caution-border`, `--caution-text` |
| Status | `--status-ok`, `--status-error`, `--status-muted`, `--bg-error`, `--border-error`, `--border-ok`, `--text-error` |
| Type | the desktop's own sans and mono (`system-ui`, `ui-monospace`, DejaVu fallbacks); 11 / 12 / 13 / 15 / 20 px. No web font is bundled (CSP `font-src 'self'`). |
| Space | 4px grid: 4, 8, 12, 16, 20, 24, 32 |
| Size | control 28px, table row 26px, top bar 44px, status bar 26px, sidebar 208px (52px collapsed) |
| Motion | 120 ms and 180 ms, one easing; 0 ms under `prefers-reduced-motion`. Used only for hover and the sidebar width. |

### Contrast (computed, WCAG 2.x relative luminance)

| Pair | Dark | Light |
|---|---|---|
| primary on surface | 11.5 | 16.8 |
| secondary on surface | 6.9 | 8.8 |
| tertiary on surface, sidebar, app and code (lowest) | 5.7 | 5.3 |
| tertiary on selected row | 4.9 | 4.9 |
| accent text on active | 5.5 | 5.8 |
| white on accent button | 5.2 | 6.0 |
| caution text on caution background | 7.3 | 6.3 |
| error text on error background | 7.1 | 6.0 |
| error and ok text on surface | 4.8 / 5.9 | 5.4 / 5.3 |
| HTTP syntax colours on code background (lowest) | 5.8 | 4.7 |
| input outline against surface (non-text) | 3.4 | 3.9 |

All text pairs clear 4.5:1; non-text boundaries clear 3:1. In the dark theme the
focus ring uses `--accent-text`, because `--accent` is under 3:1 there.

## Components

| Component | File | Notes |
|---|---|---|
| `Icon` | `ui/Icon.tsx` | 30 stroke icons, `aria-hidden`; the button carries the name. |
| `Hint` | `ui/primitives.tsx` | Beginner guidance. Rendered only in Guided mode. |
| `EmptyState` | same | Icon, one sentence on why it is empty, one action. |
| `Tabs` | same | WAI-ARIA tabs: arrows, Home, End, one tab stop. |
| `SplitPane` | same | Draggable and keyboard separator (`role="separator"`, arrows, Home, End). Size is a CSS variable set through the DOM, which the strict `style-src` allows. |
| `DataTable` | `ui/DataTable.tsx` | Dense, sticky header, one tab stop, Up/Down/Home/End selection, selected row marked by fill and an accent edge (not colour alone: `aria-selected`). |
| `HttpView` | `ui/HttpView.tsx` | Raw HTTP with line numbers and syntax colour. Builds React text nodes only; no HTML parsing, so hostile captures cannot inject markup (unit-tested). |
| `CommandPalette` | `ui/CommandPalette.tsx` | Ctrl+K, combobox/listbox. |
| Buttons, inputs, badges, notices, kv-list, form panels | `styles.css` | Class names unchanged from WP-2 so existing views keep working. |

## Interaction contracts

- Ctrl+K go-to; Ctrl+B collapse the sidebar; arrows in tables, tabs and splitters.
- Guided / Expert is a presentation switch only (stored in `localStorage` as `aegis.ui.mode`). It hides explanations; it never hides or disables a feature.
- No confirmation dialog is added for anything reversible. Existing destructive flows (archive, delete a project) keep their inline confirmations.
- At 900px and below the sidebar becomes an icon rail on its own. Collapsed labels stay as the accessible name.

## Accessibility contracts (WP-UI-7)

- Selected, current or pressed state is always carried by an attribute (`aria-current`, `aria-selected`, `aria-pressed`) and, under forced colours, by a Highlight fill plus bold, underline or border, never by an accent colour alone. New components with such a state add themselves to the `@media (forced-colors: active)` block at the end of `styles.css`.
- Focus: one 2px ring (`:focus-visible`) everywhere; no `outline: none` without an equivalent. Dialogs return focus to their opener; choosing a section or destination moves focus to the new content's heading or the main pane; deleting the focused element moves focus to a stable heading.
- A button group in a list (Settings sections) is one tab stop and moves with arrows.
- `EmptyState` takes the heading level that follows the heading above it; no landmark is nested inside `main` (hints are `role="group"`).
- Controls that repeat in a table are told apart by `aria-describedby` on their row, not by changing the visible name.
- `aria-controls` is set only when the target exists.
- Verification: `npm run e2e:scan` (rule engine), `npm run e2e:a11y` (behaviour, zoom, forced colours).
