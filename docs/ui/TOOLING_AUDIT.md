# UI tooling audit

Date: 2026-12-09. Scope: the UI workstream (`docs/ui/`). Nothing here touches the
Rust workspace, the Tauri configuration or the SEC-1 work in the working tree.

## Already present (not changed)

| Item | Where | Use in the UI workstream |
|---|---|---|
| `frontend-design` skill | `~/.claude/skills/frontend-design` | Design direction. `SKILL.md` is byte-identical to `frontend-design` v1.1.1 in the `claude-plugins-official` marketplace (checked with `diff`). |
| `ui-ux-pro-max` skill | `~/.claude/skills/ui-ux-pro-max` | Reference only. Its palettes and fonts were not adopted; Aegis uses its own neutral tokens. |
| `a11y-audit`, `wcag-accessibility-audit` skills | `~/.claude/skills/` | Checklists for WP-UI-5. |
| `accesslint` plugin 0.10.3 (`accesslint/skills`) | user scope | Its engine, `@accesslint/core` 0.21.0, ran in WP-UI-7 through `e2e/a11y-scan.mjs` (injected into the served build with the mocked IPC, which `audit_live` on a bare URL cannot do). Nothing was installed. |
| `web-design-guidelines` plugin 0.6.0 (`mrclrchtr/skills`) | user scope | Review of the finished screens. |
| `pr-review-toolkit`, `code-simplifier`, `claude-security` (synced) | claude.ai | Reviews before merge. |
| Ten project skills | `.claude/skills` | Unchanged. None applies to frontend-only work; `aegis-ipc-mcp-review` applies if a Tauri command, capability or CSP is ever touched, and the UI workstream does not. |

## Installed in this workstream

| Item | Source | Why | Notes |
|---|---|---|---|
| `playwright-core` 1.65.2 (devDependency of `apps/desktop`) | npm, Microsoft; exact pin, integrity in `package-lock.json` | Drives the built frontend for behaviour, keyboard, overflow, CSP and screenshot checks (`npm run e2e`). | Uses the system Chromium (`/usr/bin/chromium` 156). **No browser download**, no `@playwright/test` runner, no MCP server. `npm install` reported 0 vulnerabilities. |

## Considered and not installed

| Item | Decision |
|---|---|
| Official `frontend-design` plugin | Not installed. The identical skill is already available; a second copy would register the same skill name twice. |
| `@playwright/test` and a Playwright MCP server | Not needed. A 200-line Node script with `node:assert` covers the checks without a test runner, a browser download or a second server. |
| Context7 MCP | Not needed now. The stack is pinned (React 19.3, Vite 8, Tauri 2.13) and nothing in WP-UI-1 to 4 needed a library lookup. Revisit if a charting or table library is proposed. |
| Superpowers | Not needed. The work packages here already follow plan, build, verify. |
| Community skill collections | Not installed, per the brief. |
| Icon or component libraries (lucide, Radix, shadcn) | Not added. Icons are a 30-path inline set (`src/ui/Icon.tsx`); the primitives are about 650 lines. Fewer dependencies in a security tool, and the CSP forbids runtime-injected styles that some libraries rely on. |

## Unavailable

- `ffmpeg` / `ffprobe` are not installed and `sudo` needs the owner's password. The reference recording was read by playing it in headless Chromium and saving 24 evenly spaced frames (a throwaway script outside the repository).
- `webkitgtk-webdriver` (needed for WP-4 P9, driving the real Tauri window) is still missing. The e2e checks therefore run in Chromium against the built frontend, not in WebKitGTK inside the Tauri shell.

## Delegation

`agy` was **not** used in WP-UI-0 or WP-UI-1. It **was** used for the Settings restructure. The primitives (tokens, split pane, table, tabs) had to settle first, and a brief written against moving primitives would have cost more to review than to write. It is the intended route for later UI sub-tasks, through `scripts/agy-delegate.sh` with the skill files named in the brief.

## WP-UI-7 additions

No package was added. `e2e/a11y-scan.mjs` loads `index.iife.js` from the plugin's existing npx cache (`ACCESSLINT_CORE`), `e2e/a11y.mjs` uses `playwright-core` as before. Orca 51.1, speech-dispatcher with espeak-ng and AT-SPI were already installed and were run in a private D-Bus session and Xvfb display, then stopped.
