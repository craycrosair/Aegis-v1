# ADR-0005: MCP as a stdio bridge to the running app

Status: accepted

## Decision

Claude Code launches `aegis-mcp` over stdio. The bridge forwards typed messages
over a user-only Unix socket to the desktop app, where permissions are enforced.
SDK: `rmcp`.

## Rejected

- **Streamable HTTP on localhost inside the app.** Reachable by other local
  users and by browsers (CSRF, DNS rebinding); needs token management.
- **Standalone MCP server opening the project database.** A second engine that
  could drift from or bypass the app's checks.
- **Headless daemon.** Would allow testing with no visible window.

## Consequences

The app must be running for agent use. Windows later needs a named pipe in place
of the Unix socket.
