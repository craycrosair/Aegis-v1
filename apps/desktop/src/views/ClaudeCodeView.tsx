// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
export function ClaudeCodeView() {
  return (
    <div className="view-container">
      <header className="view-header">
        <h1>Claude Code</h1>
      </header>

      <section className="section" aria-labelledby="section-connect">
        <h2 id="section-connect">Connect</h2>
        <p>
          Register the MCP stdio bridge in Claude Code while this window is
          running:
        </p>
        <pre className="code-block">
          <code>claude mcp add --scope user aegis -- /usr/bin/aegis-mcp</code>
        </pre>
      </section>

      <section className="section" aria-labelledby="section-tool">
        <h2 id="section-tool">Available tool</h2>
        <dl className="kv-list">
          <div className="kv-row">
            <dt>Tool</dt>
            <dd className="mono">aegis_status</dd>
          </div>
          <div className="kv-row">
            <dt>Returns</dt>
            <dd>App version, contract version, and no shared project.</dd>
          </div>
        </dl>
      </section>

      <section className="section" aria-labelledby="section-limits">
        <h2 id="section-limits">Limits</h2>
        <ul className="plain-list">
          <li>Approvals will happen only in this window.</li>
          <li>
            MCP permissions do not sandbox Claude Code, which can act with your
            user&apos;s privileges through its own shell.
          </li>
        </ul>
      </section>
    </div>
  );
}
