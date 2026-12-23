// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Outside agents (Claude Code, Antigravity, any MCP client) reach Aegis
// through the aegis-mcp bridge. They see one shared project, read-only, and
// can only propose requests, which wait for approval in Aelo's panel.
import { useEffect, useRef, useState } from "react";
import { formatError, type LoadState } from "../App";
import { agentShare, agentShared } from "../api";
import type { BridgeStatus } from "../bindings/BridgeStatus";
import type { Project } from "../bindings/Project";
import type { ProjectId } from "../bindings/ProjectId";
import { copyToClipboard } from "../ui/clipboard";
import { useFocusNext } from "../ui/useFocusNext";
import { visibleName } from "../tools/text";

const TOOLS: Array<{ name: string; text: string }> = [
  { name: "aegis_status", text: "App version, contract version and the shared project's name." },
  { name: "aegis_project", text: "The shared project's scope rules and limits." },
  { name: "aegis_search_history", text: "Search HTTP history by text, host, method or status (up to 50 rows)." },
  { name: "aegis_get_exchange", text: "One exchange in full, with secret headers masked." },
  { name: "aegis_check_scope", text: "Whether a URL is in scope. Nothing is sent." },
  { name: "aegis_propose_request", text: "Proposes a request. It waits in Aelo's panel until you approve or reject it." },
  { name: "aegis_action_status", text: "Whether a proposed request was approved, sent, failed or rejected." },
];

const CLAUDE_COMMAND = "claude mcp add --scope user aegis -- /usr/bin/aegis-mcp";
const MCP_JSON = `{
  "mcpServers": {
    "aegis": { "command": "/usr/bin/aegis-mcp" }
  }
}`;

export function AgentsView(props: {
  bridgeState: LoadState<BridgeStatus>;
  projects: Project[];
  currentProject: Project | null;
}) {
  const [shared, setShared] = useState<ProjectId | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  const { root: viewRef, focusNext } = useFocusNext<HTMLDivElement>();

  useEffect(() => {
    mounted.current = true;
    agentShared().then(
      (id) => mounted.current && setShared(id),
      (err: unknown) => mounted.current && setError(formatError(err)),
    );
    return () => {
      mounted.current = false;
    };
  }, []);

  const share = async (id: ProjectId | null) => {
    setBusy(true);
    setError(null);
    try {
      const now = await agentShare(id);
      // The button pressed is replaced by its opposite; focus follows.
      focusNext(id === null ? "[data-agents-share]" : "[data-agents-stop]", "#section-shared");
      if (mounted.current) setShared(now);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const sharedName =
    shared === null || shared === undefined
      ? null
      : (props.projects.find((p) => p.id === shared)?.name ?? props.currentProject?.name ?? "a project");
  const listening = props.bridgeState.status === "ready" && props.bridgeState.data.state === "listening";

  return (
    <div className="view-container" ref={viewRef}>
      <header className="view-header">
        <div>
          <h1>Agents</h1>
          <p className="view-sub">Let Claude Code, Antigravity or another MCP client work with one project.</p>
        </div>
      </header>

      {error !== null && (
        <div className="notice notice-error section-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <section className="section" aria-labelledby="section-shared">
        <h2 id="section-shared" tabIndex={-1}>
          Shared project
        </h2>
        <p>
          {shared === undefined
            ? "Checking…"
            : sharedName === null
              ? "No project is shared. Agents can only read the app's status."
              : `Agents can read ${visibleName(sharedName)} and propose requests in it.`}
        </p>
        <div className="form-actions">
          {props.currentProject !== null && shared !== props.currentProject.id && (
            <button
              type="button"
              className="btn btn-primary"
              data-agents-share=""
              disabled={busy || shared === undefined}
              onClick={() => props.currentProject !== null && void share(props.currentProject.id)}
            >
              Share {visibleName(props.currentProject.name)}
            </button>
          )}
          {shared !== null && shared !== undefined && (
            <button type="button" className="btn" data-agents-stop="" disabled={busy} onClick={() => void share(null)}>
              Stop sharing
            </button>
          )}
          {props.currentProject === null && sharedName === null && (
            <span className="muted">Open a project to share it.</span>
          )}
        </div>
        <p className="muted">
          Agent channel: {listening ? "Listening" : props.bridgeState.status === "loading" ? "Checking…" : "Not listening"}.
          Sharing ends when Aegis closes.
        </p>
      </section>

      <section className="section" aria-labelledby="section-connect">
        <h2 id="section-connect">Connect</h2>
        <div className="agents-snippet-head">
          <p>Claude Code, while this window is running:</p>
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Copy the Claude Code command"
            onClick={() => void copyToClipboard(CLAUDE_COMMAND, "the Claude Code command")}
          >
            Copy
          </button>
        </div>
        <pre className="code-block" tabIndex={0} aria-label="Claude Code command">
          <code>{CLAUDE_COMMAND}</code>
        </pre>
        <div className="agents-snippet-head">
          <p>Antigravity and other MCP clients take the usual server entry:</p>
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Copy the MCP server entry"
            onClick={() => void copyToClipboard(MCP_JSON, "the MCP server entry")}
          >
            Copy
          </button>
        </div>
        <pre className="code-block" tabIndex={0} aria-label="MCP server entry">
          <code>{MCP_JSON}</code>
        </pre>
      </section>

      <section className="section" aria-labelledby="section-tools">
        <h2 id="section-tools">Tools agents get</h2>
        <dl className="kv-list">
          {TOOLS.map((t) => (
            <div className="kv-row" key={t.name}>
              <dt className="mono">{t.name}</dt>
              <dd>{t.text}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="section" aria-labelledby="section-limits">
        <h2 id="section-limits">Limits</h2>
        <ul className="plain-list">
          <li>Agents never send anything themselves. Each proposed request waits for your approval in Aelo&apos;s panel.</li>
          <li>Scope is checked again when an approved request runs; out-of-scope proposals are refused.</li>
          <li>
            Passwords, tokens, cookies, keys and similar values in headers, URLs and bodies are replaced with
            references before an agent sees them. Detection is pattern-based and can miss a secret with an ordinary
            name. A reference is filled in again only in a request to the host it came from, after you approve it.
          </li>
          <li>
            MCP permissions do not sandbox the agent itself, which can act with your user&apos;s privileges through its own
            shell.
          </li>
        </ul>
      </section>
    </div>
  );
}
