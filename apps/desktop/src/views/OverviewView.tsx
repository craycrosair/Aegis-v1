// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { formatTimestamp, type CurrentProjectState, type LoadState } from "../App";
import type { AppInfo } from "../bindings/AppInfo";
import type { BridgeStatus } from "../bindings/BridgeStatus";
import type { ProxyStatus } from "../bindings/ProxyStatus";
import { EngagementPanels, type EngagementActions } from "./EngagementPanels";
import type { ViewId } from "../App";
import { Icon, type IconName } from "../ui/Icon";


interface OverviewViewProps {
  appInfoState: LoadState<AppInfo>;
  bridgeState: LoadState<BridgeStatus>;
  currentProjectState: CurrentProjectState;
  onGoToProjects: () => void;
  onNavigate: (view: ViewId) => void;
  /** The open project's proxy, as last polled; null while unknown. */
  proxy: ProxyStatus | null;
  actions: EngagementActions;
}

const SHORTCUTS: Array<{ view: ViewId; icon: IconName; title: string; text: string; needsProject?: boolean }> = [
  { view: "target", icon: "target", title: "Define scope", text: "Choose which hosts Aegis may ever contact.", needsProject: true },
  { view: "proxy", icon: "proxy", title: "Capture traffic", text: "Open a browser through the proxy.", needsProject: true },
  { view: "repeater", icon: "repeater", title: "Repeat a request", text: "Edit and resend requests by hand.", needsProject: true },
  { view: "decoder", icon: "decoder", title: "Decode", text: "Encode, decode and hash text." },
  { view: "agents", icon: "agent", title: "Connect an agent", text: "Claude Code, Antigravity or any MCP client." },
  { view: "projects", icon: "projects", title: "Projects", text: "Create, open or archive projects." },
];

export function OverviewView({
  appInfoState,
  bridgeState,
  currentProjectState,
  onGoToProjects,
  onNavigate,
  proxy,
  actions,
}: OverviewViewProps) {
  const detail = currentProjectState.status === "ready" ? currentProjectState.data : null;
  return (
    <div className="view-container">
      <header className="view-header">
        <div>
          <h1>Dashboard</h1>
          <p className="view-sub">
            {detail ? detail.project.name : "No project open"}
          </p>
        </div>
        {detail !== null && (
          <button type="button" className="btn" onClick={() => onNavigate("setup")}>
            <Icon name="settings" size={14} /> Set up
          </button>
        )}
      </header>

      {detail !== null && <EngagementPanels detail={detail} proxy={proxy} actions={actions} />}

      <section className="section" aria-labelledby="section-shortcuts">
        <h2 id="section-shortcuts">Shortcuts</h2>
        <div className="shortcut-grid">
          {SHORTCUTS.map((sc) => (
            <button
              key={sc.view}
              type="button"
              className="shortcut"
              disabled={sc.needsProject === true && detail === null}
              onClick={() => onNavigate(sc.view)}
            >
              <Icon name={sc.icon} size={18} />
              <span>
                <b>{sc.title}</b>
                <span>{sc.text}</span>
              </span>
            </button>
          ))}
        </div>
      </section>

      <section className="section" aria-labelledby="section-project">
        <h2 id="section-project">Current project</h2>
        {currentProjectState.status === "loading" && (
          <p className="muted">Opening project…</p>
        )}
        {currentProjectState.status === "error" && (
          <div className="notice notice-error" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>
              Failed to open project: {currentProjectState.message}
            </span>
          </div>
        )}
        {currentProjectState.status === "none" && (
          <div className="notice notice-inline">
            <span>
              No project is open. Create or open a project to manage scope.
            </span>
            <button
              type="button"
              className="btn-link"
              onClick={onGoToProjects}
            >
              Go to Projects
            </button>
          </div>
        )}
        {currentProjectState.status === "ready" && (
          <>
            <dl className="kv-list">
              <div className="kv-row">
                <dt>Name</dt>
                <dd>{currentProjectState.data.project.name}</dd>
              </div>
              <div className="kv-row">
                <dt>Created</dt>
                <dd className="mono">
                  {formatTimestamp(currentProjectState.data.project.created_at)}
                </dd>
              </div>
              <div className="kv-row">
                <dt>Scope rules</dt>
                <dd className="mono">{currentProjectState.data.rules.length}</dd>
              </div>
            </dl>
            {currentProjectState.data.rules.length === 0 && (
              <p className="notice section-status">
                Nothing is in scope, so Aegis will not contact any host.
              </p>
            )}
          </>
        )}
      </section>

      <section className="section" aria-labelledby="section-app">
        <h2 id="section-app">Application</h2>
        {appInfoState.status === "loading" && (
          <p className="muted">Loading application information…</p>
        )}
        {appInfoState.status === "error" && (
          <div className="notice notice-error" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>Failed to load application info: {appInfoState.message}</span>
          </div>
        )}
        {appInfoState.status === "ready" && (
          <dl className="kv-list">
            <div className="kv-row">
              <dt>Name</dt>
              <dd>{appInfoState.data.name}</dd>
            </div>
            <div className="kv-row">
              <dt>Version</dt>
              <dd className="mono">{appInfoState.data.version}</dd>
            </div>
          </dl>
        )}
      </section>

      <section className="section" aria-labelledby="section-bridge">
        <h2 id="section-bridge">Agent channel</h2>
        {bridgeState.status === "loading" && (
          <p className="muted">Checking agent channel…</p>
        )}
        {bridgeState.status === "error" && (
          <div className="notice notice-error" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>Failed to query agent channel: {bridgeState.message}</span>
          </div>
        )}
        {bridgeState.status === "ready" && (
          <dl className="kv-list">
            <div className="kv-row">
              <dt>State</dt>
              <dd>
                <span className={`status-badge status-${bridgeState.data.state}`}>
                  <span
                    className={`status-mark status-mark-${bridgeState.data.state}`}
                    aria-hidden="true"
                  />
                  <span>
                    {bridgeState.data.state === "listening"
                      ? "Listening"
                      : "Disabled"}
                  </span>
                </span>
              </dd>
            </div>
            {(bridgeState.data.state === "disabled" ||
              bridgeState.data.detail !== null) && (
              <div className="kv-row">
                <dt>Detail</dt>
                <dd className={bridgeState.data.detail ? "mono" : "muted"}>
                  {bridgeState.data.detail ?? "No detail provided"}
                </dd>
              </div>
            )}
          </dl>
        )}
      </section>

      <section className="section" aria-labelledby="section-scope">
        <h2 id="section-scope">Authorised use</h2>
        <p className="notice">
          Use Aegis only against systems you are authorised to test.
        </p>
      </section>
    </div>
  );
}
