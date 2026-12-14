// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import type { LoadState, ViewId } from "../../App";
import type { BridgeStatus } from "../../bindings/BridgeStatus";

export function SecuritySection() {
  return (
    <div className="settings-stack">
      <div>
        <h3 className="settings-subsection-title">Agent access</h3>
        <ul className="plain-list">
          <li>
            MCP permissions do not sandbox Claude Code, which can act with your
            user&apos;s privileges through its own shell.
          </li>
        </ul>
      </div>
    </div>
  );
}

interface IntegrationsSectionProps {
  bridgeState: LoadState<BridgeStatus>;
  onNavigate: (view: ViewId) => void;
}

function renderBridgeBadge(bridgeState: LoadState<BridgeStatus>) {
  if (bridgeState.status === "loading") {
    return (
      <span className="status-badge status-disabled">
        <span className="status-mark status-mark-disabled" aria-hidden="true" />
        <span>Checking…</span>
      </span>
    );
  }
  if (bridgeState.status === "error") {
    return (
      <span className="status-badge status-error">
        <span className="status-mark status-mark-error" aria-hidden="true" />
        <span>Error</span>
      </span>
    );
  }
  return (
    <span className={`status-badge status-${bridgeState.data.state}`}>
      <span
        className={`status-mark status-mark-${bridgeState.data.state}`}
        aria-hidden="true"
      />
      <span>
        {bridgeState.data.state === "listening" ? "Listening" : "Disabled"}
      </span>
    </span>
  );
}

export function IntegrationsSection({
  bridgeState,
  onNavigate,
}: IntegrationsSectionProps) {
  return (
    <div className="settings-stack">
      {bridgeState.status === "error" && (
        <div className="notice notice-error" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>Failed to query agent channel: {bridgeState.message}</span>
        </div>
      )}

      <div>
        <h3 className="settings-subsection-title">Claude Code / agent channel</h3>
        <dl className="kv-list">
          <div className="kv-row">
            <dt>State</dt>
            <dd>{renderBridgeBadge(bridgeState)}</dd>
          </div>
          {bridgeState.status === "ready" &&
            (bridgeState.data.state === "disabled" ||
              bridgeState.data.detail !== null) && (
              <div className="kv-row">
                <dt>Detail</dt>
                <dd className={bridgeState.data.detail ? "mono" : "muted"}>
                  {bridgeState.data.detail ?? "No detail provided"}
                </dd>
              </div>
            )}
        </dl>
      </div>

      <div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => onNavigate("claude-code")}
        >
          Open Claude Code
        </button>
      </div>
    </div>
  );
}
