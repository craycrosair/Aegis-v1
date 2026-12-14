// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import type { LoadState } from "../../App";
import type { AppInfo } from "../../bindings/AppInfo";
import type { BridgeStatus } from "../../bindings/BridgeStatus";
import type { ProjectDetail } from "../../bindings/ProjectDetail";

interface AdvancedSectionProps {
  detail: ProjectDetail;
  appInfoState: LoadState<AppInfo>;
  bridgeState: LoadState<BridgeStatus>;
}

export function AdvancedSection({
  detail,
  appInfoState,
  bridgeState,
}: AdvancedSectionProps) {
  return (
    <dl className="kv-list">
      <div className="kv-row">
        <dt>Application</dt>
        <dd className="mono">
          {appInfoState.status === "ready"
            ? `${appInfoState.data.name} ${appInfoState.data.version}`
            : appInfoState.status === "loading"
              ? "Loading…"
              : `Error: ${appInfoState.message}`}
        </dd>
      </div>
      <div className="kv-row">
        <dt>Project ID</dt>
        <dd className="mono">{detail.project.id}</dd>
      </div>
      <div className="kv-row">
        <dt>Scope revision</dt>
        <dd className="mono">{detail.scope_revision}</dd>
      </div>
      <div className="kv-row">
        <dt>Agent channel detail</dt>
        <dd className="mono">
          {bridgeState.status === "ready"
            ? (bridgeState.data.detail ?? "none")
            : bridgeState.status === "loading"
              ? "Checking…"
              : `Error: ${bridgeState.message}`}
        </dd>
      </div>
    </dl>
  );
}

interface AboutSectionProps {
  appInfoState: LoadState<AppInfo>;
}

export function AboutSection({ appInfoState }: AboutSectionProps) {
  return (
    <div className="settings-stack">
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
            <dt>Application</dt>
            <dd>{appInfoState.data.name}</dd>
          </div>
          <div className="kv-row">
            <dt>Version</dt>
            <dd className="mono">{appInfoState.data.version}</dd>
          </div>
          <div className="kv-row">
            <dt>Build hash</dt>
            <dd className="muted">Not available yet.</dd>
          </div>
          <div className="kv-row">
            <dt>Update check</dt>
            <dd className="muted">Not available yet.</dd>
          </div>
        </dl>
      )}

      <p className="notice">
        Aegis is a local web security testing workbench; use only against systems
        you are authorised to test.
      </p>
    </div>
  );
}
