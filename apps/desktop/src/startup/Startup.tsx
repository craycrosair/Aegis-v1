// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Loading screen: shown until the two read-only startup commands have answered.
// Plain on purpose: Kiro and the name, no animation.
import { useEffect, useState } from "react";
import App, { formatError, type LoadState } from "../App";
import { agentBridgeStatus, appInfo } from "../api";
import type { AppInfo } from "../bindings/AppInfo";
import type { BridgeStatus } from "../bindings/BridgeStatus";
import { KiroMascot } from "../kiro/KiroMascot";

/** A command that has not answered by now is reported as failed. */
export const COMMAND_TIMEOUT_MS = 10_000;

const LOADING = { status: "loading" } as const;

function withTimeout<T>(promise: Promise<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(
      () => reject(new Error("No answer from the Rust backend")),
      COMMAND_TIMEOUT_MS,
    );
    promise.then(resolve, reject).finally(() => window.clearTimeout(timer));
  });
}

function settle<T>(command: () => Promise<T>, done: (state: LoadState<T>) => void) {
  withTimeout(command()).then(
    (data) => done({ status: "ready", data }),
    (err: unknown) => done({ status: "error", message: formatError(err) }),
  );
}

export function Startup() {
  const [attempt, setAttempt] = useState(0);
  const [backend, setBackend] = useState<LoadState<AppInfo>>(LOADING);
  const [agent, setAgent] = useState<LoadState<BridgeStatus>>(LOADING);

  useEffect(() => {
    let cancelled = false;
    settle(appInfo, (state) => {
      if (!cancelled) setBackend(state);
    });
    settle(agentBridgeStatus, (state) => {
      if (!cancelled) setAgent(state);
    });
    return () => {
      cancelled = true;
    };
  }, [attempt]);

  if (backend.status === "ready" && agent.status !== "loading") {
    return <App initial={{ info: backend.data, bridge: agent }} />;
  }

  const retry = () => {
    setBackend(LOADING);
    setAgent(LOADING);
    setAttempt((n) => n + 1);
  };

  return (
    <div className="startup">
      <KiroMascot mood={backend.status === "error" ? "worried" : "idle"} size={96} />
      <h1 className="startup-name">Aegis</h1>
      {backend.status === "error" ? (
        <div className="startup-error" role="alert">
          <p className="startup-error-title">Aegis could not start</p>
          <p className="startup-error-detail">{backend.message}</p>
          <button type="button" className="btn" onClick={retry}>
            Retry
          </button>
        </div>
      ) : (
        <p className="startup-loading" role="progressbar" aria-label="Starting Aegis">
          Starting…
        </p>
      )}
    </div>
  );
}
