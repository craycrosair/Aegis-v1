// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Opens an installed browser through the project's proxy, on the first target,
// from wherever the operator is waiting for traffic. Each browser gets its own
// Aegis profile (ADR-0017); the operator's own browsers are never touched.
import { useEffect, useState } from "react";
import { browserOpen, browserStatus } from "../api";
import { formatError } from "../App";
import type { BrowserKind } from "../bindings/BrowserKind";
import type { BrowserStatus } from "../bindings/BrowserStatus";
import type { ProjectId } from "../bindings/ProjectId";
import { notify } from "./toast";

export const BROWSER_NAMES: Record<BrowserKind, string> = {
  firefox: "Firefox ESR",
  chromium: "Chromium",
};

export function BrowserLauncher(props: {
  projectId: ProjectId;
  /** The address to open, usually the first target; null opens a blank page. */
  url: string | null;
  proxyRunning: boolean;
}) {
  const [browsers, setBrowsers] = useState<BrowserStatus[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    browserStatus().then(
      (list) => {
        if (!cancelled) setBrowsers(list);
      },
      (err: unknown) => {
        if (!cancelled) setError(formatError(err));
      },
    );
    return () => {
      cancelled = true;
    };
  }, []);

  const open = async (kind: BrowserKind) => {
    setBusy(true);
    setError(null);
    try {
      setBrowsers(await browserOpen(props.projectId, kind, props.url));
      notify("ok", `${BROWSER_NAMES[kind]} opened through the proxy. In-scope requests appear as you browse.`);
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const installed = (browsers ?? []).filter((b) => b.executable !== null);
  if (browsers !== null && installed.length === 0) {
    return <p className="field-hint">Install Firefox ESR or Chromium to browse through Aegis.</p>;
  }
  return (
    <div className="browser-launcher">
      {installed.map((b) => (
        <button
          key={b.kind}
          type="button"
          className="btn btn-primary"
          disabled={busy || !props.proxyRunning}
          onClick={() => void open(b.kind)}
        >
          Open {BROWSER_NAMES[b.kind]}
        </button>
      ))}
      {!props.proxyRunning && <span className="field-hint">The proxy is off; start it in Proxy settings.</span>}
      {error !== null && (
        <span className="notice notice-error" role="alert">
          {error}
        </span>
      )}
    </div>
  );
}
