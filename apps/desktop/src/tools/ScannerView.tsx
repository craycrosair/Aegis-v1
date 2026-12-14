// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useCallback, useEffect, useState } from "react";
import { formatError } from "../App";
import { scanActive, scanCancel, scanClear, scanFindings, scanPassive, scanReport } from "../api";
import type { ProjectId } from "../bindings/ProjectId";
import type { ScanIssue } from "../bindings/ScanIssue";
import type { ScanSeverity } from "../bindings/ScanSeverity";
import { EmptyState } from "../ui/primitives";
import "./workbench.css";

const SEVERITY_WORDS: Record<ScanSeverity, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

const SEVERITY_ORDER: ScanSeverity[] = ["high", "medium", "low", "info"];

const CONFIDENCE_WORDS: Record<ScanIssue["confidence"], string> = {
  certain: "Certain",
  firm: "Firm",
  tentative: "Tentative",
};

export function ScannerView(props: { projectId: ProjectId; projectName?: string; refresh?: number }) {
  const [findings, setFindings] = useState<ScanIssue[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [active, setActive] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(() => {
    scanFindings(props.projectId).then(
      (f) => {
        setFindings(f);
        setLoaded(true);
      },
      (e) => setError(formatError(e)),
    );
  }, [props.projectId]);

  useEffect(load, [load, props.refresh]);

  const runScan = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      setFindings(await scanPassive(props.projectId));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setBusy(false);
    }
  }, [props.projectId]);

  const runActive = useCallback(async () => {
    setBusy(true);
    setActive(true);
    setError(null);
    try {
      setFindings(await scanActive(props.projectId));
    } catch (e) {
      setError(formatError(e));
    } finally {
      setBusy(false);
      setActive(false);
    }
  }, [props.projectId]);

  const stopActive = useCallback(() => {
    scanCancel(props.projectId).catch((e) => setError(formatError(e)));
  }, [props.projectId]);

  const exportReport = useCallback(
    async (format: "html" | "xml") => {
      setBusy(true);
      setError(null);
      try {
        const name = props.projectName ?? "project";
        const text = await scanReport(props.projectId, name, format);
        const slug = name.replace(/[^a-z0-9]+/gi, "-").replace(/^-+|-+$/g, "") || "project";
        const type = format === "html" ? "text/html" : "application/xml";
        const url = URL.createObjectURL(new Blob([text], { type }));
        const a = document.createElement("a");
        a.href = url;
        a.download = `aegis-report-${slug}.${format}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      } catch (e) {
        setError(formatError(e));
      } finally {
        setBusy(false);
      }
    },
    [props.projectId, props.projectName],
  );

  const clear = useCallback(async () => {
    setBusy(true);
    try {
      await scanClear(props.projectId);
      setFindings([]);
      setSelected(null);
    } catch (e) {
      setError(formatError(e));
    } finally {
      setBusy(false);
    }
  }, [props.projectId]);

  const counts = SEVERITY_ORDER.map(
    (s) => [s, findings.filter((f) => f.severity === s).length] as const,
  );
  const open = findings.find((f) => f.id === selected) ?? null;

  return (
    <div className="scanner-view">
      <header className="view-header">
        <h2>Scanner</h2>
        <p className="view-sub">
          Passive checks read the traffic already in history and send nothing. Active checks re-send
          each recorded GET request with crafted query values through the scope gate, looking for
          reflected input, database errors and open redirects.
        </p>
      </header>

      <div className="scanner-actions">
        <button type="button" className="btn btn-primary" onClick={runScan} disabled={busy}>
          {busy && !active ? "Scanning…" : "Scan history"}
        </button>
        <button type="button" className="btn" onClick={runActive} disabled={busy}>
          {active ? "Active scanning…" : "Active scan"}
        </button>
        {active && (
          <button type="button" className="btn btn-danger" onClick={stopActive}>
            Stop
          </button>
        )}
        <button type="button" className="btn" onClick={load} disabled={busy}>
          Refresh
        </button>
        {findings.length > 0 && (
          <>
            <button type="button" className="btn" onClick={() => void exportReport("html")} disabled={busy}>
              Export HTML
            </button>
            <button type="button" className="btn" onClick={() => void exportReport("xml")} disabled={busy}>
              Export XML
            </button>
            <button type="button" className="btn btn-danger" onClick={clear} disabled={busy}>
              Clear findings
            </button>
          </>
        )}
        <span className="scanner-counts">
          {counts.map(([sev, n]) => (
            <span key={sev} className={`scanner-pill sev-${sev}`}>
              {SEVERITY_WORDS[sev]} {n}
            </span>
          ))}
        </span>
      </div>

      {error !== null && (
        <div className="notice notice-error ws-alert" role="status">
          {error}
        </div>
      )}

      {findings.length === 0 ? (
        <EmptyState icon="list" title={loaded ? "No findings yet." : "Loading…"} level={2}>
          Capture traffic in Proxy, then scan history. You can also send a single request here with
          Send to Scanner.
        </EmptyState>
      ) : (
        <div className="scanner-body">
          <div className="table-wrap scanner-list">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Severity</th>
                  <th scope="col">Issue</th>
                  <th scope="col">Host</th>
                  <th scope="col">Path</th>
                  <th scope="col">Confidence</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr
                    key={f.id}
                    className={f.id === selected ? "is-selected" : ""}
                    onClick={() => setSelected(f.id)}
                  >
                    <td>
                      <span className={`scanner-dot sev-${f.severity}`} aria-hidden="true" />
                      {SEVERITY_WORDS[f.severity]}
                    </td>
                    <td>{f.title}</td>
                    <td className="mono">{f.host}</td>
                    <td className="mono wrap">{f.path}</td>
                    <td>{CONFIDENCE_WORDS[f.confidence]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {open !== null && (
            <aside className="scanner-detail">
              <h3>{open.title}</h3>
              <p className={`scanner-sev-line sev-${open.severity}`}>
                {SEVERITY_WORDS[open.severity]} severity · {CONFIDENCE_WORDS[open.confidence]}{" "}
                confidence
              </p>
              <dl>
                <dt>Where</dt>
                <dd className="mono wrap">
                  {open.host}
                  {open.path}
                </dd>
                <dt>What it means</dt>
                <dd>{open.detail}</dd>
                {open.evidence !== null && (
                  <>
                    <dt>Evidence</dt>
                    <dd className="mono wrap">{open.evidence}</dd>
                  </>
                )}
                <dt>What to do</dt>
                <dd>{open.remediation}</dd>
              </dl>
            </aside>
          )}
        </div>
      )}
    </div>
  );
}
