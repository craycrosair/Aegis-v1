// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The Dashboard's live view of one engagement: the newest traffic, the
// findings and the scope. Everything shown comes from the engine
// (history_query, scan_findings and the project's rules) and refreshes
// while the Dashboard is open, so it never shows a count that went stale.
import { closedCounts, foundAgainText, isOpen, useFixedTrail } from "../tools/issueState";
import { hostPort, visibleText } from "../tools/text";
import { HISTORY_SOURCES } from "../tools/historySources";
import { useEffect, useRef, useState } from "react";
import { historyQuery, scanFindings } from "../api";
import { formatError } from "../App";
import type { HistoryQuery } from "../bindings/HistoryQuery";
import type { ProjectDetail } from "../bindings/ProjectDetail";
import type { ProxyStatus } from "../bindings/ProxyStatus";
import { SEVERITY_LABEL, SEVERITY_ORDER, SeverityChip } from "../ui/SeverityChip";

/** How often the Dashboard re-reads traffic and findings while it is open. */
export const TRAFFIC_POLL_MS = 4000;
export const FINDINGS_POLL_MS = 10000;
const LATEST_ROWS = 8;
const TOP_FINDINGS = 5;

// The same query HTTP history runs (proxied and imported traffic; Repeater and
// the other tools' requests are in Logger), so "N recorded" here and the count
// in History are one number (F-15).
const PROXIED: HistoryQuery = {
  host: null,
  method: null,
  status: null,
  status_class: null,
  mime: null,
  in_scope: null,
  from: null,
  to: null,
  url_contains: null,
  text: null,
  tag: null,
  highlight: null,
  annotated: null,
  source: null,
  sources: HISTORY_SOURCES,
};

type Live<T> = { status: "loading" } | { status: "ready"; data: T } | { status: "error"; message: string };

/** Reads `load` now and every `ms` while the window is visible. */
function usePoll<T>(load: () => Promise<T>, ms: number, key: string): Live<T> {
  const [state, setState] = useState<{ key: string; live: Live<T> }>({ key, live: { status: "loading" } });
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  });
  useEffect(() => {
    let cancelled = false;
    const read = () => {
      if (typeof document !== "undefined" && document.hidden) return;
      loadRef.current().then(
        (data) => {
          if (!cancelled) setState({ key, live: { status: "ready", data } });
        },
        (err: unknown) => {
          if (!cancelled) setState({ key, live: { status: "error", message: formatError(err) } });
        },
      );
    };
    read();
    const timer = window.setInterval(read, ms);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [key, ms]);
  return state.key === key ? state.live : { status: "loading" };
}

export interface EngagementActions {
  openScope: () => void;
  openHistory: () => void;
  openScanner: () => void;
}

export function EngagementPanels(props: {
  detail: ProjectDetail;
  proxy: ProxyStatus | null;
  actions: EngagementActions;
}) {
  const { detail, proxy, actions } = props;
  const id = detail.project.id;
  // The latest rows and the recorded count come from one read, the same query
  // History counts with, so the two screens cannot disagree (F-15).
  const traffic = usePoll(() => historyQuery(id, PROXIED, null, LATEST_ROWS), TRAFFIC_POLL_MS, id);
  const { again, follow } = useFixedTrail(id);
  const findings = usePoll(
    () =>
      scanFindings(id).then((found) => {
        follow(found);
        return found;
      }),
    FINDINGS_POLL_MS,
    id,
  );
  const page = traffic.status === "ready" ? traffic.data : null;
  const recorded = page?.total ?? null;
  const rows = page?.rows ?? null;
  // Only open issues are counted here, by the same rule as in Scanner.
  const found = findings.status === "ready" ? findings.data : null;
  const issues = found?.filter(isOpen) ?? null;
  const closed = closedCounts(found ?? []);
  const againCount = issues?.filter((f) => again[f.id] !== undefined).length ?? 0;
  const includes = detail.rules.filter((r) => r.rule.action === "include");
  const excludes = detail.rules.length - includes.length;

  return (
    <>
      <div className="engagement-grid">
        <section className="engagement-card" aria-labelledby="eng-traffic">
          <header>
            <h2 id="eng-traffic">Latest traffic</h2>
            <span className="eng-count muted">
              {recorded === null ? "" : `${recorded.toLocaleString()} recorded`}
            </span>
            <button type="button" className="btn-link" onClick={actions.openHistory}>
              HTTP history
            </button>
          </header>
          {traffic.status === "loading" && <p className="muted">Reading history…</p>}
          {traffic.status === "error" && (
            <p className="notice notice-error" role="alert">
              History could not be read: {traffic.message}
            </p>
          )}
          {rows !== null && rows.length === 0 && (
            <p className="muted">
              {proxy?.running === true
                ? "Nothing recorded yet. In-scope requests appear here as they happen."
                : "The proxy is off, so nothing is being recorded."}
            </p>
          )}
          {rows !== null && rows.length > 0 && (
            <ol className="eng-list" aria-label="Newest exchanges first">
              {rows.map((r) => (
                <li key={r.id}>
                  <span className="eng-method mono">{r.method}</span>
                  <span className="eng-url mono" title={`${hostPort(r.host, r.port, r.scheme)}${visibleText(r.path)}`}>
                    {hostPort(r.host, r.port, r.scheme)}
                    <span className="muted">{visibleText(r.path)}</span>
                  </span>
                  <span
                    className={`eng-status mono ${
                      r.error !== null ? "is-error" : r.status !== null && r.status >= 400 ? "is-warn" : ""
                    }`}
                  >
                    {r.error !== null ? "failed" : (r.status ?? "–")}
                  </span>
                </li>
              ))}
            </ol>
          )}
        </section>

        <section className="engagement-card" aria-labelledby="eng-findings">
          <header>
            <h2 id="eng-findings">Findings</h2>
            <button type="button" className="btn-link" onClick={actions.openScanner}>
              Scanner
            </button>
          </header>
          {findings.status === "loading" && <p className="muted">Reading findings…</p>}
          {findings.status === "error" && (
            <p className="notice notice-error" role="alert">
              Findings could not be read: {findings.message}
            </p>
          )}
          {issues !== null && (
            <>
              <ul className="eng-severity" aria-label="Findings by severity">
                {SEVERITY_ORDER.map((sev) => (
                  <li key={sev} className={`sev-${sev}`}>
                    <span className="eng-severity-count">{issues.filter((f) => f.severity === sev).length}</span>
                    <span>{SEVERITY_LABEL[sev]}</span>
                  </li>
                ))}
              </ul>
              {againCount > 0 && <p>{foundAgainText(againCount)}</p>}
              {issues.length === 0 ? (
                <p className="muted">
                  {closed.length > 0
                    ? `Nothing open. ${closed.map(([state, n]) => `${state}: ${n}.`).join(" ")}`
                    : "No findings yet. The passive checks run on recorded traffic and send nothing."}
                </p>
              ) : (
                <ol className="eng-list" aria-label="Most severe first">
                  {issues.slice(0, TOP_FINDINGS).map((f) => (
                    <li key={f.id}>
                      <SeverityChip severity={f.severity} />
                      <span className="eng-url">
                        {visibleText(f.title)}
                        <span className="muted mono"> {hostPort(f.host, f.port, f.scheme)}{visibleText(f.path)}</span>
                      </span>
                    </li>
                  ))}
                </ol>
              )}
            </>
          )}
        </section>

        <section className="engagement-card" aria-labelledby="eng-scope">
          <header>
            <h2 id="eng-scope">Scope</h2>
            <button type="button" className="btn-link" onClick={actions.openScope}>
              Edit scope
            </button>
          </header>
          {includes.length === 0 ? (
            <p className="muted">No targets yet. Aegis contacts nothing until you add one.</p>
          ) : (
            <ul className="eng-list" aria-label="Included targets">
              {includes.map((r) => (
                <li key={r.id}>
                  <span className="eng-url mono">
                    {r.rule.host_kind === "subdomains" ? "*." : ""}
                    {visibleText(r.rule.host)}
                    {r.rule.port !== null ? `:${r.rule.port}` : ""}
                    {visibleText(r.rule.path_prefix ?? "")}
                  </span>
                  <span className="muted">{r.rule.scheme ?? "any"}</span>
                </li>
              ))}
            </ul>
          )}
          {excludes > 0 && (
            <p className="muted">
              {excludes} exclude {excludes === 1 ? "rule wins" : "rules win"} over these.
            </p>
          )}
        </section>
      </div>
    </>
  );
}
