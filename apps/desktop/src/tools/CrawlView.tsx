// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { primaryActionKey } from "../ui/primaryAction";
import { useCallback, useMemo, useState } from "react";
import { formatError } from "../App";
import { crawlCancel, crawlRun } from "../api";
import type { CrawlReport } from "../bindings/CrawlReport";
import type { ProjectId } from "../bindings/ProjectId";
import type { ScanSeverity } from "../bindings/ScanSeverity";
import { EmptyState } from "../ui/primitives";
import { useKept } from "./kept";
import { visibleText } from "./text";
import "./workbench.css";

/** The engine's own caps, mirrored so the form can state them. */
export const MAX_CRAWL_PAGES = 300;
export const MAX_CRAWL_DEPTH = 10;

/** Worst first, so a run's headline finding is easy to read. */
const SEVERITY_RANK: Record<ScanSeverity, number> = {
  high: 0,
  medium: 1,
  low: 2,
  info: 3,
};

export function CrawlView(props: { projectId: ProjectId }) {
  const [seeds, setSeeds] = useState("");
  const [maxPages, setMaxPages] = useState(100);
  const [maxDepth, setMaxDepth] = useState(5);

  // The crawl belongs to the project, not to this view: it goes on, and can
  // be stopped, whatever is shown meanwhile.
  const [busy, setBusy] = useKept(props.projectId, "crawl.busy", false);
  const [report, setReport] = useKept<CrawlReport | null>(props.projectId, "crawl.report", null);
  const [error, setError] = useKept<string | null>(props.projectId, "crawl.error", null);

  const seedList = useMemo(
    () =>
      seeds
        .split("\n")
        .map((s) => s.trim())
        .filter((s) => s !== ""),
    [seeds],
  );

  const run = useCallback(async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      setReport(
        await crawlRun(
          props.projectId,
          seedList,
          Math.min(Math.max(maxPages, 1), MAX_CRAWL_PAGES),
          Math.min(Math.max(maxDepth, 0), MAX_CRAWL_DEPTH),
        ),
      );
    } catch (e) {
      setError(formatError(e));
    } finally {
      setBusy(false);
    }
  }, [busy, props.projectId, seedList, maxPages, maxDepth, setBusy, setError, setReport]);

  const stop = useCallback(() => {
    crawlCancel(props.projectId).catch((e) => setError(formatError(e)));
  }, [props.projectId, setError]);

  const findings = useMemo(() => {
    const list = report?.findings ?? [];
    return [...list].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  }, [report]);

  return (
    <div className="crawl-view" onKeyDown={primaryActionKey(() => void run(), !busy)}>
      <header className="view-header">
        <h1>Crawl</h1>
        <p className="view-sub">
          Walks the site from the seed URLs (or the in-scope endpoints already in the site map),
          following same-origin links through the scope gate. Every page it fetches is recorded, so
          the Target site map fills in, and the passive checks run on each response. It sends only
          GET requests.
        </p>
      </header>

      <div className="crawl-grid">
        <section className="crawl-config">
          <label className="form-field">
            <span className="form-label">Seed URLs (one per line, blank to use the site map)</span>
            <textarea
              className="text-input mono"
              rows={5}
              spellCheck={false}
              value={seeds}
              onChange={(e) => setSeeds(e.target.value)}
            />
          </label>

          <div className="form-row">
            <label className="form-field">
              <span className="form-label">Max pages</span>
              <input
                className="text-input"
                type="number"
                min={1}
                max={MAX_CRAWL_PAGES}
                value={maxPages}
                onChange={(e) => setMaxPages(Number(e.target.value) || 0)}
              />
            </label>
            <label className="form-field">
              <span className="form-label">Max link depth</span>
              <input
                className="text-input"
                type="number"
                min={0}
                max={MAX_CRAWL_DEPTH}
                value={maxDepth}
                onChange={(e) => setMaxDepth(Number(e.target.value) || 0)}
              />
            </label>
          </div>

          <div className="crawl-actions">
            <button type="button" className="btn btn-primary" onClick={run} disabled={busy}>
              {busy ? "Crawling…" : "Start crawl"}
            </button>
            {busy && (
              <button type="button" className="btn btn-danger" onClick={stop}>
                Stop
              </button>
            )}
          </div>
          <p className="view-sub">
            Bounded to {MAX_CRAWL_PAGES} pages and depth {MAX_CRAWL_DEPTH}. The scope gate refuses
            anything out of scope.
          </p>
        </section>

        <section className="crawl-result">
          {error !== null && (
            <div className="notice notice-error ws-alert" role="status">
              {error}
            </div>
          )}
          {report === null ? (
            <EmptyState icon="globe" title="No crawl yet" level={2}>
              Add a seed URL, or leave it blank to extend the pages you have already browsed, then
              start the crawl.
            </EmptyState>
          ) : (
            <>
              <dl className="crawl-stats">
                <div>
                  <dt>Pages fetched</dt>
                  <dd>{report.pages_fetched}</dd>
                </div>
                <div>
                  <dt>Links found</dt>
                  <dd>{report.links_found}</dd>
                </div>
                <div>
                  <dt>Issues</dt>
                  <dd>{report.findings.length}</dd>
                </div>
              </dl>
              {report.truncated && (
                <p className="view-sub">Stopped at the page cap with links still queued.</p>
              )}

              {findings.length > 0 ? (
                <table className="crawl-findings">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Issue</th>
                      <th>Location</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((f) => (
                      <tr key={f.id}>
                        <td>
                          <span className={`sev sev-${f.severity}`}>{f.severity}</span>
                        </td>
                        <td>{visibleText(f.title)}</td>
                        <td className="mono">
                          {visibleText(f.host)}
                          {visibleText(f.path)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <p className="view-sub">No passive issues on the crawled pages.</p>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
}
