// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import {
  crawlCancel,
  crawlProgress,
  crawlRun,
  historyExchange,
  scanActive,
  scanCancel,
  scanClear,
  scanFindings,
  scanIssueDismiss,
  scanIssueMarkFixed,
  scanIssueTypes,
  scanOccurrences,
  scanOobState,
  scanPassive,
  scanPause,
  scanProgress,
  scanReportSave,
} from "../api";
import type { ActiveScanProgress } from "../bindings/ActiveScanProgress";
import type { ActiveScanReport } from "../bindings/ActiveScanReport";
import type { CrawlProgress } from "../bindings/CrawlProgress";
import type { CrawlReport } from "../bindings/CrawlReport";
import type { ExchangeView } from "../bindings/ExchangeView";
import type { HistoryRow } from "../bindings/HistoryRow";
import type { ProjectId } from "../bindings/ProjectId";
import type { ScanInsertionPoints } from "../bindings/ScanInsertionPoints";
import type { ScanTier } from "../bindings/ScanTier";
import type { Scheme } from "../bindings/Scheme";
import type { ScanIssue } from "../bindings/ScanIssue";
import type { ScanIssueType } from "../bindings/ScanIssueType";
import type { ScanOobState } from "../bindings/ScanOobState";
import type { ScanOccurrence } from "../bindings/ScanOccurrence";
import { DataTable, type Column } from "../ui/DataTable";
import { HttpView } from "../ui/HttpView";
import { EmptyState, Tabs } from "../ui/primitives";
import { SEVERITY_LABEL, SEVERITY_ORDER, SeverityChip } from "../ui/SeverityChip";
import { messageText } from "./HistoryView";
import { closedCounts, foundAgainText, isOpen, issueState, stateRank, useFixedTrail } from "./issueState";
import { useKept, useKeptRef } from "./kept";
import { formatTime, visibleText, hostPort } from "./text";
import "./workbench.css";

const CONFIDENCE_WORDS: Record<ScanIssue["confidence"], string> = {
  certain: "Certain",
  firm: "Firm",
  tentative: "Tentative",
};

const POINT_WORDS: Record<NonNullable<ScanIssue["point"]>["kind"], string> = {
  param: "parameter",
  header: "header",
  cookie: "cookie",
  json: "JSON value",
  path_segment: "path segment",
  xml: "XML value",
};

/** The origin of an issue as a URL prefix, or just the host when it is not known. */
export function issueOrigin(f: ScanIssue): string {
  if (f.scheme === null || f.port === null) return f.host;
  const standard = (f.scheme === "https" && f.port === 443) || (f.scheme === "http" && f.port === 80);
  return standard ? `${f.scheme}://${f.host}` : `${f.scheme}://${f.host}:${f.port}`;
}

/** Where an issue is: its path, or every page for an origin-wide issue, and its input. */
export function issuePlace(f: ScanIssue): string {
  const path = f.path === "" ? "every page" : f.path;
  return f.point === null ? path : `${path} · ${POINT_WORDS[f.point.kind]} ${f.point.name}`;
}

/** How many times an issue was seen, with sightings past the cap counted too. */
export function seenText(f: ScanIssue): string {
  const total = f.occurrences + f.occurrences_dropped;
  const times = total === 1 ? "once" : `${total} times`;
  return f.occurrences_dropped > 0 ? `${times} (${f.occurrences} kept)` : times;
}

/** Every sighting of the open issue; picking one shows its exchange. */
function Occurrences(props: {
  projectId: ProjectId;
  issue: ScanIssue;
  chosen: number | null;
  onChoose: (occurrence: ScanOccurrence) => void;
}) {
  const { projectId, issue, onChoose } = props;
  const [state, setState] = useState<
    { key: string; rows: ScanOccurrence[] } | { key: string; error: string } | null
  >(null);
  // Reload when the issue gains a sighting or a stronger one.
  const key = `${issue.id}:${issue.occurrences}:${issue.last_seen_at}`;
  useEffect(() => {
    let cancelled = false;
    scanOccurrences(projectId, issue.id).then(
      (rows) => {
        if (!cancelled) setState({ key, rows });
      },
      (e: unknown) => {
        if (!cancelled) setState({ key, error: formatError(e) });
      },
    );
    return () => {
      cancelled = true;
    };
  }, [projectId, issue.id, key]);
  const current = state !== null && state.key === key ? state : null;
  if (current === null) return <p className="muted">Loading occurrences…</p>;
  if ("error" in current) {
    return (
      <div className="notice notice-error" role="status">
        The occurrences could not be loaded: {current.error}
      </div>
    );
  }
  if (current.rows.length === 0) {
    return <p className="muted">No sighting of this issue is kept.</p>;
  }
  return (
    <ul className="scanner-occurrences" aria-label={`Occurrences of ${visibleText(issue.title)}`}>
      {current.rows.map((o) => (
        <li key={o.id}>
          <button
            type="button"
            className="btn btn-sm"
            aria-pressed={props.chosen === o.exchange_id && o.exchange_id !== null}
            disabled={o.exchange_id === null}
            onClick={() => onChoose(o)}
          >
            {o.exchange_id === null ? "Exchange deleted" : `#${o.exchange_id}`}
          </button>{" "}
          <SeverityChip severity={o.severity} /> {CONFIDENCE_WORDS[o.confidence]}{" "}
          <span className="mono wrap">{visibleText(o.target)}</span>
          {o.evidence !== null && (
            <span className="mono wrap muted"> {visibleText(o.evidence)}</span>
          )}
        </li>
      ))}
    </ul>
  );
}

/** The engine's default insertion points (aegis-model `ScanInsertionPoints::default`). */
export const DEFAULT_POINTS: ScanInsertionPoints = {
  params: true,
  json: true,
  xml: true,
  cookies: false,
  headers: false,
  path_segments: false,
};

const POINT_CHOICES: Array<{ key: keyof ScanInsertionPoints; label: string }> = [
  { key: "params", label: "Parameters" },
  { key: "json", label: "JSON values" },
  { key: "xml", label: "XML values" },
  { key: "cookies", label: "Cookies" },
  { key: "headers", label: "Headers" },
  { key: "path_segments", label: "Path segments" },
];

/** How many payloads each place gets, with what each tier sends. */
const TIER_CHOICES: Array<{ value: ScanTier; label: string; hint: string }> = [
  {
    value: "light",
    label: "Light",
    hint: "Reflection, database errors, redirects and header injection only: the fewest requests.",
  },
  { value: "normal", label: "Normal", hint: "Every check, one payload each." },
  {
    value: "thorough",
    label: "Thorough",
    hint: "Every check, plus more database-error payloads and a Windows traversal path.",
  },
];

/** A host chosen in the site map, to crawl and then audit. */
export interface ScanHost {
  scheme: Scheme;
  host: string;
  port: number;
  /**
   * The path the crawl starts from: the root, or the in-scope endpoint
   * nearest it when the scope admits only part of the host.
   */
  start: string;
}

/**
 * What was sent here, waiting for the user: a request from history, to pick a
 * scan for, or a host from the site map, to crawl and audit.
 */
export interface ScannerSeed {
  row?: HistoryRow;
  host?: ScanHost;
  nonce: number;
}

/** The address a host scan's crawl starts from: its start path on the host. */
export function hostRoot(h: ScanHost): string {
  const host = h.host.includes(":") && !h.host.startsWith("[") ? `[${h.host}]` : h.host;
  const usual = (h.scheme === "https" && h.port === 443) || (h.scheme === "http" && h.port === 80);
  const start = h.start.startsWith("/") ? h.start : "/";
  return `${h.scheme}://${host}${usual ? "" : `:${h.port}`}${start}`;
}

/** The most pages and the deepest link depth a host scan's crawl may take. */
export const HOST_MAX_PAGES = 300;
export const HOST_MAX_DEPTH = 10;

/** A running host-scan crawl, in the engine's counts; no time estimate. */
export function crawlLine(root: string, p: CrawlProgress | null): string {
  const after = " The active scan starts when the crawl ends.";
  if (p === null) return `Crawling ${root}. Pages are recorded in history as they are fetched.${after}`;
  const parts = [
    `${p.pages_fetched} of at most ${p.max_pages} ${p.max_pages === 1 ? "page" : "pages"} fetched`,
    `${p.queued} ${p.queued === 1 ? "link" : "links"} waiting`,
  ];
  if (p.failed > 0) parts.push(`${p.failed} failed or refused by scope`);
  const now = p.current === "" ? "" : ` Now fetching ${p.current}.`;
  return `Crawling ${root}: ${parts.join(", ")}.${now}${after}`;
}

/** What a host scan's crawl did, and whether the active scan follows. */
export function crawlSummary(root: string, c: CrawlReport, stopped: boolean): string {
  const pages = c.pages_fetched === 1 ? "1 page" : `${c.pages_fetched} pages`;
  const links = c.links_found === 1 ? "1 new link" : `${c.links_found} new links`;
  let line = `Crawl of ${root}: ${pages} fetched and recorded, ${links} found. The passive checks read each page.`;
  if (c.truncated) line += " It stopped at the page limit with links left to fetch.";
  if (stopped) return `${line} Stopped before the active scan; nothing more was sent.`;
  if (c.exchange_ids.length === 0) {
    return `${line} Nothing was fetched (the scope refused it or the host did not answer), so no active scan ran.`;
  }
  return `${line} The active scan audits exactly these ${c.exchange_ids.length} requests.`;
}

/** One line saying what an active scan did, so a scan that sent nothing is visible. */
export function activeSummary(r: ActiveScanReport): string {
  const parts = [r.answered === 1 ? "1 probe answered" : `${r.answered} probes answered`];
  if (r.refused > 0) parts.push(`${r.refused} refused by scope`);
  if (r.failed > 0) parts.push(`${r.failed} failed`);
  const what = r.exchanges === 1 ? "1 request" : `${r.exchanges} requests`;
  let line = `Active scan of ${what}: ${parts.join(", ")}.`;
  if (r.cancelled) line += " Stopped before it finished.";
  else if (r.truncated) line += " Stopped at the probe limit.";
  if (r.oob_planted > 0) {
    const n = r.oob_planted === 1 ? "1 Collaborator payload" : `${r.oob_planted} Collaborator payloads`;
    line += ` ${n} planted. Callbacks to them become findings when Collaborator polls, every 10 seconds while the project is open.`;
  }
  if (r.exchanges === 0) line = "Active scan found no recorded request to probe.";
  return line;
}

/** The findings columns kept while a finding is open beside the list. */
const COMPACT_KEYS = new Set(["sev", "issue", "path"]);

/** How often the window asks a running active scan how far it has got. */
export const PROGRESS_MS = 500;

/** How often the setup re-reads whether out-of-band checks are on. A local read. */
export const OOB_STATE_MS = 5_000;

/**
 * Says whether an active scan started now places Collaborator payloads, as
 * the engine decides it, and why not when it does not.
 */
export function oobLine(state: ScanOobState | "error"): string {
  if (state === "error") return "Whether out-of-band checks are on could not be read.";
  if (state.on) {
    return `Out-of-band checks are on: each place chosen also gets a blind SSRF URL and a blind command injection lookup under ${state.payload_domain ?? "the payload domain"}. A callback becomes a finding when Collaborator polls, also after the scan has ended.`;
  }
  return `Out-of-band checks are off: ${state.reason ?? "Collaborator is not set up"}. Active scans place no Collaborator payloads.`;
}

/** One line of a running scan's counts, all as the engine counted them. */
export function progressLine(p: ActiveScanProgress): string {
  const parts = [`${p.answered} answered`];
  if (p.refused > 0) parts.push(`${p.refused} refused by scope`);
  if (p.failed > 0) parts.push(`${p.failed} failed`);
  const where = p.request === 0 ? `${p.requests} requests to probe` : `Request ${p.request} of ${p.requests}`;
  const sent = p.sent === 1 ? "1 probe sent" : `${p.sent} probes sent`;
  const hits = p.hits === 1 ? "1 finding so far" : `${p.hits} findings so far`;
  return `${where} · ${sent}: ${parts.join(", ")} · ${hits}`;
}

/**
 * A running active scan, as the engine counts it: where it is in its list of
 * requests, what it has sent and what came back. Counts only; nothing here is
 * an estimate of time. The counts change twice a second, so only the state
 * sentence is a live region; a screen reader reads the counts on request.
 */
function ScanProgressPanel(props: { progress: ActiveScanProgress | null; paused: boolean; stopping: boolean }) {
  const { progress, paused, stopping } = props;
  const state = stopping ? "Stopping" : paused ? "Paused" : "Active scan running";
  const note = stopping
    ? "Nothing new is sent; the request in flight finishes first."
    : paused
      ? "Nothing is sent until you resume or stop."
      : "Its findings and a summary appear when it finishes.";
  const done = progress === null ? 0 : Math.max(0, progress.request - 1);
  const total = progress?.requests ?? 0;
  const stats: [string, number, boolean][] =
    progress === null
      ? []
      : [
          ["Probes sent", progress.sent, false],
          ["Answered", progress.answered, false],
          ["Refused by scope", progress.refused, progress.refused > 0],
          ["Failed", progress.failed, progress.failed > 0],
          ["Findings so far", progress.hits, false],
        ];
  return (
    <section className="scan-progress" aria-label="Active scan">
      <div className="scan-progress-head">
        <span className={`scan-progress-dot${paused || stopping ? " is-held" : ""}`} aria-hidden="true" />
        <p className="scan-progress-state" role="status">
          <strong>{state}.</strong> <span className="muted">{note}</span>
        </p>
        {progress !== null && (
          <span className="scan-progress-where mono">
            {progress.request === 0 ? `${total} to probe` : `Request ${progress.request} of ${total}`}
          </span>
        )}
      </div>
      {progress !== null && total > 0 && (
        <div
          className="scan-progress-bar"
          role="progressbar"
          aria-label="Requests probed"
          aria-valuemin={0}
          aria-valuemax={total}
          aria-valuenow={done}
          aria-valuetext={progressLine(progress)}
        >
          <span className="scan-progress-fill" style={{ width: `${(done / total) * 100}%` }} />
        </div>
      )}
      {progress !== null && (
        <>
          <dl className="scan-progress-stats">
            {stats.map(([label, n, warn]) => (
              <div key={label} className={warn ? "is-caution" : undefined}>
                <dt>{label}</dt>
                <dd className="mono">{n}</dd>
              </div>
            ))}
          </dl>
          {progress.target !== "" && (
            <p className="scan-progress-target">
              <span className="muted">Now probing</span>{" "}
              <span className="mono" title={visibleText(progress.target)}>
                {visibleText(progress.target)}
              </span>
            </p>
          )}
        </>
      )}
    </section>
  );
}

/** What became of an issue, as a tag beside its title. Only a scan's own result is green. */
function IssueStateTag({ issue, again = false }: { issue: ScanIssue; again?: boolean }) {
  const state = issueState(issue);
  if (state === null) return again ? <span className="issue-state-tag is-open">Open again</span> : null;
  return <span className={`issue-state-tag${state === "Not found in last scan" ? " is-clean" : ""}`}>{state}</span>;
}

/**
 * The part of an evidence text to mark in an exchange: its first line,
 * without the "query parameter" style wording the checks put around a name.
 */
export function evidenceMark(evidence: string | null): string | undefined {
  if (evidence === null) return undefined;
  const first = evidence.split("\n").find((l) => l.trim() !== "")?.trim() ?? "";
  const quoted = /`([^`]+)`/.exec(first);
  const text = quoted?.[1] ?? first;
  return text.length >= 3 ? text.slice(0, 200) : undefined;
}

/**
 * What this kind of finding is in general: its background, the usual fix and
 * its CWE, shown as text. Nothing is shown for a kind the catalogue lacks.
 */
function IssueTypeAbout({
  kind,
  types,
}: {
  kind: string;
  types: Map<string, ScanIssueType> | "error" | null;
}) {
  if (types === null) return null;
  if (types === "error") {
    return (
      <>
        <dt>About this kind of issue</dt>
        <dd className="muted">The description of this kind of issue could not be read.</dd>
      </>
    );
  }
  const t = types.get(kind);
  if (t === undefined) return null;
  return (
    <>
      <dt>About this kind of issue</dt>
      <dd>
        <p>
          <strong>{t.name}</strong>
          {t.cwe !== null && <span className="muted"> · CWE-{t.cwe}</span>}
        </p>
        <p>{t.background}</p>
        <p>Usual fix: {t.remediation}</p>
      </dd>
    </>
  );
}

/** The exchange a finding was found in, shown beside the finding. */
function FindingEvidence({
  projectId,
  exchangeId,
  highlight,
  initialTab = "ev-request",
}: {
  projectId: ProjectId;
  exchangeId: number;
  highlight?: string;
  initialTab?: "ev-request" | "ev-response";
}) {
  const [state, setState] = useState<
    { id: number; view: ExchangeView } | { id: number; error: string } | null
  >(null);
  const [tab, setTab] = useState<string>(initialTab);
  useEffect(() => {
    let cancelled = false;
    historyExchange(projectId, exchangeId).then(
      (view) => {
        if (!cancelled) setState({ id: exchangeId, view });
      },
      (e: unknown) => {
        if (!cancelled) setState({ id: exchangeId, error: formatError(e) });
      },
    );
    return () => {
      cancelled = true;
    };
  }, [projectId, exchangeId]);
  const current = state !== null && state.id === exchangeId ? state : null;
  if (current === null) return <p className="muted">Loading exchange #{exchangeId}…</p>;
  if ("error" in current) {
    return (
      <div className="notice notice-error" role="status">
        Exchange #{exchangeId} could not be loaded: {current.error}
      </div>
    );
  }
  const { view } = current;
  const tabs = [{ id: "ev-request", label: "Request" }];
  if (view.response !== null) tabs.push({ id: "ev-response", label: "Response" });
  const active = tabs.some((t) => t.id === tab) ? tab : "ev-request";
  return (
    <div className="scanner-evidence">
      <Tabs label={`Exchange #${exchangeId}`} active={active} onChange={setTab} tabs={tabs} />
      <div role="tabpanel" id={`panel-${active}`} aria-labelledby={`tab-${active}`}>
        {active === "ev-request" ? (
          <HttpView
            raw={messageText(view.request)}
            label={`Request of exchange #${exchangeId}`}
            highlight={highlight}
          />
        ) : view.response !== null ? (
          <HttpView
            raw={messageText(view.response)}
            label={`Response of exchange #${exchangeId}`}
            highlight={highlight}
          />
        ) : null}
      </div>
    </div>
  );
}

const NO_ISSUES: ScanIssue[] = [];

export function ScannerView(props: {
  projectId: ProjectId;
  projectName?: string;
  seed?: ScannerSeed | null;
  /**
   * Counts Collaborator polls that brought callbacks. A callback to a
   * scanner payload becomes a finding, so the list is read again.
   */
  oobFindingsSeq?: number;
}) {
  const [findings, keepFindings] = useKept<ScanIssue[]>(props.projectId, "scanner.findings", NO_ISSUES);
  const { again, follow, takenBack } = useFixedTrail(props.projectId);
  const setFindings = useCallback(
    (found: ScanIssue[]) => {
      follow(found);
      keepFindings(found);
    },
    [follow, keepFindings],
  );
  const [selected, setSelected] = useState<number | null>(null);
  // The occurrence whose exchanges the detail shows; the issue's strongest by default.
  const [chosen, setChosen] = useState<{
    issue: number;
    exchange: number | null;
    evidence: number | null;
    evidenceDeleted: boolean;
    text: string | null;
  } | null>(null);
  // What a run is doing, how to stop it and what it found belong to the
  // project, not to this view: the run goes on whatever is shown meanwhile.
  const [busy, setBusy] = useKept(props.projectId, "scanner.busy", false);
  const [active, setActive] = useKept(props.projectId, "scanner.active", false);
  const [paused, setPaused] = useKept(props.projectId, "scanner.paused", false);
  const [points, setPoints] = useState<ScanInsertionPoints>(DEFAULT_POINTS);
  const noPoints = !Object.values(points).some(Boolean);
  const [tier, setTier] = useState<ScanTier>("normal");
  const [error, setError] = useKept<string | null>(props.projectId, "scanner.error", null);
  const [saved, setSaved] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  // The kind of scan that last finished, so an empty list says what it means.
  const [lastScan, setLastScan] = useKept<"passive" | "active" | null>(props.projectId, "scanner.last", null);
  const [stopping, setStopping] = useKept(props.projectId, "scanner.stopping", false);
  const [progress, setProgress] = useKept<ActiveScanProgress | null>(props.projectId, "scanner.progress", null);
  const [report, setReport] = useKept<ActiveScanReport | null>(props.projectId, "scanner.report", null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [burpDismissed, setBurpDismissed] = useState(false);
  const [queued, setQueued] = useState<HistoryRow | null>(props.seed?.row ?? null);
  // A host from the site map, waiting for Start; the crawl's limits.
  const [hostQueued, setHostQueued] = useState<ScanHost | null>(props.seed?.host ?? null);
  const [hostPages, setHostPages] = useState("100");
  const [hostDepth, setHostDepth] = useState("3");
  const [crawling, setCrawling] = useKept(props.projectId, "scanner.crawling", false);
  const [crawl, setCrawl] = useKept<{ root: string; report: CrawlReport; stopped: boolean } | null>(
    props.projectId,
    "scanner.crawl",
    null,
  );
  const crawlStoppedRef = useKeptRef(props.projectId, "scanner.crawlStopped", false);
  const [crawlNow, setCrawlNow] = useState<CrawlProgress | null>(null);
  // A request or host sent here while the view is open is offered beside
  // whatever is running; the run, and its Stop, stay.
  const seed = props.seed ?? null;
  const [applied, setApplied] = useState(seed);
  if (seed !== null && seed !== applied) {
    setApplied(seed);
    setQueued(seed.row ?? null);
    setHostQueued(seed.host ?? null);
    setHostPages("100");
    setHostDepth("3");
  }
  const pagesNumber = /^\d+$/.test(hostPages.trim()) ? Number(hostPages.trim()) : NaN;
  const depthNumber = /^\d+$/.test(hostDepth.trim()) ? Number(hostDepth.trim()) : NaN;
  const pagesProblem =
    pagesNumber >= 1 && pagesNumber <= HOST_MAX_PAGES ? null : `Give a whole number from 1 to ${HOST_MAX_PAGES}.`;
  const depthProblem =
    depthNumber >= 0 && depthNumber <= HOST_MAX_DEPTH ? null : `Give a whole number from 0 to ${HOST_MAX_DEPTH}.`;

  // Of two reads under way, only the later one counts: the earlier can hold
  // a mark that the tester has taken back since.
  const reads = useRef(0);
  const load = useCallback(() => {
    reads.current += 1;
    const read = reads.current;
    scanFindings(props.projectId).then(
      (f) => {
        if (read !== reads.current) return;
        setFindings(f);
        setLoaded(true);
        setLoadError(null);
      },
      (e: unknown) => setLoadError(formatError(e)),
    );
  }, [props.projectId, setFindings]);

  useEffect(load, [load]);

  // A Collaborator poll brought callbacks, which may have raised findings
  // after the scan ended: read the list again.
  const oobSeq = props.oobFindingsSeq ?? 0;
  const seenOobSeq = useRef(oobSeq);
  useEffect(() => {
    if (seenOobSeq.current === oobSeq) return;
    seenOobSeq.current = oobSeq;
    load();
  }, [oobSeq, load]);

  const runScan = useCallback(
    async (ids?: number[]) => {
      setBusy(true);
      setError(null);
      setReport(null);
      try {
        setFindings(await scanPassive(props.projectId, ids));
        setLoaded(true);
        setLoadError(null);
        setLastScan("passive");
      } catch (e) {
        setError(formatError(e));
      } finally {
        setBusy(false);
      }
    },
    [props.projectId, setBusy, setError, setFindings, setLastScan, setReport],
  );

  const runActive = useCallback(
    async (ids?: number[]) => {
      setBusy(true);
      setActive(true);
      setError(null);
      setReport(null);
      try {
        const r = await scanActive(props.projectId, ids, points, tier);
        setFindings(r.findings);
        setReport(r);
        setLoaded(true);
        setLoadError(null);
        setLastScan("active");
      } catch (e) {
        setError(formatError(e));
      } finally {
        setBusy(false);
        setActive(false);
        setPaused(false);
        setStopping(false);
        setProgress(null);
      }
    },
    [props.projectId, points, tier, setActive, setBusy, setError, setFindings, setLastScan, setPaused, setProgress, setReport, setStopping],
  );

  // Whether an active scan would plant Collaborator payloads. Collaborator's
  // settings can change in its own tab while this view stays mounted, so
  // the engine is asked again now and then.
  const [oobState, setOobState] = useState<ScanOobState | "error" | null>(null);
  useEffect(() => {
    let cancelled = false;
    const read = () => {
      scanOobState(props.projectId).then(
        (s) => {
          if (!cancelled) setOobState(s);
        },
        () => {
          if (!cancelled) setOobState("error");
        },
      );
    };
    read();
    const timer = window.setInterval(read, OOB_STATE_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [props.projectId]);

  // What each kind of finding is, from the engine's catalogue. Read once;
  // it does not change while the app runs.
  const [issueTypes, setIssueTypes] = useState<Map<string, ScanIssueType> | "error" | null>(null);
  useEffect(() => {
    let cancelled = false;
    scanIssueTypes().then(
      (types) => {
        if (!cancelled) setIssueTypes(new Map(types.map((t) => [t.kind, t])));
      },
      () => {
        if (!cancelled) setIssueTypes("error");
      },
    );
    return () => {
      cancelled = true;
    };
  }, []);

  // While an active scan runs, ask the engine how far it has got. Asking at
  // a fixed pace means a fast scan never floods the window.
  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    const ask = () => {
      scanProgress(props.projectId).then(
        (p) => {
          if (!cancelled && p !== null) setProgress(p);
        },
        () => {
          // A missed read leaves the last counts in place; the summary at
          // the end is the record.
        },
      );
    };
    const timer = window.setInterval(ask, PROGRESS_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [active, props.projectId, setProgress]);

  // Scan this host: crawl from its root within scope (the crawl keeps to the
  // host and the scope gate checks each request), passive checks on each page,
  // then an active scan of exactly what the crawl recorded.
  const runHost = useCallback(
    async (h: ScanHost) => {
      const root = hostRoot(h);
      crawlStoppedRef.current = false;
      setBusy(true);
      setCrawlNow(null);
      setCrawling(true);
      setError(null);
      setReport(null);
      setCrawl(null);
      let ids: number[] = [];
      try {
        const c = await crawlRun(props.projectId, [root], pagesNumber, depthNumber);
        setFindings(c.findings);
        setLoaded(true);
        setLoadError(null);
        setLastScan("passive");
        setCrawl({ root, report: c, stopped: crawlStoppedRef.current });
        if (!crawlStoppedRef.current) ids = c.exchange_ids;
      } catch (e) {
        setError(formatError(e));
      } finally {
        setCrawling(false);
        setStopping(false);
        setBusy(false);
      }
      if (ids.length > 0) await runActive(ids);
    },
    [props.projectId, pagesNumber, depthNumber, runActive, crawlStoppedRef, setBusy, setCrawl, setCrawling, setError, setFindings, setLastScan, setReport, setStopping],
  );

  // While the crawl runs, ask the engine how far it has got, at the same
  // pace as an active scan's progress.
  useEffect(() => {
    if (!crawling) return;
    let cancelled = false;
    const ask = () => {
      crawlProgress(props.projectId).then(
        (p) => {
          if (!cancelled) setCrawlNow(p);
        },
        () => {
          // A missed read leaves the last counts; the summary at the end is the record.
        },
      );
    };
    const timer = window.setInterval(ask, PROGRESS_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [crawling, props.projectId]);

  const stopCrawl = useCallback(() => {
    crawlStoppedRef.current = true;
    setStopping(true);
    crawlCancel(props.projectId).catch((e: unknown) => {
      setStopping(false);
      setError(formatError(e));
    });
  }, [props.projectId, crawlStoppedRef, setError, setStopping]);

  const stopActive = useCallback(() => {
    setStopping(true);
    scanCancel(props.projectId).catch((e: unknown) => {
      setStopping(false);
      setError(formatError(e));
    });
  }, [props.projectId, setError, setStopping]);

  const togglePause = useCallback(() => {
    const next = !paused;
    scanPause(props.projectId, next).then(
      (running) => {
        if (running) setPaused(next);
      },
      (e: unknown) => setError(formatError(e)),
    );
  }, [props.projectId, paused, setError, setPaused]);

  const exportReport = useCallback(
    async (format: "html" | "xml" | "burp-issues") => {
      setBusy(true);
      setError(null);
      setSaved(null);
      try {
        const name = props.projectName ?? "project";
        const path = await scanReportSave(
          props.projectId,
          name,
          format,
          format === "burp-issues" && burpDismissed,
        );
        if (path !== null) setSaved(`Saved the report to ${path}`);
      } catch (e) {
        setError(formatError(e));
      } finally {
        setBusy(false);
      }
    },
    [props.projectId, props.projectName, burpDismissed, setBusy, setError],
  );

  const clear = useCallback(async () => {
    setBusy(true);
    setConfirmClear(false);
    try {
      await scanClear(props.projectId);
      setFindings([]);
      setSelected(null);
    } catch (e) {
      setError(formatError(e));
    } finally {
      setBusy(false);
    }
  }, [props.projectId, setBusy, setError, setFindings]);

  // Issues that are not open are counted apart, so the severity counts are what is.
  const counts = SEVERITY_ORDER.map(
    (s) => [s, findings.filter((f) => f.severity === s && isOpen(f)).length] as const,
  );
  const againCount = findings.filter((f) => isOpen(f) && again[f.id] !== undefined).length;
  const dismissedCount = findings.filter((f) => f.dismissed_at !== null).length;
  const open = findings.find((f) => f.id === selected) ?? null;
  const openAgain = open === null ? undefined : again[open.id];
  const picked = open !== null && chosen !== null && chosen.issue === open.id ? chosen : null;
  const shownExchange = open === null ? null : picked !== null ? picked.exchange : open.exchange_id;
  const shownProbe = open === null ? null : picked !== null ? picked.evidence : open.evidence_exchange_id;
  const probeDeleted = open === null ? false : picked !== null ? picked.evidenceDeleted : open.evidence_deleted;
  const shownMark = evidenceMark(open === null ? null : picked !== null ? picked.text : open.evidence);
  // Open issues first and dismissed ones last, then highest severity first; the engine's order
  // is kept within a level.
  const sorted = [...findings].sort(
    (a, b) =>
      stateRank(a) - stateRank(b) ||
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );
  const stateRef = useRef<HTMLDivElement>(null);
  const settle = (change: Promise<void>, reopened?: number) => {
    change.then(
      () => {
        if (reopened !== undefined) takenBack(reopened);
        load();
        // The button that was pressed goes away; the keyboard stays with the issue.
        stateRef.current?.focus();
      },
      (e: unknown) => setError(formatError(e)),
    );
  };
  const markFixed = (issueId: number) => settle(scanIssueMarkFixed(props.projectId, issueId));
  const dismiss = (issueId: number) => settle(scanIssueDismiss(props.projectId, issueId, true));
  const reopen = (issueId: number) => settle(scanIssueDismiss(props.projectId, issueId, false), issueId);
  const columns: Column<ScanIssue>[] = [
    { key: "sev", header: "Severity", width: "120px", render: (f) => <SeverityChip severity={f.severity} /> },
    {
      key: "issue",
      header: "Issue",
      clip: true,
      render: (f) => (
        <>
          {visibleText(f.title)} <IssueStateTag issue={f} again={again[f.id] !== undefined} />
        </>
      ),
    },
    { key: "host", header: "Origin", width: "20%", mono: true, clip: true, render: (f) => visibleText(issueOrigin(f)) },
    { key: "path", header: "Where", width: "22%", mono: true, clip: true, render: (f) => visibleText(issuePlace(f)) },
    { key: "seen", header: "Seen", width: "90px", render: (f) => seenText(f) },
    { key: "conf", header: "Confidence", width: "100px", render: (f) => CONFIDENCE_WORDS[f.confidence] },
  ];

  return (
    <div className="scanner-view">
      <header className="view-header">
        <h1>Scanner</h1>
        <p className="view-sub">
          Passive checks read the traffic already in history and send nothing. Active checks re-send
          a request with crafted values in the places chosen below, through the scope gate.
          Scanning all of history probes recorded GET requests only; a request sent here from
          history is probed at its own method.
        </p>
      </header>

      {queued !== null && (
        <section className="scanner-queued" aria-label="Request to scan">
          <span className="mono wrap">
            <strong>{queued.method}</strong> {queued.scheme}://{hostPort(queued.host, queued.port, queued.scheme)}
            {visibleText(queued.path)}
          </span>
          <span className="scanner-queued-actions">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void runScan([queued.id])}
              disabled={busy}
            >
              Passive check
            </button>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => void runActive([queued.id])}
              disabled={busy || noPoints}
            >
              Active scan this request
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setQueued(null)}
              disabled={busy}
            >
              Dismiss
            </button>
          </span>
        </section>
      )}

      {hostQueued !== null && (
        <section className="scanner-queued scanner-host" aria-label="Host to scan">
          <span className="mono wrap">
            <strong>Scan this host</strong> {visibleText(hostRoot(hostQueued))}
          </span>
          <p className="field-hint">
            Crawls from {hostQueued.start === "/" ? "the root" : "the in-scope page nearest the root"},
            following links on this host only; the scope is checked for each request. Each page is recorded and passive-checked, then the active scan audits what the
            crawl found, with the places and depth chosen below.
          </p>
          <span className="scanner-queued-actions">
            <label className="scanner-host-field">
              <span>Pages at most</span>
              <input
                className="text-input"
                inputMode="numeric"
                value={hostPages}
                disabled={busy}
                aria-invalid={pagesProblem !== null}
                aria-describedby={pagesProblem !== null ? "scanner-host-pages-problem" : undefined}
                onChange={(e) => setHostPages(e.target.value)}
              />
            </label>
            <label className="scanner-host-field">
              <span>Link depth</span>
              <input
                className="text-input"
                inputMode="numeric"
                value={hostDepth}
                disabled={busy}
                aria-invalid={depthProblem !== null}
                aria-describedby={depthProblem !== null ? "scanner-host-depth-problem" : undefined}
                onChange={(e) => setHostDepth(e.target.value)}
              />
            </label>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => void runHost(hostQueued)}
              disabled={busy || noPoints || pagesProblem !== null || depthProblem !== null}
            >
              Crawl and scan
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setHostQueued(null)}
              disabled={busy}
            >
              Dismiss
            </button>
          </span>
          {pagesProblem !== null && (
            <span id="scanner-host-pages-problem" className="field-error">
              Pages at most: {pagesProblem}
            </span>
          )}
          {depthProblem !== null && (
            <span id="scanner-host-depth-problem" className="field-error">
              Link depth: {depthProblem}
            </span>
          )}
        </section>
      )}

      <fieldset className="scanner-points" disabled={busy}>
        <legend>Where active scans place payloads</legend>
        {POINT_CHOICES.map(({ key, label }) => (
          <label key={key} className="checkbox-label">
            <input
              type="checkbox"
              checked={points[key]}
              onChange={(e) => setPoints((p) => ({ ...p, [key]: e.target.checked }))}
            />
            {label}
          </label>
        ))}
        {noPoints && <span className="field-error">Choose at least one place for payloads.</span>}
      </fieldset>

      <label className="scanner-tier">
        <span>Active scan depth</span>
        <select
          className="select-input"
          value={tier}
          disabled={busy}
          aria-describedby="scanner-tier-hint"
          onChange={(e) => setTier(e.target.value as ScanTier)}
        >
          {TIER_CHOICES.map(({ value, label }) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <span id="scanner-tier-hint" className="field-hint">
          {TIER_CHOICES.find((t) => t.value === tier)?.hint}
        </span>
      </label>

      {oobState !== null && (
        <p className="field-hint scanner-oob">
          {visibleText(oobLine(oobState))}
        </p>
      )}

      <div className="scanner-actions">
        <button type="button" className="btn btn-primary" onClick={() => void runScan()} disabled={busy}>
          {busy && !active ? "Scanning…" : "Scan history"}
        </button>
        <button type="button" className="btn" onClick={() => void runActive()} disabled={busy || noPoints}>
          {active
            ? stopping
              ? "Stopping…"
              : paused
                ? "Active scan paused"
                : "Active scanning…"
            : "Active scan GET history"}
        </button>
        {crawling && (
          <button type="button" className="btn btn-danger" onClick={stopCrawl} disabled={stopping}>
            {stopping ? "Stopping…" : "Stop crawl"}
          </button>
        )}
        {active && (
          <>
            <button
              type="button"
              className="btn"
              onClick={togglePause}
              aria-pressed={paused}
              disabled={stopping}
            >
              {paused ? "Resume" : "Pause"}
            </button>
            <button type="button" className="btn btn-danger" onClick={stopActive} disabled={stopping}>
              Stop
            </button>
          </>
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
            <button
              type="button"
              className="btn"
              onClick={() => void exportReport("burp-issues")}
              disabled={busy}
              title="Findings in Burp's issues XML, which DefectDojo and similar trackers import"
            >
              Export Burp issues
            </button>
            {dismissedCount > 0 && (
              <label
                className="checkbox-label"
                title="Burp's format cannot mark an issue as dismissed. The HTML and XML reports always list dismissed issues, marked as dismissed."
              >
                <input
                  type="checkbox"
                  checked={burpDismissed}
                  disabled={busy}
                  onChange={(e) => setBurpDismissed(e.target.checked)}
                />
                Include dismissed issues
              </label>
            )}
            {confirmClear ? (
              <span className="scanner-confirm" role="group" aria-label="Confirm clearing findings">
                <span>
                  Clear all {findings.length} issue{findings.length === 1 ? "" : "s"} and every
                  occurrence? They come back only by scanning again.
                </span>
                <button type="button" className="btn btn-danger" onClick={clear} disabled={busy}>
                  Clear {findings.length}
                </button>
                <button type="button" className="btn" onClick={() => setConfirmClear(false)}>
                  Keep them
                </button>
              </span>
            ) : (
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => setConfirmClear(true)}
                disabled={busy}
              >
                Clear findings
              </button>
            )}
          </>
        )}
        <span className="scanner-counts" role="group" aria-label="Findings by severity">
          {counts.map(([sev, n]) => (
            <span key={sev} className={`scanner-pill sev-${sev}`}>
              {SEVERITY_LABEL[sev]} {n}
            </span>
          ))}
          {closedCounts(findings).map(([state, n]) => (
            <span key={state} className="scanner-pill">
              {state} {n}
            </span>
          ))}
        </span>
      </div>

      {active && <ScanProgressPanel progress={progress} paused={paused} stopping={stopping} />}

      {error !== null && (
        <div className="notice notice-error ws-alert" role="status">
          {error}
        </div>
      )}

      {loadError !== null && loaded && (
        <div className="notice notice-error ws-alert" role="status">
          The findings could not be refreshed; the list shows what was last read. {loadError}
        </div>
      )}

      {saved !== null && (
        <div className="notice notice-ok ws-alert" role="status">
          {saved}
        </div>
      )}

      {againCount > 0 && (
        <div className="notice ws-alert" role="status">
          {foundAgainText(againCount)}
        </div>
      )}

      {crawling && (
        <div className="scanner-progress" role="status">
          {visibleText(crawlLine(hostQueued === null ? "" : hostRoot(hostQueued), crawlNow))}
        </div>
      )}

      {crawl !== null && (
        <div className="notice ws-alert" role="status">
          <p>{visibleText(crawlSummary(crawl.root, crawl.report, crawl.stopped))}</p>
        </div>
      )}

      {report !== null && !active && (
        <section className="scan-progress" aria-label="Last active scan">
          <div className="scan-progress-head">
            <span
              className={`scan-progress-dot ${report.failed + report.refused > 0 || report.cancelled ? "is-held" : "is-done"}`}
              aria-hidden="true"
            />
            <p className="scan-progress-state" role="status">
              <strong>{report.cancelled ? "Stopped" : "Finished"}.</strong> {activeSummary(report)}
            </p>
          </div>
          {report.errors.length > 0 && (
            <ul className="scanner-errors">
              {report.errors.map((e) => (
                <li key={e.reason}>
                  <span className="mono wrap">{visibleText(e.reason)}</span> ({e.count})
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {findings.length === 0 ? (
        loadError !== null && !loaded ? (
          <EmptyState
            icon="list"
            title="The findings could not be loaded"
            level={2}
            actions={
              <button type="button" className="btn" onClick={load}>
                Try again
              </button>
            }
          >
            {loadError}
          </EmptyState>
        ) : !loaded ? (
          <EmptyState icon="list" title="Loading…" level={2}>
            Reading this project's findings.
          </EmptyState>
        ) : busy && active ? null : busy ? (
          <EmptyState icon="list" aelo="focused" title="Scanning…" level={2}>
            Findings appear here when the scan finishes.
          </EmptyState>
        ) : lastScan === "passive" ? (
          <EmptyState icon="list" aelo="focused" title="That scan found nothing" level={2}>
            The passive checks found no issue in the traffic they read. Capture more traffic in
            Proxy to give them more to read.
          </EmptyState>
        ) : lastScan === "active" ? (
          <EmptyState icon="list" aelo="focused" title="That scan found nothing" level={2}>
            No probe showed an issue. The summary above says how many probes were answered,
            refused or failed.
          </EmptyState>
        ) : (
          <EmptyState icon="list" aelo="focused" title="No findings yet" level={2}>
            Capture traffic in Proxy, then scan history. You can also send a single request here
            with Send to Scanner.
          </EmptyState>
        )
      ) : (
        <div className="scanner-body">
          <div className="scanner-list">
            <DataTable
              label="Findings"
              // Beside an open finding the list keeps what tells issues apart;
              // origin, sightings and confidence are in the finding itself.
              columns={open === null ? columns : columns.filter((c) => COMPACT_KEYS.has(c.key))}
              rows={sorted}
              rowId={(f) => String(f.id)}
              rowClass={(f) => (f.dismissed_at !== null || f.fixed_at !== null ? "row-dismissed" : undefined)}
              selectedId={selected === null ? null : String(selected)}
              onSelect={(id) => setSelected(Number(id))}
            />
          </div>

          {open !== null && (
            <aside className="scanner-detail" aria-labelledby="finding-title">
              <h2 id="finding-title">{visibleText(open.title)}</h2>
              <p className="scanner-sev-line">
                <SeverityChip severity={open.severity} /> {CONFIDENCE_WORDS[open.confidence]}{" "}
                confidence · seen {seenText(open)}
              </p>
              <div
                ref={stateRef}
                tabIndex={-1}
                className="scanner-issue-state"
                role="group"
                aria-label="What became of this issue"
              >
                <p>
                  {open.dismissed_at !== null ? (
                    <>
                      <IssueStateTag issue={open} />{" "}
                      <span className="muted">{formatTime(open.dismissed_at).slice(0, 16)}.</span> You set it
                      aside; the HTML and XML reports still list it, marked as dismissed.
                    </>
                  ) : open.fixed_at !== null ? (
                    <>
                      <IssueStateTag issue={open} />{" "}
                      <span className="muted">{formatTime(open.fixed_at).slice(0, 16)}.</span> Your word,
                      not a scan&apos;s result. A scan that finds it again opens it. Reports still list it, with
                      your mark.
                    </>
                  ) : open.retest_clean_at !== null ? (
                    <>
                      <IssueStateTag issue={open} />{" "}
                      <span className="muted">{formatTime(open.retest_clean_at).slice(0, 16)}.</span> An active
                      scan sent this check to this place again, and its answers showed it is gone.
                      That scan&apos;s view only; the issue and its sightings are kept.
                    </>
                  ) : (
                    <>
                      {openAgain !== undefined ? (
                        <>
                          <IssueStateTag issue={open} again /> You marked it as fixed{" "}
                          {formatTime(openAgain).slice(0, 16)}, and it was found again{" "}
                          {formatTime(open.last_seen_at).slice(0, 16)}.
                        </>
                      ) : (
                        <>
                          <span className="issue-state-tag is-open">Open</span> Found and not set aside.
                        </>
                      )}
                      {open.retest_note !== null && (
                        <>
                          {" "}
                          The last scan did not re-test it: {visibleText(open.retest_note)}. Check it by hand,
                          then mark it as fixed if it is gone.
                        </>
                      )}
                      {open.retest_unproven && (
                        <>
                          {" "}
                          The last scan can&apos;t show whether this is gone. Check it by hand, then mark it as
                          fixed.
                        </>
                      )}
                    </>
                  )}
                </p>
                <span className="scanner-issue-actions">
                  {isOpen(open) && (
                    <button type="button" className="btn btn-sm" onClick={() => markFixed(open.id)}>
                      Mark as fixed
                    </button>
                  )}
                  {open.dismissed_at === null && (
                    <button type="button" className="btn btn-sm" onClick={() => dismiss(open.id)}>
                      Dismiss
                    </button>
                  )}
                  {!isOpen(open) && (
                    <button type="button" className="btn btn-sm" onClick={() => reopen(open.id)}>
                      Reopen
                    </button>
                  )}
                </span>
              </div>
              <dl>
                <dt>Where</dt>
                <dd className="mono wrap">
                  {visibleText(issueOrigin(open))} {visibleText(issuePlace(open))}
                </dd>
                <dt>What it means</dt>
                <dd>{visibleText(open.detail)}</dd>
                {open.evidence !== null && (
                  <>
                    <dt>Evidence</dt>
                    <dd className="mono wrap">{visibleText(open.evidence)}</dd>
                  </>
                )}
                <dt>What to do</dt>
                <dd>{visibleText(open.remediation)}</dd>
                <IssueTypeAbout kind={open.kind} types={issueTypes} />
                <dt>Occurrences</dt>
                <dd>
                  <Occurrences
                    projectId={props.projectId}
                    issue={open}
                    chosen={shownExchange}
                    onChoose={(o) =>
                      setChosen({
                        issue: open.id,
                        exchange: o.exchange_id,
                        evidence: o.evidence_exchange_id,
                        evidenceDeleted: o.evidence_deleted,
                        text: o.evidence,
                      })
                    }
                  />
                </dd>
                {shownProbe !== null && (
                  <>
                    <dt>Probe that showed it</dt>
                    <dd>
                      <FindingEvidence
                        key={`probe-${shownProbe}`}
                        projectId={props.projectId}
                        exchangeId={shownProbe}
                        highlight={shownMark}
                        initialTab="ev-response"
                      />
                    </dd>
                  </>
                )}
                {shownProbe === null && probeDeleted && (
                  <>
                    <dt>Probe that showed it</dt>
                    <dd className="muted">
                      The probe's exchange was deleted from history. Scan again to see a new one.
                    </dd>
                  </>
                )}
                <dt>{shownProbe !== null || probeDeleted ? "Recorded request" : "Exchange"}</dt>
                <dd>
                  {shownExchange === null ? (
                    <span className="muted">This finding is not tied to one exchange.</span>
                  ) : (
                    <FindingEvidence
                      key={`base-${shownExchange}`}
                      projectId={props.projectId}
                      exchangeId={shownExchange}
                      highlight={shownProbe === null && !probeDeleted ? shownMark : undefined}
                    />
                  )}
                </dd>
              </dl>
            </aside>
          )}
        </div>
      )}
    </div>
  );
}
