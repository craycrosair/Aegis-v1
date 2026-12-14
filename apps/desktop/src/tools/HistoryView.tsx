// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { formatError } from "../App";
import { historyExchange, historyQuery, repeaterFromExchange } from "../api";
import type { BodyView } from "../bindings/BodyView";
import type { ExchangeView } from "../bindings/ExchangeView";
import type { HistoryQuery } from "../bindings/HistoryQuery";
import type { HistoryRow } from "../bindings/HistoryRow";
import type { MessageView } from "../bindings/MessageView";
import type { ProjectId } from "../bindings/ProjectId";
import type { RepeaterTabView } from "../bindings/RepeaterTabView";
import type { Column } from "../ui/DataTable";
import { HttpView } from "../ui/HttpView";
import { EmptyState, SplitPane, Tabs } from "../ui/primitives";
import { formatBytes, formatTime, headerLines, startLine } from "./text";
import { useReportFocus } from "../kiro/context";
import { VirtualTable } from "./VirtualTable";

const PAGE_SIZE = 200;
const LIVE_POLL_MS = 2000;
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

interface Filters {
  text: string;
  host: string;
  method: string;
  status: string;
  mime: string;
  scope: "" | "in" | "out";
  from: string;
  to: string;
  url: string;
}

const NO_FILTERS: Filters = {
  text: "",
  host: "",
  method: "",
  status: "",
  mime: "",
  scope: "",
  from: "",
  to: "",
  url: "",
};

/** Turns the form into a query, or explains what is wrong with it. */
export function toQuery(f: Filters): HistoryQuery | string {
  const text = f.text.trim();
  if (text !== "" && text.length < 3) return "A search needs at least three characters.";
  let status: number | null = null;
  let statusClass: number | null = null;
  const s = f.status.trim().toLowerCase();
  if (/^[1-5]xx$/.test(s)) statusClass = Number(s[0]);
  else if (/^\d{3}$/.test(s)) status = Number(s);
  else if (s !== "") return "Status is a code such as 404, or a class such as 4xx.";
  const time = (value: string): number | null | string => {
    if (value === "") return null;
    const ms = new Date(value).getTime();
    return Number.isNaN(ms) ? "The time is not valid." : ms;
  };
  const from = time(f.from);
  const to = time(f.to);
  if (typeof from === "string") return from;
  if (typeof to === "string") return to;
  const blank = (v: string) => (v.trim() === "" ? null : v.trim());
  return {
    host: blank(f.host),
    method: blank(f.method),
    status,
    status_class: statusClass,
    mime: blank(f.mime),
    in_scope: f.scope === "" ? null : f.scope === "in",
    from,
    // The form picks a minute; include all of it.
    to: to === null ? null : to + 59_999,
    url_contains: blank(f.url),
    text: text === "" ? null : text,
  };
}

const COLUMNS: Column<HistoryRow>[] = [
  { key: "id", header: "#", width: "64px", numeric: true, render: (r) => r.id },
  { key: "time", header: "Time", width: "104px", mono: true, render: (r) => formatTime(r.started_at).slice(11) },
  { key: "method", header: "Method", width: "72px", mono: true, render: (r) => r.method },
  { key: "host", header: "Host", width: "22%", clip: true, render: (r) => (r.port === (r.scheme === "https" ? 443 : 80) ? r.host : `${r.host}:${r.port}`) },
  { key: "path", header: "Path", clip: true, mono: true, render: (r) => r.path },
  {
    key: "status",
    header: "Status",
    width: "64px",
    numeric: true,
    render: (r) => (r.error !== null ? <span className="status-error" title={r.error}>Error</span> : (r.status ?? "")),
  },
  { key: "size", header: "Size", width: "76px", numeric: true, render: (r) => formatBytes(r.response_size) },
  { key: "mime", header: "Type", width: "112px", clip: true, render: (r) => r.mime ?? "" },
  { key: "ms", header: "ms", width: "60px", numeric: true, render: (r) => r.duration_ms ?? "" },
  {
    key: "flags",
    header: "Notes",
    width: "120px",
    clip: true,
    render: (r) =>
      [r.edited ? "edited" : "", r.source === "repeater" ? "Repeater" : "", r.in_scope ? "" : "out of scope"]
        .filter(Boolean)
        .join(", "),
  },
];

function BodyNotes({ body }: { body: BodyView | null }) {
  if (body === null) return null;
  const notes: string[] = [];
  if (!body.stored) notes.push("The body was counted but not stored: the project's storage limit was reached.");
  if (body.truncated) notes.push(`Only part of the ${formatBytes(body.size)} body was kept.`);
  if (body.raw_shortened || body.decoded_shortened) notes.push("Only the first 2 MB are shown here.");
  if (body.binary) notes.push("The body is not text; bytes that are not printable are shown escaped.");
  if (body.decode_problem !== null) notes.push(`The body could not be decoded: ${body.decode_problem}`);
  if (notes.length === 0) return null;
  return (
    <ul className="body-notes">
      {notes.map((n) => (
        <li key={n}>{n}</li>
      ))}
    </ul>
  );
}

type MessageMode = "raw" | "headers" | "decoded";

function MessagePanel({ message, label }: { message: MessageView; label: string }) {
  const [mode, setMode] = useState<MessageMode>("raw");
  const body = message.body;
  const head = message.head.replace(/\r\n/g, "\n").replace(/\n+$/, "");
  const raw = body === null ? head : `${head}\n\n${body.raw}`;
  const decoded = body?.decoded ?? null;
  return (
    <div className="tabpanel-fill">
      <div className="message-bar">
        <Tabs
          label={`${label} view`}
          active={mode}
          onChange={(id) => setMode(id as MessageMode)}
          tabs={[
            { id: "raw", label: "Raw" },
            { id: "headers", label: "Headers" },
            { id: "decoded", label: "Decoded" },
          ]}
        />
      </div>
      <div className="panel-body" role="tabpanel" id={`panel-${mode}`} aria-labelledby={`tab-${mode}`}>
        {mode !== "headers" && <BodyNotes body={body} />}
        {mode === "raw" && <HttpView raw={raw} label={`${label}, raw`} />}
        {mode === "decoded" &&
          (decoded === null ? (
            <>
              <p className="muted panel-pad">
                {body === null || body.size === 0
                  ? "This message has no body."
                  : "The body has no content coding, so it is shown as received."}
              </p>
              <HttpView raw={raw} label={`${label}, as received`} />
            </>
          ) : (
            <HttpView raw={`${head}\n\n${decoded}`} label={`${label}, decoded`} />
          ))}
        {mode === "headers" && (
          <table className="data-table headers-table">
            <caption className="mono">{startLine(head)}</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Value</th>
              </tr>
            </thead>
            <tbody>
              {headerLines(head).map((h, i) => (
                <tr key={i}>
                  <td className="mono">{h.name}</td>
                  <td className="mono wrap">{h.value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

/** A message as text, as the Raw view shows it. */
export function messageText(message: MessageView): string {
  const head = message.head.replace(/\r\n/g, "\n").replace(/\n+$/, "");
  return message.body === null ? head : `${head}\n\n${message.body.raw}`;
}

export interface ComparerItem {
  label: string;
  text: string;
}

function ExchangeDetail(props: {
  view: ExchangeView;
  onSendToRepeater: () => void;
  onSendToComparer?: (item: ComparerItem) => void;
  sending: boolean;
}) {
  const { view } = props;
  const tabs = [
    { id: "request", label: "Request" },
    { id: "response", label: "Response" },
  ];
  if (view.original_request !== null) tabs.push({ id: "original-request", label: "Request as received" });
  if (view.original_response !== null) tabs.push({ id: "original-response", label: "Response as received" });
  const [tab, setTab] = useState("request");
  const active = tabs.some((t) => t.id === tab) ? tab : "request";
  return (
    <div className="panel">
      <div className="detail-bar">
        <Tabs label="Message" active={active} onChange={setTab} tabs={tabs} />
        <span className="grow" />
        <button type="button" className="btn btn-sm" disabled={props.sending} onClick={props.onSendToRepeater}>
          Send to Repeater
        </button>
        {props.onSendToComparer !== undefined && (active === "request" || (active === "response" && view.response !== null)) && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              const message = active === "request" ? view.request : view.response;
              if (message === null) return;
              props.onSendToComparer?.({
                label: `#${view.row.id} ${active} ${view.row.method} ${view.row.host}${view.row.path}`,
                text: messageText(message),
              });
            }}
          >
            Send to Comparer
          </button>
        )}
      </div>
      {view.row.error !== null && (
        <div className="notice notice-error ws-alert" role="status">
          {view.row.error}
        </div>
      )}
      {active === "request" && <MessagePanel key={`q${view.row.id}`} message={view.request} label="Request" />}
      {active === "response" &&
        (view.response === null ? (
          <p className="muted panel-pad">No response was received.</p>
        ) : (
          <MessagePanel key={`s${view.row.id}`} message={view.response} label="Response" />
        ))}
      {active === "original-request" && view.original_request !== null && (
        <div className="panel-body">
          <HttpView raw={view.original_request} label="Request as received" />
        </div>
      )}
      {active === "original-response" && view.original_response !== null && (
        <div className="panel-body">
          <HttpView raw={view.original_response} label="Response as received" />
        </div>
      )}
    </div>
  );
}

export function HistoryView(props: {
  projectId: ProjectId;
  onSendToRepeater: (tab: RepeaterTabView) => void;
  onSendToComparer?: (item: ComparerItem) => void;
}) {
  const { projectId } = props;
  const [form, setForm] = useState<Filters>(NO_FILTERS);
  const [query, setQuery] = useState<HistoryQuery | null>(() => toQuery(NO_FILTERS) as HistoryQuery);
  const [showFilters, setShowFilters] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [rows, setRows] = useState<HistoryRow[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [pages, setPages] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [live, setLive] = useState(true);
  const [selected, setSelected] = useState<number | null>(null);
  const [loadedDetail, setDetail] = useState<ExchangeView | null>(null);
  const detail = loadedDetail !== null && loadedDetail.row.id === selected ? loadedDetail : null;
  const [sending, setSending] = useState(false);
  useReportFocus({ exchange_id: selected });
  const querySeq = useRef(0);
  const detailSeq = useRef(0);
  const loadingMore = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const loadFirst = useCallback(
    (q: HistoryQuery) => {
      const seq = ++querySeq.current;
      const current = () => mounted.current && seq === querySeq.current;
      return historyQuery(projectId, q, null, PAGE_SIZE).then(
        (page) => {
          if (!current()) return;
          setRows(page.rows);
          setNext(page.next);
          setPages(1);
          setError(null);
          setLoading(false);
        },
        (err: unknown) => {
          if (!current()) return;
          setError(formatError(err));
          setLoading(false);
        },
      );
    },
    [projectId],
  );

  useEffect(() => {
    if (query !== null) void loadFirst(query);
  }, [query, loadFirst]);

  // New traffic shows up while only the first page is loaded; once the
  // operator pages further, the list holds still until Refresh.
  useEffect(() => {
    if (!live || query === null || pages > 1) return;
    const timer = window.setInterval(() => void loadFirst(query), LIVE_POLL_MS);
    return () => window.clearInterval(timer);
  }, [live, query, pages, loadFirst]);

  const loadMore = useCallback(() => {
    if (next === null || query === null || loadingMore.current) return;
    loadingMore.current = true;
    const seq = querySeq.current;
    historyQuery(projectId, query, next, PAGE_SIZE).then(
      (page) => {
        loadingMore.current = false;
        if (!mounted.current || seq !== querySeq.current) return;
        setRows((prev) => {
          const seen = new Set(prev.map((r) => r.id));
          return [...prev, ...page.rows.filter((r) => !seen.has(r.id))];
        });
        setNext(page.next);
        setPages((p) => p + 1);
      },
      (err: unknown) => {
        loadingMore.current = false;
        if (mounted.current && seq === querySeq.current) setError(formatError(err));
      },
    );
  }, [next, query, projectId]);

  useEffect(() => {
    const seq = ++detailSeq.current;
    if (selected === null) return;
    historyExchange(projectId, selected).then(
      (d) => {
        if (mounted.current && seq === detailSeq.current) setDetail(d);
      },
      (err: unknown) => {
        if (mounted.current && seq === detailSeq.current) setError(formatError(err));
      },
    );
  }, [projectId, selected]);

  const apply = (e: FormEvent) => {
    e.preventDefault();
    const q = toQuery(form);
    if (typeof q === "string") {
      setFormError(q);
      return;
    }
    setFormError(null);
    setLoading(true);
    setQuery(q);
  };

  const clear = () => {
    setForm(NO_FILTERS);
    setFormError(null);
    setLoading(true);
    setQuery(toQuery(NO_FILTERS) as HistoryQuery);
  };

  const sendToRepeater = async () => {
    if (detail === null) return;
    setSending(true);
    setError(null);
    try {
      const tab = await repeaterFromExchange(projectId, detail.row.id);
      if (mounted.current) props.onSendToRepeater(tab);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    } finally {
      if (mounted.current) setSending(false);
    }
  };

  const field = (key: keyof Filters) => ({
    value: form[key],
    onChange: (e: { target: { value: string } }) => setForm((f) => ({ ...f, [key]: e.target.value })),
  });

  const filtered = JSON.stringify(query) !== JSON.stringify(toQuery(NO_FILTERS));

  return (
    <div className="ws">
      <form className="ws-toolbar" onSubmit={apply} noValidate role="search" aria-label="History">
        <h1>History</h1>
        <label className="sr-only" htmlFor="history-text">
          Search URLs, headers and bodies
        </label>
        <input
          id="history-text"
          className="text-input ws-search"
          type="search"
          placeholder="Search URLs, headers and bodies"
          {...field("text")}
        />
        <button type="submit" className="btn btn-sm">
          Search
        </button>
        <button
          type="button"
          className="btn btn-sm"
          aria-expanded={showFilters}
          aria-controls="history-filters"
          onClick={() => setShowFilters((v) => !v)}
        >
          Filters
        </button>
        {filtered && (
          <button type="button" className="btn btn-sm" onClick={clear}>
            Clear
          </button>
        )}
        <span className="grow" />
        <label className="checkbox-label">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
          Live
        </label>
        <button type="button" className="btn btn-sm" onClick={() => {
            if (query === null) return;
            setLoading(true);
            void loadFirst(query);
          }}>
          Refresh
        </button>
        {showFilters && (
          <div id="history-filters" className="filter-row">
            <label>
              Host
              <input className="text-input" {...field("host")} placeholder="example.com" />
            </label>
            <label>
              Method
              <select className="select-input" {...field("method")}>
                <option value="">Any</option>
                {METHODS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Status
              <input className="text-input" {...field("status")} placeholder="404 or 4xx" />
            </label>
            <label>
              Type
              <input className="text-input" {...field("mime")} placeholder="text/html or image/" />
            </label>
            <label>
              Scope
              <select className="select-input" {...field("scope")}>
                <option value="">Any</option>
                <option value="in">In scope</option>
                <option value="out">Out of scope</option>
              </select>
            </label>
            <label>
              URL contains
              <input className="text-input" {...field("url")} />
            </label>
            <label>
              From
              <input className="text-input" type="datetime-local" {...field("from")} />
            </label>
            <label>
              To
              <input className="text-input" type="datetime-local" {...field("to")} />
            </label>
            <button type="submit" className="btn btn-sm btn-primary">
              Apply
            </button>
          </div>
        )}
      </form>
      {(formError ?? error) !== null && (
        <div className="notice notice-error ws-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{formError ?? error}</span>
        </div>
      )}
      <div className="ws-body">
        <SplitPane
          direction="column"
          initial={50}
          label="Resize the history table"
          a={
            <div className="panel">
              <div className="panel-head">
                {loading ? "Loading…" : `${rows.length}${next !== null ? "+" : ""} exchanges`}
              </div>
              <VirtualTable
                label="Captured exchanges"
                columns={COLUMNS}
                rows={rows}
                rowId={(r) => String(r.id)}
                selectedId={selected === null ? null : String(selected)}
                onSelect={(id) => setSelected(Number(id))}
                onNearEnd={loadMore}
                empty={
                  loading ? undefined : (
                    <EmptyState icon="history" title={filtered ? "Nothing matches" : "No traffic yet"}>
                      {filtered
                        ? "No exchange matches these filters."
                        : "Exchanges appear here as the proxy and Repeater send them."}
                    </EmptyState>
                  )
                }
              />
            </div>
          }
          b={
            detail === null ? (
              <div className="panel">
                <p className="muted panel-pad">
                  {selected === null ? "Select an exchange to see it." : "Loading…"}
                </p>
              </div>
            ) : (
              <ExchangeDetail
                key={detail.row.id}
                view={detail}
                sending={sending}
                onSendToRepeater={() => void sendToRepeater()}
                onSendToComparer={props.onSendToComparer}
              />
            )
          }
        />
      </div>
    </div>
  );
}
