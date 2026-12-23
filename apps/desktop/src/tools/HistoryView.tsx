// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { formatError } from "../App";
import {
  historyAnnotate,
  historyExchange,
  historyQuery,
  historyTags,
  repeaterFromExchange,
} from "../api";
import type { BodyView } from "../bindings/BodyView";
import type { ExchangeView } from "../bindings/ExchangeView";
import type { Highlight } from "../bindings/Highlight";
import type { HistoryQuery } from "../bindings/HistoryQuery";
import type { HistoryRow } from "../bindings/HistoryRow";
import type { HistorySource } from "../bindings/HistorySource";
import type { MessageView } from "../bindings/MessageView";
import type { ProjectId } from "../bindings/ProjectId";
import type { RepeaterTabView } from "../bindings/RepeaterTabView";
import type { TagCount } from "../bindings/TagCount";
import type { Column } from "../ui/DataTable";
import { holdFlag, serverMs, upstreamFlag } from "./timing";
import { HISTORY_SOURCES, importedFlag } from "./historySources";
import { HttpView } from "../ui/HttpView";
import { SIDE_BY_SIDE } from "../ui/layout";
import { EmptyState, SplitPane, Tabs } from "../ui/primitives";
import { MenuButton, type MenuItem } from "../ui/Menu";
import { useKept } from "./kept";
import { formatBytes, formatTime, headerLines, hostPort, startLine, visibleText, visibleName } from "./text";
import { useReportFocus } from "../aelo/context";
import { VirtualTable } from "./VirtualTable";
import "./workbench.css";
import { TrafficTransfer } from "./TrafficTransfer";
import { WsTab } from "./WsReplay";

const PAGE_SIZE = 200;
const LIVE_POLL_MS = 2000;
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/** The same limits the engine enforces; checked here so the form can say why. */
export const MAX_COMMENT_CHARS = 4000;
export const MAX_TAG_CHARS = 40;
export const MAX_TAGS = 20;

export const HIGHLIGHTS: { id: Highlight; label: string }[] = [
  { id: "red", label: "Red" },
  { id: "orange", label: "Orange" },
  { id: "yellow", label: "Yellow" },
  { id: "green", label: "Green" },
  { id: "cyan", label: "Cyan" },
  { id: "blue", label: "Blue" },
  { id: "pink", label: "Pink" },
  { id: "gray", label: "Gray" },
];

const highlightLabel = (h: Highlight) =>
  HIGHLIGHTS.find((x) => x.id === h)?.label ?? h;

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
  tag: string;
  highlight: "" | Highlight;
  annotated: "" | "yes" | "no";
  source: "" | HistorySource;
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
  tag: "",
  highlight: "",
  annotated: "",
  source: "",
};

/** What made an exchange, as Logger's Tool column and filter name it. */
export const SOURCE_WORDS: Record<HistorySource, string> = {
  proxy: "Proxy",
  repeater: "Repeater",
  intruder: "Intruder",
  scanner: "Scanner",
  sequencer: "Sequencer",
  crawler: "Crawl",
  operation: "Aelo",
  import: "Import",
};

/** Turns the form into a query, or explains what is wrong with it. */
export function toQuery(f: Filters): HistoryQuery | string {
  const text = f.text.trim();
  if (text !== "" && text.length < 3)
    return "A search needs at least three characters.";
  let status: number | null = null;
  let statusClass: number | null = null;
  const s = f.status.trim().toLowerCase();
  if (/^[1-5]xx$/.test(s)) statusClass = Number(s[0]);
  else if (/^\d{3}$/.test(s)) status = Number(s);
  else if (s !== "")
    return "Status is a code such as 404, or a class such as 4xx.";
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
    tag: f.tag.trim() === "" ? null : f.tag.trim().toLowerCase(),
    highlight: f.highlight === "" ? null : f.highlight,
    annotated: f.annotated === "" ? null : f.annotated === "yes",
    source: f.source === "" ? null : f.source,
  };
}

/**
 * Splits the tags field on commas, as the engine will store them: trimmed,
 * lower case, without repeats. Returns why the field cannot be saved instead.
 */
export function parseTags(text: string): string[] | string {
  const tags = [
    ...new Set(
      text
        .split(",")
        .map((t) => t.trim().toLowerCase())
        .filter((t) => t !== ""),
    ),
  ].sort();
  if (tags.length > MAX_TAGS)
    return `An exchange can carry at most ${MAX_TAGS} tags.`;
  const long = tags.find((t) => [...t].length > MAX_TAG_CHARS);
  if (long !== undefined)
    return `A tag can be at most ${MAX_TAG_CHARS} characters.`;
  return tags;
}

const COLUMNS: Column<HistoryRow>[] = [
  { key: "id", header: "#", width: "64px", numeric: true, priority: 3, render: (r) => r.id },
  {
    key: "highlight",
    header: "Mark",
    width: "76px",
    clip: true,
    priority: 6,
    render: (r) =>
      r.highlight === null ? (
        ""
      ) : (
        <>
          <span className={`hl-dot hl-${r.highlight}`} aria-hidden="true" />
          {highlightLabel(r.highlight)}
        </>
      ),
  },
  {
    key: "time",
    header: "Time",
    width: "104px",
    mono: true,
    priority: 4,
    render: (r) => formatTime(r.started_at).slice(11),
  },
  {
    key: "method",
    header: "Method",
    width: "84px",
    mono: true,
    essential: true,
    render: (r) => r.method,
  },
  {
    key: "host",
    header: "Host",
    width: "180px",
    minWidth: 100,
    clip: true,
    essential: true,
    render: (r) => hostPort(r.host, r.port, r.scheme),
  },
  {
    key: "path",
    header: "Path",
    clip: true,
    mono: true,
    // The path always shows: it takes the room the others leave.
    flex: true,
    minWidth: 200,
    render: (r) => visibleText(r.path),
  },
  {
    key: "status",
    header: "Status",
    width: "80px",
    numeric: true,
    essential: true,
    render: (r) =>
      r.error !== null ? (
        <span className="status-error" title={visibleText(r.error)}>
          Error
        </span>
      ) : (
        (r.status ?? "")
      ),
  },
  {
    key: "size",
    header: "Size",
    width: "76px",
    numeric: true,
    priority: 4,
    render: (r) => formatBytes(r.response_size),
  },
  {
    key: "mime",
    header: "Type",
    width: "112px",
    clip: true,
    priority: 5,
    render: (r) => r.mime ?? "",
  },
  {
    key: "ms",
    header: "ms",
    width: "60px",
    numeric: true,
    priority: 6,
    // The server's time; time held in Intercept is shown under Flags (F-09).
    render: (r) => serverMs(r) ?? "",
  },
  {
    key: "flags",
    header: "Flags",
    width: "120px",
    clip: true,
    priority: 7,
    render: (r) =>
      [
        importedFlag(r),
        r.edited ? "edited" : "",
        holdFlag(r),
        upstreamFlag(r),
        r.in_scope ? "" : "out of scope",
      ]
        .filter(Boolean)
        .join(", "),
  },
  {
    key: "tags",
    header: "Tags",
    width: "120px",
    clip: true,
    priority: 8,
    render: (r) => visibleName(r.tags.join(", ")),
  },
  {
    key: "comment",
    header: "Comment",
    width: "200px",
    clip: true,
    priority: 9,
    render: (r) =>
      r.comment === null ? (
        ""
      ) : (
        <span title={visibleName(r.comment)}>{visibleName(r.comment).split("\n")[0]}</span>
      ),
  },
];

const TOOL_COLUMN: Column<HistoryRow> = {
  key: "tool",
  header: "Tool",
  width: "84px",
  clip: true,
  priority: 3,
  render: (r) => SOURCE_WORDS[r.source],
};

/** Logger shows what made each request, after the time. */
const LOGGER_COLUMNS: Column<HistoryRow>[] = [
  ...COLUMNS.slice(0, 3),
  TOOL_COLUMN,
  ...COLUMNS.slice(3),
];

const rowClass = (r: HistoryRow) =>
  r.highlight === null ? undefined : `hl-row hl-${r.highlight}`;

interface NoteDraft {
  comment: string;
  highlight: "" | Highlight;
  tags: string;
}

const NO_DRAFTS: Readonly<Record<string, NoteDraft>> = {};

/** Names one exchange for good, should its number ever be used again. */
const noteKey = (row: HistoryRow): string => `${row.id}@${row.started_at}`;

const noteOf = (row: HistoryRow): NoteDraft => ({
  comment: row.comment ?? "",
  highlight: row.highlight ?? "",
  tags: row.tags.join(", "),
});

/** The operator's comment, highlight and tags for one exchange. */
function AnnotationPanel(props: {
  projectId: ProjectId;
  row: HistoryRow;
  onSaved: (row: HistoryRow) => void;
}) {
  const { row } = props;
  // Notes not saved yet stay while other exchanges and tools are shown.
  const [drafts, setDrafts] = useKept<Readonly<Record<string, NoteDraft>>>(props.projectId, "history.notes", NO_DRAFTS);
  const key = noteKey(row);
  const { comment, highlight, tags } = drafts[key] ?? noteOf(row);
  const change = (patch: Partial<NoteDraft>) =>
    setDrafts((all) => ({ ...all, [key]: { ...(all[key] ?? noteOf(row)), ...patch } }));
  const [saving, setSaving] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setSaved(false);
    const parsed = parseTags(tags);
    if (typeof parsed === "string") {
      setProblem(parsed);
      return;
    }
    if ([...comment].length > MAX_COMMENT_CHARS) {
      setProblem(`A comment can be at most ${MAX_COMMENT_CHARS} characters.`);
      return;
    }
    setProblem(null);
    setSaving(true);
    try {
      const updated = await historyAnnotate(props.projectId, row.id, {
        comment: comment.trim() === "" ? null : comment,
        highlight: highlight === "" ? null : highlight,
        tags: parsed,
      });
      // What was typed while it was being saved is not saved yet.
      setDrafts((all) =>
        all[key] === undefined || all[key] === drafts[key]
          ? Object.fromEntries(Object.entries(all).filter(([other]) => other !== key))
          : all,
      );
      if (!mounted.current) return;
      setSaved(true);
      props.onSaved(updated);
    } catch (err: unknown) {
      if (mounted.current) setProblem(formatError(err));
    } finally {
      if (mounted.current) setSaving(false);
    }
  };

  return (
    <form
      className="panel-body panel-pad annotation-form"
      onSubmit={(e) => void save(e)}
      noValidate
    >
      <label className="form-field">
        <span className="form-label">Comment</span>
        <textarea
          className="text-input annotation-comment"
          rows={5}
          value={comment}
          onChange={(e) => {
            change({ comment: e.target.value });
            setSaved(false);
          }}
        />
        <span className="field-hint">{`${[...comment].length} of ${MAX_COMMENT_CHARS} characters`}</span>
      </label>
      <label className="form-field">
        <span className="form-label">Highlight</span>
        <select
          className="select-input"
          value={highlight}
          onChange={(e) => {
            change({ highlight: e.target.value as "" | Highlight });
            setSaved(false);
          }}
        >
          <option value="">None</option>
          {HIGHLIGHTS.map((h) => (
            <option key={h.id} value={h.id}>
              {h.label}
            </option>
          ))}
        </select>
      </label>
      <label className="form-field">
        <span className="form-label">Tags</span>
        <input
          className="text-input"
          list="history-known-tags"
          value={tags}
          onChange={(e) => {
            change({ tags: e.target.value });
            setSaved(false);
          }}
        />
        <span className="field-hint">Separate tags with commas.</span>
      </label>
      <div className="form-actions">
        <button
          type="submit"
          className="btn btn-sm btn-primary"
          disabled={saving}
        >
          {saving ? "Saving…" : "Save notes"}
        </button>
        <span role="status" className="muted">
          {saved ? "Saved." : drafts[key] !== undefined ? "Not saved yet." : ""}
        </span>
      </div>
      {problem !== null && (
        <div className="notice notice-error" role="alert">
          {problem}
        </div>
      )}
    </form>
  );
}

function BodyNotes({ body }: { body: BodyView | null }) {
  if (body === null) return null;
  const notes: string[] = [];
  if (!body.stored)
    notes.push(
      "The body was counted but not stored: the project's storage limit was reached.",
    );
  if (body.truncated)
    notes.push(`Only part of the ${formatBytes(body.size)} body was kept.`);
  if (body.raw_shortened || body.decoded_shortened)
    notes.push("Only the first 2 MB are shown here.");
  if (body.binary)
    notes.push(
      "The body is not text; bytes that are not printable are shown escaped.",
    );
  if (body.decode_problem !== null)
    notes.push(`The body could not be decoded: ${body.decode_problem}`);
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

function MessagePanel({
  message,
  label,
}: {
  message: MessageView;
  label: string;
}) {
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
      <div
        className="panel-body"
        role="tabpanel"
        id={`panel-${mode}`}
        aria-labelledby={`tab-${mode}`}
      >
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
            <HttpView
              raw={`${head}\n\n${decoded}`}
              label={`${label}, decoded`}
            />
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
                  <td className="mono">{visibleText(h.name)}</td>
                  <td className="mono wrap">{visibleText(h.value)}</td>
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

/**
 * Why a request's text is not the request itself, or null when it is. A tool
 * that sends the text again must not take one that is not: bytes shown as
 * escapes would go out as the escapes.
 */
export function notAsText(message: MessageView): string | null {
  const body = message.body;
  if (body === null) return null;
  if (!body.stored) return "its body was not stored";
  if (body.truncated) return "only the start of its body was kept";
  if (body.raw_shortened) return "its body is too large to edit as text";
  if (body.binary) return "its body is not text";
  if (body.decoded !== null) return "its body is compressed, so it is not text as sent";
  return null;
}

export interface ComparerItem {
  label: string;
  text: string;
}

/** The Send to menu: every other tool that can take this exchange. */
function sendToItems(
  props: {
    view: ExchangeView;
    onSendToComparer?: (item: ComparerItem) => void;
    onSendToAccess?: (row: HistoryRow) => void;
    onSendToIntruder?: (row: HistoryRow) => void;
    onSendToScanner?: (row: HistoryRow) => void;
    onSendToSequencer?: (row: HistoryRow) => void;
    onSendToOrganizer?: (row: HistoryRow) => void;
  },
  active: string,
): MenuItem[] {
  const { view } = props;
  const items: MenuItem[] = [];
  const toComparer = props.onSendToComparer;
  if (toComparer !== undefined) {
    const part = active === "response" ? "response" : "request";
    const message = part === "request" ? view.request : view.response;
    items.push({
      id: "comparer",
      label: `Comparer (this ${part})`,
      disabled: message === null,
      disabledReason: "This exchange has no response.",
      onSelect: () => {
        if (message === null) return;
        toComparer({
          label: `#${view.row.id} ${part} ${view.row.method} ${hostPort(view.row.host, view.row.port, view.row.scheme)}${view.row.path}`,
          text: messageText(message),
        });
      },
    });
  }
  return [...items, ...rowSendItems(props, view.row, "")];
}

/** The tools that take a whole exchange by its history row. */
function rowSendItems(
  props: {
    onSendToAccess?: (row: HistoryRow) => void;
    onSendToIntruder?: (row: HistoryRow) => void;
    onSendToScanner?: (row: HistoryRow) => void;
    onSendToSequencer?: (row: HistoryRow) => void;
    onSendToOrganizer?: (row: HistoryRow) => void;
  },
  row: HistoryRow,
  prefix: string,
): MenuItem[] {
  const targets: Array<[string, string, ((row: HistoryRow) => void) | undefined]> = [
    ["intruder", "Intruder", props.onSendToIntruder],
    ["access", "Access", props.onSendToAccess],
    ["sequencer", "Sequencer", props.onSendToSequencer],
    ["scanner", "Scanner", props.onSendToScanner],
    ["organizer", "Organizer", props.onSendToOrganizer],
  ];
  const items: MenuItem[] = [];
  for (const [id, label, send] of targets) {
    if (send !== undefined) items.push({ id, label: prefix + label, onSelect: () => send(row) });
  }
  return items;
}

/** The list's count: the query's total when known, else what is loaded. */
export function exchangeCount(total: number | null, loaded: number, more: boolean): string {
  const n = total ?? loaded;
  const noun = n === 1 ? "exchange" : "exchanges";
  return total === null && more ? `${n}+ ${noun}` : `${n.toLocaleString()} ${noun}`;
}

export function ExchangeDetail(props: {
  projectId: ProjectId;
  view: ExchangeView;
  onSendToRepeater: () => void;
  onSendToComparer?: (item: ComparerItem) => void;
  onSendToAccess?: (row: HistoryRow) => void;
  onSendToIntruder?: (row: HistoryRow) => void;
  onSendToScanner?: (row: HistoryRow) => void;
  onSendToSequencer?: (row: HistoryRow) => void;
  onSendToOrganizer?: (row: HistoryRow) => void;
  onAnnotated: (row: HistoryRow) => void;
  sending: boolean;
}) {
  const { view } = props;
  const tabs = [
    { id: "request", label: "Request" },
    { id: "response", label: "Response" },
  ];
  if (view.original_request !== null)
    tabs.push({ id: "original-request", label: "Request as received" });
  if (view.original_response !== null)
    tabs.push({ id: "original-response", label: "Response as received" });
  // A request that switched to WebSocket has its messages recorded with it.
  if (view.row.status === 101) tabs.push({ id: "websocket", label: "WebSocket" });
  tabs.push({ id: "notes", label: "Notes" });
  const [tab, setTab] = useState("request");
  const active = tabs.some((t) => t.id === tab) ? tab : "request";
  return (
    <div className="panel">
      <div className="detail-bar">
        <Tabs label="Message" active={active} onChange={setTab} tabs={tabs} />
        <span className="grow" />
        <button
          type="button"
          className="btn btn-sm"
          disabled={props.sending}
          onClick={props.onSendToRepeater}
        >
          Send to Repeater
        </button>
        <MenuButton label="Send to" items={sendToItems(props, active)}>
          Send to
        </MenuButton>
      </div>
      {view.row.error !== null && (
        <div className="notice notice-error ws-alert" role="status">
          {visibleText(view.row.error)}
        </div>
      )}
      {active === "request" && (
        <MessagePanel
          key={`q${view.row.id}`}
          message={view.request}
          label="Request"
        />
      )}
      {active === "response" &&
        (view.response === null ? (
          <p className="muted panel-pad">No response was received.</p>
        ) : (
          <MessagePanel
            key={`s${view.row.id}`}
            message={view.response}
            label="Response"
          />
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
      {active === "websocket" && (
        <WsTab key={`w${view.row.id}`} projectId={props.projectId} exchangeId={view.row.id} />
      )}
      {active === "notes" && (
        <AnnotationPanel
          projectId={props.projectId}
          row={view.row}
          onSaved={props.onAnnotated}
        />
      )}
    </div>
  );
}

/** A full-text search, with the exchange to show from it, if one was picked. */
export interface HistorySearch {
  text: string;
  select?: number;
}

const searchFilters = (search: HistorySearch | null): Filters =>
  search === null ? NO_FILTERS : { ...NO_FILTERS, text: search.text };

export function HistoryView(props: {
  projectId: ProjectId;
  onSendToRepeater: (tab: RepeaterTabView) => void;
  onSendToComparer?: (item: ComparerItem) => void;
  onSendToAccess?: (row: HistoryRow) => void;
  onSendToIntruder?: (row: HistoryRow) => void;
  onSendToScanner?: (row: HistoryRow) => void;
  onSendToSequencer?: (row: HistoryRow) => void;
  onSendToOrganizer?: (row: HistoryRow) => void;
  /** Every tool's requests with a Tool column (Logger); otherwise the proxy's only. */
  logger?: boolean;
  /** A search to show once, such as one typed in the command palette. */
  search?: HistorySearch | null;
  /** The search is shown; it is not to be given again. */
  onSearchTaken?: () => void;
  /** What to offer while nothing is recorded, such as opening a browser through the proxy. */
  emptyActions?: ReactNode;
}) {
  const { projectId, logger = false } = props;
  const search = props.search ?? null;
  const build = useCallback(
    (f: Filters): HistoryQuery | string => {
      const q = toQuery(f);
      return typeof q === "string" || logger ? q : { ...q, sources: HISTORY_SOURCES };
    },
    [logger],
  );
  const [form, setForm] = useState<Filters>(() => searchFilters(search));
  const [query, setQuery] = useState<HistoryQuery | null>(() => {
    const q = build(searchFilters(search));
    return typeof q === "string" ? (build(NO_FILTERS) as HistoryQuery) : q;
  });
  const [showFilters, setShowFilters] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [rows, setRows] = useState<HistoryRow[]>([]);
  const [next, setNext] = useState<string | null>(null);
  // Everything the query matches, counted with the first page (F-15).
  const [total, setTotal] = useState<number | null>(null);
  const [pages, setPages] = useState(0);
  const [loading, setLoading] = useState(true);
  // What went wrong with something the operator did stays until the next
  // thing they do; a refresh clears only its own problem.
  const [error, setError] = useState<string | null>(null);
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const [live, setLive] = useState(true);
  const [selected, setSelected] = useState<number | null>(search?.select ?? null);
  // A search given while the view is open replaces what it shows.
  const [taken, setTaken] = useState(search);
  if (search !== null && search !== taken) {
    setTaken(search);
    const filters = searchFilters(search);
    const q = build(filters);
    setForm(filters);
    setFormError(typeof q === "string" ? q : null);
    setError(null);
    setSelected(search.select ?? null);
    if (typeof q !== "string") {
      setLoading(true);
      setQuery(q);
    }
  }
  const { onSearchTaken } = props;
  useEffect(() => {
    if (search !== null) onSearchTaken?.();
  }, [search, onSearchTaken]);
  const [loadedDetail, setDetail] = useState<ExchangeView | null>(null);
  const detail =
    loadedDetail !== null && loadedDetail.row.id === selected
      ? loadedDetail
      : null;
  const [sending, setSending] = useState(false);
  const [knownTags, setKnownTags] = useState<TagCount[]>([]);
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
          setTotal(page.total);
          setPages(1);
          setRefreshError(null);
          setLoading(false);
        },
        (err: unknown) => {
          if (!current()) return;
          setRefreshError(formatError(err));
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
        if (mounted.current && seq === querySeq.current)
          setError(formatError(err));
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
        if (mounted.current && seq === detailSeq.current)
          setError(formatError(err));
      },
    );
  }, [projectId, selected]);

  const loadTags = useCallback(() => {
    historyTags(projectId).then(
      (t) => {
        if (mounted.current) setKnownTags(t);
      },
      (err: unknown) => {
        if (mounted.current) setError(formatError(err));
      },
    );
  }, [projectId]);

  useEffect(() => {
    loadTags();
  }, [loadTags]);

  const annotated = (updated: HistoryRow) => {
    setRows((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
    setDetail((d) =>
      d !== null && d.row.id === updated.id ? { ...d, row: updated } : d,
    );
    loadTags();
  };

  const apply = (e: FormEvent) => {
    e.preventDefault();
    const q = build(form);
    if (typeof q === "string") {
      setFormError(q);
      return;
    }
    setFormError(null);
    setError(null);
    setLoading(true);
    setQuery(q);
  };

  const clear = () => {
    setForm(NO_FILTERS);
    setFormError(null);
    setError(null);
    setLoading(true);
    setQuery(build(NO_FILTERS) as HistoryQuery);
  };

  const sendToRepeater = async (exchangeId: number | undefined = detail?.row.id) => {
    if (exchangeId === undefined) return;
    setSending(true);
    setError(null);
    try {
      const tab = await repeaterFromExchange(projectId, exchangeId);
      if (mounted.current) props.onSendToRepeater(tab);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    } finally {
      if (mounted.current) setSending(false);
    }
  };

  const field = (key: keyof Filters) => ({
    value: form[key],
    onChange: (e: { target: { value: string } }) =>
      setForm((f) => ({ ...f, [key]: e.target.value })),
  });

  const problem = formError ?? error ?? refreshError;
  const filtered = JSON.stringify(query) !== JSON.stringify(build(NO_FILTERS));

  return (
    <div className="ws">
      <form
        className="ws-toolbar"
        onSubmit={apply}
        noValidate
        role="search"
        aria-label={logger ? "Logger" : "History"}
      >
        <h1>{logger ? "Logger" : "History"}</h1>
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
        <TrafficTransfer
          projectId={projectId}
          shownIds={rows.map((r) => r.id)}
          onImported={() => {
            if (query !== null) void loadFirst(query);
          }}
        />
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={live}
            onChange={(e) => setLive(e.target.checked)}
          />
          Live
        </label>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => {
            if (query === null) return;
            setError(null);
            setLoading(true);
            void loadFirst(query);
          }}
        >
          Refresh
        </button>
        {showFilters && (
          <div id="history-filters" className="filter-row">
            {logger && (
              <label>
                Tool
                <select className="select-input" {...field("source")}>
                  <option value="">Any</option>
                  {(Object.keys(SOURCE_WORDS) as HistorySource[]).map((s) => (
                    <option key={s} value={s}>
                      {SOURCE_WORDS[s]}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <label>
              Host
              <input
                className="text-input"
                {...field("host")}
              />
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
              <input
                className="text-input"
                {...field("status")}
                placeholder="404 or 4xx"
              />
            </label>
            <label>
              Type
              <input
                className="text-input"
                {...field("mime")}
                placeholder="text/html or image/"
              />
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
              <input
                className="text-input"
                type="datetime-local"
                {...field("from")}
              />
            </label>
            <label>
              To
              <input
                className="text-input"
                type="datetime-local"
                {...field("to")}
              />
            </label>
            <label>
              Tag
              <input
                className="text-input"
                list="history-known-tags"
                {...field("tag")}
              />
            </label>
            <label>
              Highlight
              <select className="select-input" {...field("highlight")}>
                <option value="">Any</option>
                {HIGHLIGHTS.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.label}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Notes
              <select className="select-input" {...field("annotated")}>
                <option value="">Any</option>
                <option value="yes">With notes</option>
                <option value="no">Without notes</option>
              </select>
            </label>
            <button type="submit" className="btn btn-sm btn-primary">
              Apply
            </button>
          </div>
        )}
      </form>
      <datalist id="history-known-tags">
        {knownTags.map((t) => (
          <option key={t.tag} value={t.tag}>{`${visibleName(t.tag)} (${t.count})`}</option>
        ))}
      </datalist>
      {problem !== null && (
        <div className="notice notice-error ws-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{problem}</span>
        </div>
      )}
      <div className="ws-body">
        <SplitPane
          direction="auto"
          rowFrom={SIDE_BY_SIDE.masterDetail}
          id={logger ? "logger.detail" : "history.detail"}
          initial={50}
          label="Resize the history table"
          a={
            <div className="panel">
              <div className="panel-head">
                {loading
                  ? "Loading…"
                  : exchangeCount(total, rows.length, next !== null)}
              </div>
              <VirtualTable
                label="Captured exchanges"
                layoutId={logger ? "logger" : "history"}
                columns={logger ? LOGGER_COLUMNS : COLUMNS}
                rows={rows}
                rowId={(r) => String(r.id)}
                rowClass={rowClass}
                selectedId={selected === null ? null : String(selected)}
                onSelect={(id) => {
                  setError(null);
                  setSelected(Number(id));
                }}
                onNearEnd={loadMore}
                rowMenu={(row) => [
                  {
                    id: "repeater",
                    label: "Send to Repeater",
                    disabled: sending,
                    disabledReason: "A send to Repeater is already running.",
                    onSelect: () => void sendToRepeater(row.id),
                  },
                  ...rowSendItems(props, row, "Send to "),
                ]}
                empty={
                  loading ? undefined : (
                    <EmptyState
                      icon="history"
                      aelo={filtered ? undefined : "curious"}
                      title={filtered ? "Nothing matches" : "No traffic yet"}
                      actions={filtered ? undefined : props.emptyActions}
                    >
                      {filtered
                        ? "No exchange matches these filters."
                        : logger
                          ? "Every request Aegis sends or records appears here: the proxy, Repeater, Intruder, Scanner, Sequencer, Crawl, Aelo and imports, each with the tool that made it."
                          : "In-scope traffic appears here as it passes through the proxy, and when you import traffic. Requests the tools send are in Logger."}
                    </EmptyState>
                  )
                }
              />
            </div>
          }
          b={
            // With nothing selected the table takes the whole pane.
            selected === null ? null : detail === null ? (
              <div className="panel">
                <p className="muted panel-pad" role="status">
                  Loading the exchange…
                </p>
              </div>
            ) : (
              <ExchangeDetail
                key={detail.row.id}
                projectId={projectId}
                view={detail}
                onAnnotated={annotated}
                sending={sending}
                onSendToRepeater={() => void sendToRepeater()}
                onSendToComparer={props.onSendToComparer}
                onSendToAccess={props.onSendToAccess}
                onSendToIntruder={props.onSendToIntruder}
                onSendToScanner={props.onSendToScanner}
                onSendToSequencer={props.onSendToSequencer}
                onSendToOrganizer={props.onSendToOrganizer}
              />
            )
          }
        />
      </div>
    </div>
  );
}
