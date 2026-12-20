// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { formatError } from "../App";
import { wsMessages } from "../api";
import type { ProjectId } from "../bindings/ProjectId";
import type { WsMessageKind } from "../bindings/WsMessageKind";
import type { WsMessageView } from "../bindings/WsMessageView";
import { DataTable, type Column } from "../ui/DataTable";
import { EmptyState } from "../ui/primitives";
import { formatBytes, formatTime, visibleText } from "./text";

/** Messages fetched per page. */
const PAGE = 500;
/** How often a live list asks for new messages. */
const LIVE_POLL_MS = 1000;

const KIND_WORDS: Record<WsMessageKind, string> = {
  text: "Text",
  binary: "Binary",
  close: "Close",
  ping: "Ping",
  pong: "Pong",
};

/** The flags worth a glance, in words. */
export function messageFlags(m: WsMessageView): string[] {
  const flags: string[] = [];
  if (m.compressed) flags.push(m.inflate_failed ? "compressed, not inflated" : "compressed");
  if (m.truncated) flags.push(`kept ${formatBytes(m.kept)} of ${formatBytes(m.size)}`);
  if (m.lost_before > 0)
    flags.push(`${m.lost_before} earlier message${m.lost_before === 1 ? "" : "s"} not recorded`);
  return flags;
}

/** A one-line preview of a message's payload. */
export function preview(m: WsMessageView): string {
  if (m.kind === "close") {
    const code = m.close_code === null ? "no code" : `code ${m.close_code}`;
    return m.text ? `${code}: ${visibleText(m.text)}` : code;
  }
  if (m.text !== null) return visibleText(m.text.slice(0, 200).replace(/\s+/g, " "));
  return `${formatBytes(m.size)} binary`;
}

/**
 * The WebSocket messages recorded on the connection an exchange upgraded to,
 * oldest first, with the selected message shown in full.
 */
export function WsMessages(props: {
  projectId: ProjectId;
  exchangeId: number;
  /** Keep asking for new messages, as while a replay is open. */
  live?: boolean;
  /** How the two directions are named; browser and server by default. */
  directions?: { toServer: string; toClient: string };
  /** Buttons for the bar, such as Replay. */
  actions?: ReactNode;
  /** Offered on the selected message, such as putting it in a replay. */
  onUse?: { label: string; use: (m: WsMessageView) => void };
  /** Shown under the list, such as an open replay. */
  children?: ReactNode;
  /** Said when nothing is recorded yet. */
  emptyText?: string;
  /** The list's name, when more than one list is on screen. */
  label?: string;
}) {
  const { projectId, exchangeId, live = false } = props;
  const words = props.directions ?? { toServer: "To server", toClient: "To browser" };
  const [messages, setMessages] = useState<WsMessageView[]>([]);
  const [next, setNext] = useState<number | null>(null);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<string | null>(null);
  const seq = useRef(0);
  const lastId = useRef<number | null>(null);

  // Fetches a page and applies it, unless a newer fetch started since.
  const fetchPage = useCallback(
    (after: number | null) => {
      const mine = ++seq.current;
      return wsMessages(projectId, exchangeId, after, PAGE).then(
        (page) => {
          if (mine !== seq.current) return;
          const tail = page.messages[page.messages.length - 1];
          if (tail !== undefined) lastId.current = tail.id;
          else if (after === null) lastId.current = null;
          setMessages((m) => (after === null ? page.messages : [...m, ...page.messages]));
          setNext(page.next);
          setTotal(page.total);
          setProblem(null);
          setLoading(false);
        },
        (err: unknown) => {
          if (mine !== seq.current) return;
          setProblem(formatError(err));
          setLoading(false);
        },
      );
    },
    [projectId, exchangeId],
  );

  const load = (after: number | null) => {
    setLoading(true);
    void fetchPage(after);
  };

  useEffect(() => {
    void fetchPage(null);
  }, [fetchPage]);

  // While live, new messages are added after the last one shown.
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => void fetchPage(lastId.current), LIVE_POLL_MS);
    return () => window.clearInterval(timer);
  }, [live, fetchPage]);

  const shown = messages.find((m) => m.id === selected) ?? null;
  // Told in full under the list: who sent it to whom.
  const directionOf = (m: WsMessageView) =>
    props.directions === undefined
      ? m.from_client
        ? "Browser to server"
        : "Server to browser"
      : m.from_client
        ? words.toServer
        : words.toClient;

  const columns = useMemo<Column<WsMessageView>[]>(() => {
    const order = new Map(messages.map((m, i) => [m.id, i + 1]));
    return [
      { key: "n", header: "#", width: "3.5rem", numeric: true, mono: true, render: (m) => order.get(m.id) },
      { key: "dir", header: "Direction", width: "7rem", render: (m) => (m.from_client ? words.toServer : words.toClient) },
      { key: "kind", header: "Type", width: "5rem", render: (m) => KIND_WORDS[m.kind] },
      { key: "size", header: "Size", width: "6rem", numeric: true, mono: true, render: (m) => formatBytes(m.size) },
      { key: "at", header: "Time", width: "7rem", mono: true, render: (m) => formatTime(m.at).slice(11) },
      { key: "msg", header: "Message", clip: true, mono: true, render: preview },
    ];
  }, [messages, words.toServer, words.toClient]);

  return (
    <div className="panel-body socket-messages">
      <div className="socket-bar">
        <span className="muted" role="status">
          {loading && messages.length === 0
            ? "Loading messages…"
            : `${total} message${total === 1 ? "" : "s"} recorded`}
        </span>
        <span className="grow" />
        {props.actions}
        {!live && (
          <button type="button" className="btn btn-sm" onClick={() => load(null)}>
            Refresh
          </button>
        )}
      </div>
      {problem !== null && (
        <div className="notice notice-error" role="status">
          {problem}
        </div>
      )}
      {!loading && messages.length === 0 && problem === null &&
        (props.emptyText !== undefined ? (
          <p className="muted">{props.emptyText}</p>
        ) : (
          <EmptyState icon="list" title="No messages recorded" level={3}>
            Messages appear here as the browser and the server send them on this connection.
          </EmptyState>
        ))}
      {messages.length > 0 && (
        <div className="socket-table">
          <DataTable
            label={props.label ?? "WebSocket messages"}
            columns={columns}
            rows={messages}
            rowId={(m) => String(m.id)}
            selectedId={selected === null ? null : String(selected)}
            onSelect={(id) => setSelected(Number(id))}
          />
        </div>
      )}
      {next !== null && (
        <button type="button" className="btn btn-sm" disabled={loading} onClick={() => load(next)}>
          Load more
        </button>
      )}
      {shown !== null && (
        <section className="socket-detail" aria-label="Selected message">
          <p className="socket-detail-title">
            {directionOf(shown)}, {KIND_WORDS[shown.kind]}, {formatBytes(shown.size)}
            {messageFlags(shown).length > 0 && ` (${messageFlags(shown).join("; ")})`}
          </p>
          {shown.close_code !== null && <p>Close code {shown.close_code}</p>}
          {props.onUse !== undefined && (shown.kind === "text" || shown.kind === "binary") && (
            <button type="button" className="btn btn-sm" onClick={() => props.onUse?.use(shown)}>
              {props.onUse.label}
            </button>
          )}
          {shown.text !== null ? (
            <pre className="code-block" tabIndex={0} aria-label="Message text">
              <code>{visibleText(shown.text)}</code>
            </pre>
          ) : (
            <>
              <p className="muted">Not valid UTF-8; shown as Base64.</p>
              <pre className="code-block" tabIndex={0} aria-label="Message as Base64">
                <code>{shown.base64}</code>
              </pre>
            </>
          )}
        </section>
      )}
      {props.children}
    </div>
  );
}
