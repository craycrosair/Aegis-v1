// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import { wsMessages } from "../api";
import type { ProjectId } from "../bindings/ProjectId";
import type { WsMessageKind } from "../bindings/WsMessageKind";
import type { WsMessageView } from "../bindings/WsMessageView";
import { formatBytes, formatTime } from "./text";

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
    return m.text ? `${code}: ${m.text}` : code;
  }
  if (m.text !== null) return m.text.slice(0, 200).replace(/\s+/g, " ");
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
      {!loading && messages.length === 0 && problem === null && (
        <p className="muted">
          {props.emptyText ??
            "No messages were recorded on this connection. Messages appear here as the browser and the server send them."}
        </p>
      )}
      {messages.length > 0 && (
        <div className="table-wrap socket-table">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">#</th>
                <th scope="col">Direction</th>
                <th scope="col">Type</th>
                <th scope="col">Size</th>
                <th scope="col">Time</th>
                <th scope="col">Message</th>
              </tr>
            </thead>
            <tbody>
              {messages.map((m, i) => (
                <tr
                  key={m.id}
                  aria-selected={m.id === selected}
                  className={m.id === selected ? "selected" : undefined}
                >
                  <td className="mono">{i + 1}</td>
                  <td>{m.from_client ? words.toServer : words.toClient}</td>
                  <td>{KIND_WORDS[m.kind]}</td>
                  <td className="mono">{formatBytes(m.size)}</td>
                  <td className="mono">{formatTime(m.at).slice(11)}</td>
                  <td>
                    <button
                      type="button"
                      className="btn-ghost socket-pick"
                      aria-label={`Show message ${i + 1}`}
                      onClick={() => setSelected(m.id)}
                    >
                      <span className="mono">{preview(m)}</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {next !== null && (
        <button type="button" className="btn btn-sm" disabled={loading} onClick={() => load(next)}>
          Load more
        </button>
      )}
      {shown !== null && (
        <section className="socket-detail" aria-label="Selected message">
          <p className="muted">
            {shown.from_client ? "Browser to server" : "Server to browser"}, {KIND_WORDS[shown.kind]},{" "}
            {formatBytes(shown.size)}
            {messageFlags(shown).length > 0 && ` (${messageFlags(shown).join("; ")})`}
          </p>
          {shown.close_code !== null && <p>Close code {shown.close_code}</p>}
          {props.onUse !== undefined && (shown.kind === "text" || shown.kind === "binary") && (
            <button type="button" className="btn btn-sm" onClick={() => props.onUse?.use(shown)}>
              {props.onUse.label}
            </button>
          )}
          {shown.text !== null ? (
            <pre className="code-block">
              <code>{shown.text}</code>
            </pre>
          ) : (
            <>
              <p className="muted">Not valid UTF-8; shown as Base64.</p>
              <pre className="code-block">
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
