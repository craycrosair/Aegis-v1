// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import {
  DEFAULT_PROXY_PORT,
  interceptDecide,
  interceptGet,
  interceptList,
  interceptSet,
  interceptSetWebsockets,
  proxyStart,
  proxyStatus,
} from "../api";
import type { HeldDecision } from "../bindings/HeldDecision";
import type { HeldDirection } from "../bindings/HeldDirection";
import type { HeldDetail } from "../bindings/HeldDetail";
import type { HeldItem } from "../bindings/HeldItem";
import type { ProjectId } from "../bindings/ProjectId";
import type { ProxyStatus } from "../bindings/ProxyStatus";
import type { Column } from "../ui/DataTable";
import { EmptyState, Hint, SplitPane } from "../ui/primitives";
import { formatTime, restoreLineEndings, visibleText } from "./text";
import { MessageEditor } from "../ui/MessageEditor";
import { useKept } from "./kept";
import { VirtualTable } from "./VirtualTable";

const QUEUE_POLL_MS = 500;

/** The Kind column's words for each direction. */
const KIND_WORDS: Record<HeldDirection, string> = {
  request: "Request",
  response: "Response",
  ws_to_server: "WS to server",
  ws_to_client: "WS to browser",
};

/** The editor's heading before the URL. */
const HEAD_WORDS: Record<HeldDirection, string> = {
  request: "Request to",
  response: "Response to",
  ws_to_server: "WebSocket message to",
  ws_to_client: "WebSocket message from",
};

function isWebSocket(direction: HeldDirection): boolean {
  return direction === "ws_to_server" || direction === "ws_to_client";
}

/** Which request is held, first: its URL keeps its room and the last two give way. */
export const INTERCEPT_COLUMNS: Column<HeldItem>[] = [
  { key: "dir", header: "Kind", width: "92px", essential: true, render: (h) => KIND_WORDS[h.direction] },
  { key: "method", header: "Method", width: "84px", mono: true, essential: true, render: (h) => h.method },
  {
    key: "url",
    header: "URL",
    clip: true,
    mono: true,
    flex: true,
    minWidth: 220,
    // Without the scheme the path is in view sooner; the message's heading has it all.
    render: (h) => <span title={visibleText(h.url)}>{visibleText(h.url).replace(/^[a-z]+:\/\//i, "")}</span>,
  },
  { key: "status", header: "Status", width: "80px", numeric: true, priority: 2, render: (h) => h.status ?? "" },
  { key: "at", header: "Held at", width: "100px", priority: 3, render: (h) => formatTime(h.held_at).slice(11, 19) },
];

/**
 * Names one held message for good. The engine numbers messages from 1 again
 * each time a proxy starts, so the number alone can come to mean another one;
 * the moment it was held does not come back.
 */
const keyOf = (item: HeldItem): string => `${item.id}@${item.held_at}`;

/** What was typed for a held message, and the message it was typed over. */
interface Edit {
  from: string;
  text: string;
}

const NO_EDITS: Readonly<Record<string, Edit>> = {};

export function InterceptView(props: { projectId: ProjectId; onOpenProxy: () => void }) {
  const { projectId } = props;
  const [status, setStatus] = useState<ProxyStatus | null>(null);
  const [held, setHeld] = useState<HeldItem[]>([]);
  const [chosen, setChosen] = useState<string | null>(null);
  const [loaded, setLoaded] = useState<HeldDetail | null>(null);
  // Edits by held message, kept while other messages, tools or projects are
  // shown: the message waits for a decision, and so does what was typed.
  const [edits, setEdits] = useKept<Readonly<Record<string, Edit>>>(projectId, "intercept.edits", NO_EDITS);
  const [updateLength, setUpdateLength] = useState(true);
  const [busy, setBusy] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);
  const detailSeq = useRef(0);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // The queue and the toggles, polled: the app has no event channel.
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const s = await proxyStatus(projectId);
        if (cancelled) return;
        setStatus(s);
        const list = s.running ? await interceptList(projectId) : [];
        if (cancelled) return;
        setHeld(list);
        // An edit lives as long as its message: decided, timed out or gone with
        // its proxy, it has nothing left to belong to.
        const here = new Set(list.map(keyOf));
        setEdits((all) =>
          Object.keys(all).every((key) => here.has(key))
            ? all
            : Object.fromEntries(Object.entries(all).filter(([key]) => here.has(key))),
        );
      } catch (err: unknown) {
        if (!cancelled) setError(formatError(err));
      }
    };
    void load();
    const timer = window.setInterval(() => void load(), QUEUE_POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [projectId, setEdits]);

  // The oldest held message is shown when nothing is chosen, or when the
  // chosen one is no longer held (decided elsewhere or timed out).
  const shown = held.find((h) => keyOf(h) === chosen) ?? held[0] ?? null;
  const selected = shown === null ? null : keyOf(shown);
  const selectedId = shown?.id ?? null;
  const detail = loaded !== null && keyOf(loaded.item) === selected ? loaded : null;
  const setSelected = setChosen;
  const edit = detail === null ? undefined : edits[keyOf(detail.item)];
  // Never over any other text than the one it was typed over.
  const text = detail === null ? "" : edit !== undefined && edit.from === detail.text ? edit.text : detail.text;
  const forget = (gone: string) =>
    setEdits((all) => Object.fromEntries(Object.entries(all).filter(([key]) => key !== gone)));
  const setText = (next: string) => {
    if (detail === null) return;
    const key = keyOf(detail.item);
    if (next === detail.text) forget(key);
    else setEdits((all) => ({ ...all, [key]: { from: detail.text, text: next } }));
  };

  useEffect(() => {
    const seq = ++detailSeq.current;
    if (selected === null || selectedId === null) return;
    interceptGet(projectId, selectedId).then(
      (d) => {
        if (!mounted.current || seq !== detailSeq.current) return;
        setLoaded(d);
      },
      (err: unknown) => {
        if (mounted.current && seq === detailSeq.current) setError(formatError(err));
      },
    );
  }, [projectId, selected, selectedId]);

  // Start the listener from here, so holding traffic is one click away.
  const startProxy = async () => {
    setStarting(true);
    setError(null);
    try {
      const s = await proxyStart(projectId, DEFAULT_PROXY_PORT);
      if (mounted.current) setStatus(s);
    } catch (err: unknown) {
      if (mounted.current) {
        setError(
          `The proxy could not start on 127.0.0.1:${DEFAULT_PROXY_PORT}: ${formatError(err)}. Choose another port in Proxy settings.`,
        );
      }
    } finally {
      if (mounted.current) setStarting(false);
    }
  };

  const toggleWebsockets = async (on: boolean) => {
    setError(null);
    try {
      setStatus(await interceptSetWebsockets(projectId, on));
    } catch (err: unknown) {
      setError(formatError(err));
    }
  };

  const toggle = async (requests: boolean, responses: boolean) => {
    setError(null);
    try {
      setStatus(await interceptSet(projectId, requests, responses));
    } catch (err: unknown) {
      setError(formatError(err));
    }
  };

  const decide = async (decision: HeldDecision) => {
    if (detail === null) return;
    setBusy(true);
    setError(null);
    try {
      const key = keyOf(detail.item);
      // The list is read twice a second; a proxy started again in between can
      // hold another message under this number.
      const now = await interceptGet(projectId, detail.item.id);
      if (keyOf(now.item) !== key) {
        if (mounted.current) setError("This message is no longer held, so nothing was sent. The list shows what is held now.");
        return;
      }
      await interceptDecide(projectId, detail.item.id, detail.item.held_at, decision);
      if (!mounted.current) return;
      setHeld((list) => list.filter((h) => keyOf(h) !== key));
      forget(key);
      setSelected(null);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const edited = detail !== null && text !== detail.text;
  const forward = () => {
    if (detail === null) return;
    if (edited && !detail.item.binary_body) {
      void decide({
        kind: "edit",
        text: restoreLineEndings(text, detail.text),
        update_length: updateLength,
      });
    } else {
      void decide({ kind: "forward" });
    }
  };

  const requests = status?.intercept_requests ?? false;
  const responses = status?.intercept_responses ?? false;
  const websockets = status?.intercept_websockets ?? false;

  const editor =
    detail === null ? (
      <div className="panel">
        <div className="panel-head">Message</div>
        <EmptyState icon="proxy" title="Nothing held">
          {requests || responses || websockets
            ? "Messages that match appear here and wait for your decision."
            : "Turn on intercept for requests, responses or WebSocket messages to hold them here."}
        </EmptyState>
      </div>
    ) : (
      <div className="panel">
        <div className="panel-head">
          {HEAD_WORDS[detail.item.direction]}{" "}
          <span className="mono head-url">{visibleText(detail.item.url)}</span>
        </div>
        {detail.item.binary_body && (
          <div className="notice section-alert" role="status">
            {isWebSocket(detail.item.direction)
              ? "This WebSocket message is binary, so it can be forwarded or dropped but not edited."
              : "The body is not text, so this message can be forwarded or dropped but not edited."}
          </div>
        )}
        <div className="panel-body panel-pad msg-editor-host">
          <MessageEditor
            fill
            id="intercept-text"
            label="Held message"
            readOnly={detail.item.binary_body}
            dirty={edited}
            value={text}
            onChange={setText}
            onRun={forward}
          />
        </div>
        <div className="editor-actions">
          {!isWebSocket(detail.item.direction) && (
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={updateLength}
                disabled={detail.item.binary_body}
                onChange={(e) => setUpdateLength(e.target.checked)}
              />
              Update Content-Length
            </label>
          )}
          <span className="grow" />
          {edited && (
            <button type="button" className="btn" disabled={busy} onClick={() => setText(detail.text)}>
              Undo edits
            </button>
          )}
          <button type="button" className="btn btn-danger" disabled={busy} onClick={() => void decide({ kind: "drop" })}>
            Drop
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={forward}>
            {edited ? "Forward edited" : "Forward"}
          </button>
        </div>
      </div>
    );

  return (
    <div className="ws">
      <div className="ws-toolbar">
        <h1>Intercept</h1>
        <span className="hold-label" id="intercept-hold">
          Hold
        </span>
        <div className="segmented" role="group" aria-labelledby="intercept-hold">
          <button
            type="button"
            aria-pressed={requests}
            disabled={status?.running !== true}
            onClick={() => void toggle(!requests, responses)}
          >
            Requests
          </button>
          <button
            type="button"
            aria-pressed={responses}
            disabled={status?.running !== true}
            onClick={() => void toggle(requests, !responses)}
          >
            Responses
          </button>
          <button
            type="button"
            aria-pressed={websockets}
            disabled={status?.running !== true}
            onClick={() => void toggleWebsockets(!websockets)}
          >
            WebSocket
          </button>
        </div>
        <span className="grow" />
        <span className="muted" role="status">
          {held.length === 1 ? "1 message held" : `${held.length} messages held`}
        </span>
      </div>
      {error !== null && (
        <div className="notice notice-error ws-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {status !== null && !status.running ? (
        <div className="ws-intro">
          <EmptyState
            icon="proxy"
            title="The proxy is not running"
            level={2}
            actions={
              <>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={starting}
                  onClick={() => void startProxy()}
                >
                  {starting ? "Starting…" : "Start proxy"}
                </button>
                <button type="button" className="btn" onClick={props.onOpenProxy}>
                  Proxy settings
                </button>
              </>
            }
          >
            Start this project's proxy on 127.0.0.1:{DEFAULT_PROXY_PORT} to hold and edit
            traffic, or choose another port in Proxy settings.
          </EmptyState>
        </div>
      ) : (
        <div className="ws-body">
          <Hint>
            Only in-scope traffic is held. A message with no decision after five minutes
            is not passed on, and the browser gets an error.
            {websockets &&
              " WebSocket messages are held from now on. A connection opened while this is on is offered no compression, so its messages can be edited."}
          </Hint>
          <SplitPane
            direction="row"
            id="intercept.queue"
            initial={38}
            min={20}
            max={70}
            label="Resize the held list"
            a={
              <div className="panel">
                <div className="panel-head">Held</div>
                <VirtualTable
                  label="Held messages"
                  layoutId="intercept"
                  rows={held}
                  rowId={keyOf}
                  selectedId={selected}
                  onSelect={setSelected}
                  columns={INTERCEPT_COLUMNS}
                  empty={<p className="muted panel-pad">Held messages are listed here.</p>}
                />
              </div>
            }
            b={editor}
          />
        </div>
      )}
    </div>
  );
}
