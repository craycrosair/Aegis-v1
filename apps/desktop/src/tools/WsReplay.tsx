// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import { wsReplayClose, wsReplayOpen, wsReplaySend, wsReplayStatus } from "../api";
import type { ProjectId } from "../bindings/ProjectId";
import type { WsMessageView } from "../bindings/WsMessageView";
import type { WsReplayView } from "../bindings/WsReplayView";
import { WsMessages } from "./WsMessages";

/** How often an open replay checks whether the server closed it. */
const STATUS_POLL_MS = 1000;

type Kind = "text" | "binary";

/** A message put into the replay's editor from the recorded connection. */
export interface ReplayDraft {
  kind: Kind;
  data: string;
  /** Changes on every use, so using the same message twice still applies. */
  nonce: number;
}

/** A recorded message as editor text: its text, or its bytes in Base64. */
export function draftOf(m: WsMessageView, nonce: number): ReplayDraft {
  return m.text !== null && m.kind === "text"
    ? { kind: "text", data: m.text, nonce }
    : { kind: "binary", data: m.base64 ?? m.text ?? "", nonce };
}

function isNotFound(err: unknown): boolean {
  return typeof err === "object" && err !== null && (err as { code?: unknown }).code === "not_found";
}

/**
 * A new WebSocket opened with a recorded handshake, sent as recorded through
 * the scope gate. The operator writes messages and sends them; everything
 * sent and received is recorded and listed live. A scope change, the server
 * or Close ends it; Reconnect opens another.
 */
export function WsReplay(props: {
  projectId: ProjectId;
  sourceExchange: number;
  draft: ReplayDraft | null;
  onDone: () => void;
}) {
  const { projectId, sourceExchange } = props;
  const [view, setView] = useState<WsReplayView | null>(null);
  const [connecting, setConnecting] = useState(true);
  const [problem, setProblem] = useState<string | null>(null);
  const [kind, setKind] = useState<Kind>("text");
  const [text, setText] = useState("");
  const [sending, setSending] = useState(false);
  const sendingNow = useRef(false);
  const [seenDraft, setSeenDraft] = useState<number | null>(null);
  const openId = useRef<number | null>(null);
  const mounted = useRef(true);

  // A message picked above replaces what is in the editor.
  if (props.draft !== null && props.draft.nonce !== seenDraft) {
    setSeenDraft(props.draft.nonce);
    setKind(props.draft.kind);
    setText(props.draft.data);
  }

  const connect = useCallback(() => {
    return wsReplayOpen(projectId, sourceExchange).then(
      (v) => {
        if (!mounted.current) {
          if (v.open) void wsReplayClose(projectId, v.replay).catch(() => undefined);
          return;
        }
        openId.current = v.open ? v.replay : null;
        setView(v);
        setProblem(null);
        setConnecting(false);
      },
      (err: unknown) => {
        if (!mounted.current) return;
        setProblem(formatError(err));
        setConnecting(false);
      },
    );
  }, [projectId, sourceExchange]);

  useEffect(() => {
    mounted.current = true;
    void connect();
    return () => {
      mounted.current = false;
      // Leaving the panel closes the connection it opened.
      const open = openId.current;
      openId.current = null;
      if (open !== null) void wsReplayClose(projectId, open).catch(() => undefined);
    };
  }, [connect, projectId]);

  // The server or a scope change can end the connection at any time.
  const replayId = view?.open === true ? view.replay : null;
  useEffect(() => {
    if (replayId === null) return;
    const timer = window.setInterval(() => {
      wsReplayStatus(projectId, replayId).then(
        (v) => {
          if (!mounted.current) return;
          if (!v.open) openId.current = null;
          setView(v);
        },
        (err: unknown) => {
          if (!mounted.current || !isNotFound(err)) return;
          openId.current = null;
          setView((prev) => (prev === null ? prev : { ...prev, open: false, ended: prev.ended ?? "the connection is closed" }));
        },
      );
    }, STATUS_POLL_MS);
    return () => window.clearInterval(timer);
  }, [projectId, replayId]);

  const send = () => {
    // Ctrl+Enter repeats faster than the button can grey out.
    if (view === null || !view.open || sendingNow.current) return;
    sendingNow.current = true;
    setSending(true);
    setProblem(null);
    wsReplaySend(projectId, view.replay, { binary: kind === "binary", data: text }).then(
      (v) => {
        sendingNow.current = false;
        if (!mounted.current) return;
        setView(v);
        setSending(false);
      },
      (err: unknown) => {
        sendingNow.current = false;
        if (!mounted.current) return;
        setProblem(formatError(err));
        setSending(false);
      },
    );
  };

  const close = () => {
    if (view === null || !view.open) return;
    const id = view.replay;
    openId.current = null;
    wsReplayClose(projectId, id).then(
      (v) => {
        if (mounted.current) setView(v);
      },
      (err: unknown) => {
        if (mounted.current) setProblem(formatError(err));
      },
    );
  };

  const reconnect = () => {
    setConnecting(true);
    setView(null);
    setProblem(null);
    void connect();
  };

  const open = view?.open === true;
  return (
    <section className="socket-replay" aria-label="WebSocket replay">
      <div className="socket-bar">
        <h3 className="socket-replay-title">Replay</h3>
        <span className="muted" role="status">
          {connecting
            ? "Connecting…"
            : view === null
              ? "Not connected"
              : open
                ? view.status === null
                  ? "Connected"
                  : `Connected (handshake answered ${view.status})`
                : `Closed: ${view.ended ?? "the connection is closed"}`}
        </span>
        <span className="grow" />
        {open ? (
          <button type="button" className="btn btn-sm" onClick={close}>
            Close connection
          </button>
        ) : (
          !connecting && (
            <button type="button" className="btn btn-sm" onClick={reconnect}>
              Reconnect
            </button>
          )
        )}
        <button type="button" className="btn btn-sm" onClick={props.onDone}>
          Done
        </button>
      </div>
      {problem !== null && (
        <div className="notice notice-error" role="alert">
          {problem}
        </div>
      )}
      <form
        className="socket-compose"
        onSubmit={(e) => {
          e.preventDefault();
          send();
        }}
      >
        <fieldset className="socket-kind">
          <legend className="sr-only">Message type</legend>
          <label>
            <input type="radio" name="ws-kind" checked={kind === "text"} onChange={() => setKind("text")} />{" "}
            Text
          </label>
          <label>
            <input type="radio" name="ws-kind" checked={kind === "binary"} onChange={() => setKind("binary")} />{" "}
            Binary (Base64)
          </label>
        </fieldset>
        <textarea
          className="text-input mono socket-editor"
          aria-label="Message to send"
          rows={4}
          spellCheck={false}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
              e.preventDefault();
              send();
            }
          }}
        />
        <div className="socket-bar">
          <span className="muted">Ctrl+Enter sends. Every message sent and received is recorded.</span>
          <span className="grow" />
          <button type="submit" className="btn btn-primary btn-sm" disabled={!open || sending}>
            {sending ? "Sending…" : "Send"}
          </button>
        </div>
      </form>
      {view !== null && (
        <WsMessages
          key={view.exchange_id}
          projectId={projectId}
          exchangeId={view.exchange_id}
          live={open}
          directions={{ toServer: "Sent", toClient: "Received" }}
          emptyText="Nothing sent or received yet."
          label="Messages on this replay"
        />
      )}
    </section>
  );
}

/**
 * The WebSocket tab of an exchange: its recorded messages, and a replay of
 * its handshake on demand.
 */
export function WsTab(props: { projectId: ProjectId; exchangeId: number }) {
  const [replaying, setReplaying] = useState(false);
  const [draft, setDraft] = useState<ReplayDraft | null>(null);
  return (
    <WsMessages
      projectId={props.projectId}
      exchangeId={props.exchangeId}
      actions={
        !replaying && (
          <button type="button" className="btn btn-sm" onClick={() => setReplaying(true)}>
            Replay
          </button>
        )
      }
      onUse={
        replaying
          ? { label: "Use in replay", use: (m) => setDraft(draftOf(m, Date.now())) }
          : undefined
      }
    >
      {replaying && (
        <WsReplay
          projectId={props.projectId}
          sourceExchange={props.exchangeId}
          draft={draft}
          onDone={() => {
            setReplaying(false);
            setDraft(null);
          }}
        />
      )}
    </WsMessages>
  );
}
