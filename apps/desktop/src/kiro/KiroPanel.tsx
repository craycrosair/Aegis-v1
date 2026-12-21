// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Kiro's side panel: chat with the chosen model about the open project.
// Kiro reads the project through the engine's read-only tools, after the
// redaction boundary has replaced secrets with references (ADR-0042).
// Anything that would send a request or change scope comes back as a card
// that does nothing until the operator approves that exact content, for this
// project and scope, before it expires (D10/D11).
import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import { formatError } from "../App";
import {
  agentShare,
  agentShared,
  aiActionDecide,
  aiChatClear,
  aiChatSend,
  aiPreviewExchange,
  aiSetActive,
  aiSetCloudAllowed,
  aiSettingsGet,
} from "../api";
import type { AiAction } from "../bindings/AiAction";
import type { AiSettings } from "../bindings/AiSettings";
import type { ChatEntry } from "../bindings/ChatEntry";
import type { ProjectId } from "../bindings/ProjectId";
import { visibleText } from "../tools/text";
import { Icon } from "../ui/Icon";
import { AiModelsManager } from "./AiModelsManager";
import { useReadFocus } from "./context";
import { KiroMascot } from "./KiroMascot";
import type { KiroMood } from "./mascot";
import { useKiroChat } from "./useKiroChat";
import "./kiro.css";

const MAX_MESSAGE = 8000;

const TOOL_NAMES: Record<string, string> = {
  dashboard: "Dashboard",
  target: "Target",
  proxy: "Proxy",
  repeater: "Repeater",
  decoder: "Decoder",
  comparer: "Comparer",
  projects: "Projects",
  agents: "Agents",
  settings: "Settings",
};

/** Splits a reply into text and fenced code, shown as plain text either way. */
export function splitFences(text: string): Array<{ code: boolean; text: string }> {
  const parts: Array<{ code: boolean; text: string }> = [];
  const re = /```[^\n]*\n([\s\S]*?)```/g;
  let last = 0;
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    if (m.index > last) parts.push({ code: false, text: text.slice(last, m.index) });
    parts.push({ code: true, text: m[1] ?? "" });
    last = m.index + m[0].length;
  }
  if (last < text.length) parts.push({ code: false, text: text.slice(last) });
  return parts.filter((p) => p.text.trim() !== "");
}

function EntryText({ text }: { text: string }) {
  return (
    <>
      {splitFences(text).map((part, i) =>
        part.code ? (
          <pre key={i} className="kiro-code">
            <code>{visibleText(part.text)}</code>
          </pre>
        ) : (
          <p key={i} className="kiro-text">
            {visibleText(part.text.trim())}
          </p>
        ),
      )}
    </>
  );
}

const STATE_LABEL: Record<AiAction["state"], string> = {
  pending: "Waiting for you",
  done: "Done",
  failed: "Failed",
  rejected: "Rejected",
  expired: "Expired",
};

function clock(ms: number): string {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function ActionCard(props: {
  action: AiAction;
  disabled: boolean;
  onDecide: (action: AiAction, approve: boolean) => void;
}) {
  const { action } = props;
  const kind = action.kind === "send_request" ? "Send request" : "Add scope rule";
  return (
    <div className="kiro-card" data-state={action.state} role="group" aria-label={`${kind}: ${visibleText(action.title)}`}>
      <div className="kiro-card-head">
        <Icon name={action.kind === "send_request" ? "send" : "scope"} size={14} />
        <span className="kiro-card-kind">{kind}</span>
        <span className={`badge kiro-card-state kiro-card-${action.state}`}>{STATE_LABEL[action.state]}</span>
      </div>
      <div className="kiro-card-by muted">
        {action.author === "agent" ? "Proposed by an outside agent" : "Proposed by Kiro"}
      </div>
      <div className="kiro-card-title mono">{visibleText(action.title)}</div>
      <pre className="kiro-code kiro-card-detail">
        <code>{visibleText(action.detail)}</code>
      </pre>
      {action.filled.length > 0 && (
        <div className="kiro-card-filled">
          <p className="muted">Aegis fills in these hidden values from your captured traffic, for this host only:</p>
          <ul>
            {action.filled.map((f) => (
              <li key={f.reference}>
                <span className="mono">{visibleText(f.reference)}</span>: the {visibleText(f.field)} captured from{" "}
                <span className="mono">{visibleText(f.origin)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="kiro-card-digest muted">
        Approval covers exactly this request, in this project, with the scope as it is now (SHA-256{" "}
        <span className="mono">{action.digest.slice(0, 12)}</span>…).
        {action.state === "pending" && ` It can be approved until ${clock(action.expires_at)}.`} Scope is checked again
        when it runs.
      </div>
      {action.outcome !== null && <p className="kiro-card-outcome">{visibleText(action.outcome)}</p>}
      {action.exchange_id !== null && (
        <p className="kiro-card-outcome muted">Saved in HTTP history as #{action.exchange_id}.</p>
      )}
      {action.state === "pending" && (
        <div className="kiro-card-actions">
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={props.disabled}
            onClick={() => props.onDecide(action, true)}
          >
            {action.kind === "send_request" ? "Approve and send" : "Approve and add"}
          </button>
          <button type="button" className="btn btn-sm" disabled={props.disabled} onClick={() => props.onDecide(action, false)}>
            Reject
          </button>
        </div>
      )}
    </div>
  );
}

function Entry(props: { entry: ChatEntry; deciding: boolean; onDecide: (a: AiAction, approve: boolean) => void }) {
  const { entry } = props;
  if (entry.role === "agent") {
    return (
      <li className="kiro-entry kiro-theirs kiro-agent">
        <span className="kiro-avatar kiro-agent-avatar" aria-hidden="true">
          <Icon name="agent" size={18} />
        </span>
        <div className="kiro-bubble">
          <span className="sr-only">Outside agent:</span>
          <p className="kiro-agent-label muted">Outside agent. Its words are its own; Aegis has not checked them.</p>
          {entry.text !== "" && <EntryText text={entry.text} />}
          {entry.action !== null && (
            <ActionCard action={entry.action} disabled={props.deciding} onDecide={props.onDecide} />
          )}
        </div>
      </li>
    );
  }
  if (entry.role === "notice") {
    return (
      <li className="kiro-entry kiro-notice">
        {entry.text !== "" && <EntryText text={entry.text} />}
        {entry.action !== null && (
          <ActionCard action={entry.action} disabled={props.deciding} onDecide={props.onDecide} />
        )}
      </li>
    );
  }
  const mine = entry.role === "user";
  return (
    <li className={`kiro-entry ${mine ? "kiro-mine" : "kiro-theirs"}`}>
      {!mine && (
        <span className="kiro-avatar" aria-hidden="true">
          <KiroMascot size={26} mood="idle" />
        </span>
      )}
      <div className="kiro-bubble">
        <span className="sr-only">{mine ? "You:" : "Kiro:"}</span>
        {entry.text !== "" && <EntryText text={entry.text} />}
        {entry.action !== null && (
          <ActionCard action={entry.action} disabled={props.deciding} onDecide={props.onDecide} />
        )}
      </div>
    </li>
  );
}

function Toggle(props: { label: string; description: string; checked: boolean; disabled?: boolean; onChange: (v: boolean) => void }) {
  const id = useId();
  return (
    <div className="kiro-toggle-row">
      <input
        id={id}
        type="checkbox"
        role="switch"
        className="kiro-switch"
        checked={props.checked}
        disabled={props.disabled}
        aria-describedby={`${id}-d`}
        onChange={(e) => props.onChange(e.target.checked)}
      />
      <div>
        <label htmlFor={id} className="kiro-toggle-label">
          {props.label}
        </label>
        <p id={`${id}-d`} className="muted kiro-toggle-desc">
          {props.description}
        </p>
      </div>
    </div>
  );
}

export function KiroPanel(props: {
  projectId: ProjectId | null;
  projectName: string | null;
  tool: string;
  onClose: () => void;
}) {
  const { projectId } = props;
  const { chat, update: setChat } = useKiroChat(projectId);
  const [preview, setPreview] = useState<string | null>(null);
  const [settings, setSettings] = useState<AiSettings | null>(null);
  const [shared, setShared] = useState<ProjectId | null>(null);
  const [view, setView] = useState<"chat" | "options">("chat");
  const [draft, setDraft] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [deciding, setDeciding] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [withContext, setWithContext] = useState(true);
  const readFocus = useReadFocus();
  const listRef = useRef<HTMLOListElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const mounted = useRef(true);
  const ids = useId();

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const fail = useCallback((err: unknown) => {
    if (mounted.current) setError(formatError(err));
  }, []);

  useEffect(() => {
    aiSettingsGet().then((s) => mounted.current && setSettings(s), fail);
    agentShared().then((s) => mounted.current && setShared(s), fail);
  }, [fail]);

  // The chat arrives through one watch the engine answers on every change,
  // so cards an agent proposes and Kiro's progress show without polling.
  const busy = sending || chat?.busy === true;

  const entryCount = chat?.entries.length ?? 0;
  useEffect(() => {
    const list = listRef.current;
    if (list !== null) list.scrollTop = list.scrollHeight;
  }, [entryCount, pending]);

  useEffect(() => {
    if (view === "chat") inputRef.current?.focus();
  }, [view, projectId]);

  const active = settings?.models.find((m) => m.id === settings.active) ?? null;

  const send = async () => {
    const text = draft.trim();
    if (projectId === null || text === "" || busy) return;
    const focus = readFocus();
    const context = withContext
      ? {
          tool: props.tool,
          exchange_id: focus.exchange_id,
          request_text: focus.request_text,
          target: focus.target,
        }
      : null;
    setSending(true);
    setPending(text);
    setDraft("");
    setError(null);
    try {
      const next = await aiChatSend(projectId, text, context);
      if (mounted.current) setChat(next);
    } catch (err: unknown) {
      fail(err);
      if (mounted.current) setDraft(text);
    } finally {
      if (mounted.current) {
        setSending(false);
        setPending(null);
      }
    }
  };

  const decide = async (action: AiAction, approve: boolean) => {
    if (projectId === null) return;
    setDeciding(true);
    setError(null);
    try {
      const next = await aiActionDecide(projectId, action.id, action.digest, approve);
      if (mounted.current) setChat(next);
    } catch (err: unknown) {
      fail(err);
    } finally {
      if (mounted.current) setDeciding(false);
    }
  };

  const onKey = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void send();
    }
  };

  const pendingAction = chat?.entries.some((e) => e.action?.state === "pending") === true;
  const mood: KiroMood =
    error !== null
      ? "worried"
      : busy
        ? "focused"
        : pendingAction
          ? "curious"
          : settings !== null && settings.models.length === 0
            ? "sleepy"
            : "idle";

  const toolName = TOOL_NAMES[props.tool] ?? props.tool;
  const last = chat === null ? undefined : chat.entries[chat.entries.length - 1];

  return (
    <aside
      className="kiro-panel"
      aria-label="Kiro"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          props.onClose();
        }
      }}
    >
      <header className="kiro-head">
        <KiroMascot size={34} mood={mood} />
        <div className="kiro-head-text">
          <h2 className="kiro-title">Kiro</h2>
          <span className="muted kiro-sub">
            {active === null ? "No model chosen" : `${active.name} · ${active.local ? "local" : "cloud"}`}
          </span>
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          aria-label={view === "options" ? "Back to chat" : "Models and access"}
          aria-pressed={view === "options"}
          onClick={() => setView((v) => (v === "chat" ? "options" : "chat"))}
        >
          <Icon name="settings" />
        </button>
        <button type="button" className="btn btn-ghost btn-icon" aria-label="Close Kiro (Esc)" onClick={props.onClose}>
          <Icon name="close" />
        </button>
      </header>

      {error !== null && (
        <div className="notice notice-error kiro-error" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
          <button type="button" className="btn btn-sm btn-ghost" onClick={() => setError(null)}>
            Dismiss
          </button>
        </div>
      )}

      {view === "options" ? (
        <div className="kiro-options">
          <h3 className="kiro-section-title">Models</h3>
          <AiModelsManager compact onChange={setSettings} />
          <h3 className="kiro-section-title">This project</h3>
          {projectId === null ? (
            <p className="muted">Open a project to set what Kiro and outside agents may use.</p>
          ) : (
            <>
              <Toggle
                label="Allow cloud models"
                description="Off by default. When on, Kiro may send this project's data to the cloud model you chose. Passwords, tokens, cookies and keys are replaced with references first; the detection is pattern-based and can miss a secret with an ordinary name."
                checked={chat?.cloud_allowed === true}
                disabled={chat === null}
                onChange={(v) => {
                  aiSetCloudAllowed(projectId, v).then((c) => mounted.current && setChat(c), fail);
                }}
              />
              <Toggle
                label="Share with agents"
                description="Lets MCP agents such as Claude Code or Antigravity read this project, with secrets replaced by references, and propose requests. Proposals still wait for your approval here."
                checked={shared === projectId}
                onChange={(v) => {
                  agentShare(v ? projectId : null).then((s) => mounted.current && setShared(s), fail);
                }}
              />
              <h3 className="kiro-section-title">What Kiro and agents see</h3>
              <p className="muted kiro-toggle-desc">
                Your captured evidence is never changed. This shows the selected exchange as Kiro and outside agents
                read it, with hidden values as references.
              </p>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  const id = readFocus().exchange_id;
                  if (id === null) {
                    setPreview(null);
                    setError("Select an exchange in HTTP history first.");
                    return;
                  }
                  aiPreviewExchange(projectId, id).then((t) => mounted.current && setPreview(t), fail);
                }}
              >
                Preview the selected exchange
              </button>
              {preview !== null && (
                <pre className="kiro-code kiro-preview" aria-label="What Kiro and agents see">
                  <code>{preview}</code>
                </pre>
              )}
            </>
          )}
        </div>
      ) : projectId === null ? (
        <div className="kiro-empty">
          <KiroMascot size={96} mood="sleepy" />
          <p>Open a project and I can look through its traffic with you.</p>
        </div>
      ) : (
        <>
          <ol className="kiro-log" ref={listRef} aria-label="Conversation" aria-live="polite" aria-busy={busy}>
            {chat !== null && chat.entries.length === 0 && pending === null && (
              <li className="kiro-empty">
                <KiroMascot size={96} mood={active === null ? "sleepy" : "content"} />
                <p>
                  Hi, I&apos;m Kiro. Ask me about {props.projectName ?? "this project"}&apos;s traffic, or ask me to
                  build a request. I send nothing until you approve it.
                </p>
                {active === null && (
                  <button type="button" className="btn btn-primary" onClick={() => setView("options")}>
                    Add a model
                  </button>
                )}
              </li>
            )}
            {chat?.entries.map((entry) => (
              <Entry key={entry.id} entry={entry} deciding={deciding || busy} onDecide={(a, ok) => void decide(a, ok)} />
            ))}
            {pending !== null && (last?.text !== pending || last.role !== "user") && (
              <li className="kiro-entry kiro-mine">
                <div className="kiro-bubble">
                  <span className="sr-only">You:</span>
                  <p className="kiro-text">{pending}</p>
                </div>
              </li>
            )}
            {busy && (
              <li className="kiro-entry kiro-theirs kiro-thinking">
                <span className="kiro-avatar" aria-hidden="true">
                  <KiroMascot size={26} mood="focused" />
                </span>
                <span className="muted">Kiro is working…</span>
              </li>
            )}
          </ol>

          <form
            className="kiro-composer"
            onSubmit={(e) => {
              e.preventDefault();
              void send();
            }}
          >
            {settings !== null && settings.models.length > 0 && (
              <div className="kiro-model-pick">
                <label className="sr-only" htmlFor={`${ids}-model`}>
                  Model
                </label>
                <select
                  id={`${ids}-model`}
                  className="select-input"
                  value={settings.active ?? ""}
                  onChange={(e) => {
                    const id = e.target.value;
                    if (id !== "") aiSetActive(id).then((s) => mounted.current && setSettings(s), fail);
                  }}
                >
                  {settings.active === null && <option value="">Choose a model…</option>}
                  {settings.models.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.name} ({m.local ? "local" : "cloud"})
                    </option>
                  ))}
                </select>
                {active !== null && !active.local && chat?.cloud_allowed !== true && (
                  <span className="kiro-warn">Cloud is off for this project</span>
                )}
              </div>
            )}
            <label className="sr-only" htmlFor={`${ids}-input`}>
              Message Kiro
            </label>
            <textarea
              id={`${ids}-input`}
              ref={inputRef}
              className="kiro-input"
              rows={3}
              maxLength={MAX_MESSAGE}
              value={draft}
              placeholder="Ask Kiro… (Enter sends, Shift+Enter for a new line)"
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={onKey}
            />
            <div className="kiro-composer-bar">
              <label className="checkbox-label kiro-context" title="Sent with your message so Kiro knows what you mean">
                <input type="checkbox" checked={withContext} onChange={(e) => setWithContext(e.target.checked)} />
                <span>Include what is open in {toolName}</span>
              </label>
              <span className="grow" />
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                disabled={busy || chat === null || chat.entries.length === 0}
                onClick={() => {
                  aiChatClear(projectId).then((c) => mounted.current && setChat(c), fail);
                }}
              >
                Clear
              </button>
              <button type="submit" className="btn btn-primary btn-sm" disabled={busy || draft.trim() === ""}>
                <Icon name="send" size={13} />
                Send
              </button>
            </div>
          </form>
        </>
      )}
    </aside>
  );
}
