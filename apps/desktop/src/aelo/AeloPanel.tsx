// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Aelo's side panel: chat with the chosen model about the open project.
// Aelo reads the project through the engine's read-only tools, after the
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
  aiAgentStop,
  aiChatCancel,
  aiChatClear,
  aiChatSend,
  aiPreviewExchange,
  aiSetActive,
  aiSetCloudAllowed,
  aiSettingsGet,
} from "../api";
import type { AiAction } from "../bindings/AiAction";
import type { AiRoute } from "../bindings/AiRoute";
import type { AiSettings } from "../bindings/AiSettings";
import type { HostedAgent } from "../bindings/HostedAgent";
import type { ChatEntry } from "../bindings/ChatEntry";
import type { ProjectId } from "../bindings/ProjectId";
import { visibleText, visibleName } from "../tools/text";
import { Icon } from "../ui/Icon";
import { UPSTREAM_KIND_LABELS, upstreamAddress } from "../upstreams";
import { SandboxCheck } from "./SandboxCheck";
import { AiModelsManager } from "./AiModelsManager";
import { useHasFocus, useReadFocus } from "./context";
import { useKept } from "../tools/kept";
import { AeloMascot } from "./AeloMascot";
import { Markdown } from "./Markdown";
import type { AeloMood } from "./mascot";
import { useAeloChat } from "./useAeloChat";
import "./aelo.css";

const MAX_MESSAGE = 8000;

/** The tools that tell Aelo what is open in them (useReportFocus). */
const TOOL_NAMES: Record<string, string> = {
  proxy: "HTTP history",
  repeater: "Repeater",
  logger: "Logger",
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
          <pre key={i} className="aelo-code">
            <code>{visibleText(part.text)}</code>
          </pre>
        ) : (
          <p key={i} className="aelo-text">
            {visibleText(part.text.trim())}
          </p>
        ),
      )}
    </>
  );
}

/** Said where a chat that is gone is looked for: the empty chat, and the project's settings here. */
const CHAT_NOT_KEPT =
  "This chat is kept only while Aegis is open. When you close or restart Aegis, the messages and any approvals still waiting are gone.";

const KIND_LABEL: Record<AiAction["kind"], string> = {
  send_request: "Send request",
  add_scope_rule: "Add scope rule",
  agent_tool: "Agent's own tool",
};

const APPROVE_LABEL: Record<AiAction["kind"], string> = {
  send_request: "Approve and send",
  add_scope_rule: "Approve and add",
  agent_tool: "Allow once",
};

const STATE_LABEL: Record<AiAction["state"], string> = {
  pending: "Waiting for you",
  sending: "Sending",
  done: "Done",
  failed: "Failed",
  rejected: "Rejected",
  expired: "Expired",
};

function clock(ms: number): string {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/** How the request travels. A proxy that can read it is said on the card, before the decision. */
function CardRoute({ route, filled }: { route: AiRoute; filled: boolean }) {
  if (route.way === "direct") {
    return <p className="aelo-card-route muted">Route: direct, without an upstream proxy.</p>;
  }
  return (
    <div className="aelo-card-route">
      <p>
        Route: through your upstream proxy <strong>{visibleText(route.name)}</strong> (
        {UPSTREAM_KIND_LABELS[route.kind]}, <span className="mono">{visibleText(upstreamAddress(route))}</span>).
      </p>
      {route.readable && (
        <p className="aelo-card-readable">
          This is plain HTTP, so that proxy can read and change the request and its answer
          {filled ? ", including the hidden values Aegis fills in" : ""}.
        </p>
      )}
    </div>
  );
}

function ActionCard(props: {
  action: AiAction;
  disabled: boolean;
  onDecide: (action: AiAction, approve: boolean) => void;
}) {
  const { action } = props;
  const kind = KIND_LABEL[action.kind];
  return (
    <div className="aelo-card" data-state={action.state} role="group" aria-label={`${kind}: ${visibleText(action.title)}`}>
      <div className="aelo-card-head">
        <Icon name={action.kind === "send_request" ? "send" : "scope"} size={14} />
        <span className="aelo-card-kind">{kind}</span>
        <span className={`badge aelo-card-state aelo-card-${action.state}`}>{STATE_LABEL[action.state]}</span>
      </div>
      <div className="aelo-card-by muted">
        {action.author === "agent" ? "Proposed by an outside agent" : "Proposed by Aelo"}
      </div>
      <div className="aelo-card-title mono">{visibleText(action.title)}</div>
      <pre className="aelo-code aelo-card-detail" tabIndex={0} aria-label="Everything this card covers">
        <code>{visibleText(action.detail)}</code>
      </pre>
      {action.filled.length > 0 && (
        <div className="aelo-card-filled">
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
      {action.route !== null && <CardRoute route={action.route} filled={action.filled.length > 0} />}
      <div className="aelo-card-digest muted">
        Approval covers exactly this request{action.route !== null && ", by this route"}, in this project, with the scope as it is now (SHA-256{" "}
        <span className="mono">{action.digest.slice(0, 12)}</span>…).
        {action.state === "pending" && ` It can be approved until ${clock(action.expires_at)}.`} Scope is checked again
        when it runs.
      </div>
      {action.outcome !== null && <p className="aelo-card-outcome">{visibleText(action.outcome)}</p>}
      {action.exchange_id !== null && (
        <p className="aelo-card-outcome muted">Saved in Logger as #{action.exchange_id}.</p>
      )}
      {action.state === "pending" && (
        <div className="aelo-card-actions">
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={props.disabled}
            onClick={() => props.onDecide(action, true)}
          >
            {APPROVE_LABEL[action.kind]}
          </button>
          <button type="button" className="btn btn-sm" disabled={props.disabled} onClick={() => props.onDecide(action, false)}>
            Reject
          </button>
        </div>
      )}
    </div>
  );
}

/**
 * An action in its place in the conversation: its card once it is decided.
 * While it waits, the card is pinned under the conversation instead, where
 * scrolling cannot hide it.
 */
function EntryAction(props: { action: AiAction; deciding: boolean; onDecide: (a: AiAction, approve: boolean) => void }) {
  if (props.action.state === "pending") {
    return (
      <p className="aelo-card-pinned muted">
        {KIND_LABEL[props.action.kind]}: waits for your approval below.
      </p>
    );
  }
  return <ActionCard action={props.action} disabled={props.deciding} onDecide={props.onDecide} />;
}

function Entry(props: { entry: ChatEntry; deciding: boolean; onDecide: (a: AiAction, approve: boolean) => void }) {
  const { entry } = props;
  if (entry.role === "agent") {
    return (
      <li className="aelo-entry aelo-theirs aelo-agent">
        <span className="aelo-avatar aelo-agent-avatar" aria-hidden="true">
          <Icon name="agent" size={18} />
        </span>
        <div className="aelo-bubble">
          <span className="sr-only">{visibleText(entry.author ?? "Outside agent")}:</span>
          <p className="aelo-agent-label muted">
            {visibleText(entry.author ?? "Outside agent")}. Its words are its own; Aegis has not checked them.
          </p>
          {entry.text !== "" && <Markdown text={entry.text} />}
          {entry.action !== null && (
            <EntryAction action={entry.action} deciding={props.deciding} onDecide={props.onDecide} />
          )}
        </div>
      </li>
    );
  }
  if (entry.role === "notice") {
    return (
      <li className="aelo-entry aelo-notice">
        {entry.text !== "" && (
          <div className="aelo-notice-text">
            <Icon name="info" size={14} />
            <EntryText text={entry.text} />
          </div>
        )}
        {entry.action !== null && (
          <EntryAction action={entry.action} deciding={props.deciding} onDecide={props.onDecide} />
        )}
      </li>
    );
  }
  const mine = entry.role === "user";
  return (
    <li className={`aelo-entry ${mine ? "aelo-mine" : "aelo-theirs"}`}>
      {!mine && (
        <span className="aelo-avatar" aria-hidden="true">
          <AeloMascot size={26} mood="idle" />
        </span>
      )}
      <div className="aelo-bubble">
        <span className="sr-only">{mine ? "You:" : "Aelo:"}</span>
        {/* What the user typed is shown as typed; only answers are formatted. */}
        {entry.text !== "" && (mine ? <EntryText text={entry.text} /> : <Markdown text={entry.text} />)}
        {entry.action !== null && (
          <EntryAction action={entry.action} deciding={props.deciding} onDecide={props.onDecide} />
        )}
      </div>
    </li>
  );
}

function Toggle(props: { label: string; description: string; checked: boolean; disabled?: boolean; onChange: (v: boolean) => void }) {
  const id = useId();
  return (
    <div className="aelo-toggle-row">
      <input
        id={id}
        type="checkbox"
        role="switch"
        className="aelo-switch"
        checked={props.checked}
        disabled={props.disabled}
        aria-describedby={`${id}-d`}
        onChange={(e) => props.onChange(e.target.checked)}
      />
      <div>
        <label htmlFor={id} className="aelo-toggle-label">
          {props.label}
        </label>
        <p id={`${id}-d`} className="muted aelo-toggle-desc">
          {props.description}
        </p>
      </div>
    </div>
  );
}

const AGENT_PREFIX = "agent:";

/** The hosted agent an active setting names, if it names one. */
function activeAgent(settings: AiSettings | null): HostedAgent | null {
  const active = settings?.active ?? null;
  if (active === null || !active.startsWith(AGENT_PREFIX)) return null;
  return settings?.agents.find((a) => a.key === active.slice(AGENT_PREFIX.length)) ?? null;
}

/** What the panel says about an agent it found, or did not. */
function agentState(agent: HostedAgent): { label: string; tone: "muted" | "caution" | "ok" } {
  if (agent.path === null) return { label: "Not installed", tone: "muted" };
  if (!agent.verified) return { label: "Not yet verified with Aegis", tone: "caution" };
  return { label: "Found", tone: "ok" };
}

function agentOptionLabel(agent: HostedAgent): string {
  if (agent.path === null) return `${visibleName(agent.name)} (not installed)`;
  return agent.verified ? visibleName(agent.name) : `${visibleName(agent.name)} (not yet verified with Aegis)`;
}

export function AeloPanel(props: {
  projectId: ProjectId | null;
  projectName: string | null;
  tool: string;
  onClose: () => void;
}) {
  const { projectId } = props;
  const { chat, update: setChat } = useAeloChat(projectId);
  const [preview, setPreview] = useState<string | null>(null);
  const [settings, setSettings] = useState<AiSettings | null>(null);
  const [shared, setShared] = useState<ProjectId | null>(null);
  const [view, setView] = useState<"chat" | "options">("chat");
  // A message being written stays while the panel is closed.
  const [draft, setDraft] = useKept(projectId ?? "none", "aelo.draft", "");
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
  // so cards an agent proposes and Aelo's progress show without polling.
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
  const agent = activeAgent(settings);
  const running = chat?.agent ?? null;
  const speaker = agent?.name ?? "Aelo";
  const hasChoices = settings !== null && (settings.models.length > 0 || settings.agents.length > 0);

  const send = async () => {
    const text = draft.trim();
    if (projectId === null || text === "" || busy) return;
    const focus = readFocus();
    const context = withContext && open !== undefined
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

  // Every action that waits, in the order they were proposed.
  const waiting = (chat?.entries ?? [])
    .flatMap((e) => (e.action !== null && e.action.state === "pending" ? [e.action] : []))
    .sort((a, b) => a.id - b.id);
  const pendingAction = waiting.length > 0;
  const mood: AeloMood =
    error !== null
      ? "worried"
      : busy
        ? "focused"
        : pendingAction
          ? "curious"
          : !hasChoices
            ? "sleepy"
            : "idle";

  // Offered only where there is something to include.
  const open = useHasFocus() ? TOOL_NAMES[props.tool] : undefined;
  const last = chat === null ? undefined : chat.entries[chat.entries.length - 1];

  return (
    <aside
      className="aelo-panel"
      aria-label="Aelo"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          props.onClose();
        }
      }}
    >
      <header className="aelo-head">
        <AeloMascot size={34} mood={mood} />
        <div className="aelo-head-text">
          <h2 className="aelo-title">Aelo</h2>
          <span className="muted aelo-sub">
            {agent !== null
              ? `${visibleName(agent.name)} · your agent, in its sandbox`
              : active === null
                ? "No model chosen"
                : `${visibleName(active.name)} · ${active.local ? "on this computer" : "cloud"}`}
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
        <button type="button" className="btn btn-ghost btn-icon" aria-label="Close Aelo (Esc)" onClick={props.onClose}>
          <Icon name="close" />
        </button>
      </header>

      {error !== null && (
        <div className="notice notice-error aelo-error" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
          <button type="button" className="btn btn-sm btn-ghost" onClick={() => setError(null)}>
            Dismiss
          </button>
        </div>
      )}

      {view === "options" ? (
        <div className="aelo-options">
          <h3 className="aelo-section-title">Models</h3>
          <AiModelsManager compact onChange={setSettings} />
          <h3 className="aelo-section-title">Your agents</h3>
          <p className="aelo-agent-note">
            Coding agents you installed and signed in to yourself can answer here instead of a model. Each runs in a
            sandbox that shows it a copy of its own settings and a private working folder. It can reach the internet
            but not other services on this computer, and it sees this project only through Aegis, with secrets
            hidden. When it asks before using one of its own tools, you allow it once each time; those tools run only
            inside its sandbox.
          </p>
          {settings !== null && settings.agents.length > 0 && (
            <ul className="aelo-agents" aria-label="Your agents">
              {settings.agents.map((a) => {
                const state = agentState(a);
                return (
                  <li key={a.key} className="aelo-agent-row">
                    <span className="aelo-agent-row-head">
                      <Icon name="agent" size={16} />
                      <span className="aelo-toggle-label">{visibleName(a.name)}</span>
                      <span className={`aelo-agent-state is-${state.tone}`}>
                        {state.tone === "caution" && <Icon name="alert" size={12} />}
                        {state.label}
                      </span>
                    </span>
                    {a.path === null ? (
                      <p className="aelo-agent-note">{a.setup}</p>
                    ) : (
                      !a.verified && (
                        <p className="aelo-agent-note">
                          Aegis has no recorded session with this agent in its tests yet, so it may not start or
                          answer as expected. The sandbox and your approvals apply all the same.
                        </p>
                      )
                    )}
                  </li>
                );
              })}
            </ul>
          )}
          <SandboxCheck />
          <h3 className="aelo-section-title">This project</h3>
          {projectId === null ? (
            <p className="muted">Open a project to set what Aelo and outside agents may use.</p>
          ) : (
            <>
              <p className="muted">{CHAT_NOT_KEPT}</p>
              <Toggle
                label="Allow cloud models"
                description="Off by default. When on, Aelo may send this project's data to the cloud model you chose, and your own agents, such as Claude Code, may run here and send what they read to their provider. Turning it off stops a running agent. Passwords, tokens, cookies and keys are replaced with references first; the detection is pattern-based and can miss a secret with an ordinary name."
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
              <h3 className="aelo-section-title">What Aelo and agents see</h3>
              <p className="muted aelo-toggle-desc">
                Your captured evidence is never changed. This shows the selected exchange as Aelo and outside agents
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
                <pre className="aelo-code aelo-preview" aria-label="What Aelo and agents see">
                  <code>{preview}</code>
                </pre>
              )}
            </>
          )}
        </div>
      ) : projectId === null ? (
        <div className="aelo-empty">
          <AeloMascot size={96} mood="sleepy" />
          <p>Open a project and I can look through its traffic with you.</p>
        </div>
      ) : (
        <>
          <ol className="aelo-log" ref={listRef} aria-label="Conversation" aria-live="polite" aria-busy={busy}>
            {chat !== null && chat.entries.length === 0 && pending === null && (
              <li className="aelo-empty">
                <AeloMascot size={96} mood={active === null && agent === null ? "sleepy" : "content"} />
                {agent === null ? (
                  <p>
                    Hi, I&apos;m Aelo. Ask me about {visibleName(props.projectName ?? "this project")}&apos;s traffic, or ask me to
                    build a request. I send nothing until you approve it.
                  </p>
                ) : (
                  <p>
                    {visibleName(agent.name)} answers here, signed in with its own account, in a sandbox. It reads{" "}
                    {visibleName(props.projectName ?? "this project")} through Aegis, with secrets hidden, and nothing it proposes
                    runs until you approve it.
                  </p>
                )}
                <p className="muted">{CHAT_NOT_KEPT}</p>
                {active === null && agent === null && (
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
              <li className="aelo-entry aelo-mine">
                <div className="aelo-bubble">
                  <span className="sr-only">You:</span>
                  <p className="aelo-text">{pending}</p>
                </div>
              </li>
            )}
            {busy && (
              <li className="aelo-entry aelo-theirs aelo-thinking">
                <span className="aelo-avatar" aria-hidden="true">
                  <AeloMascot size={26} mood="focused" />
                </span>
                <span className="muted">{visibleName(speaker)} is working…</span>
                {agent !== null && running !== null && projectId !== null && (
                  <button
                    type="button"
                    className="btn btn-sm aelo-cancel"
                    title={`Asks ${running} to stop this turn; its waiting permission requests end. It stays running for your next message.`}
                    onClick={() => {
                      aiChatCancel(projectId).then((c) => mounted.current && setChat(c), fail);
                    }}
                  >
                    Cancel this turn
                  </button>
                )}
              </li>
            )}
          </ol>

          {waiting.length > 0 && (
            <section className="aelo-waiting" aria-labelledby={`${ids}-waiting`}>
              <h3 id={`${ids}-waiting`} className="aelo-waiting-title">
                {waiting.length === 1 ? "1 action waits for your approval" : `${waiting.length} actions wait for your approval`}
              </h3>
              <ol className="aelo-waiting-list">
                {waiting.map((action) => (
                  <li key={action.id}>
                    <ActionCard action={action} disabled={deciding || busy} onDecide={(a, ok) => void decide(a, ok)} />
                  </li>
                ))}
              </ol>
            </section>
          )}

          {chat?.preparing != null && (
            <div className="aelo-preparing" role="status">
              <p className="muted">
                Aelo is preparing this project&apos;s redaction: {chat.preparing.done.toLocaleString()} of{" "}
                {chat.preparing.total.toLocaleString()} older exchanges read. Nothing goes to a model or agent until
                that has finished.
              </p>
              <progress
                max={Math.max(chat.preparing.total, 1)}
                value={Math.min(chat.preparing.done, chat.preparing.total)}
                aria-label="Preparing redaction"
              />
            </div>
          )}

          <form
            className="aelo-composer"
            onSubmit={(e) => {
              e.preventDefault();
              void send();
            }}
          >
            {settings !== null && hasChoices && (
              <div className="aelo-model-pick">
                <label className="sr-only" htmlFor={`${ids}-model`}>
                  Model or agent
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
                  {settings.active === null && <option value="">Choose a model or an agent…</option>}
                  {settings.models.length > 0 && (
                    <optgroup label="Models">
                      {settings.models.map((m) => (
                        <option key={m.id} value={m.id}>
                          {visibleName(m.name)} ({m.local ? "on this computer" : "cloud"})
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {settings.agents.length > 0 && (
                    <optgroup label="Your agents">
                      {settings.agents.map((a) => (
                        <option key={a.key} value={`${AGENT_PREFIX}${a.key}`} disabled={a.path === null}>
                          {agentOptionLabel(a)}
                        </option>
                      ))}
                    </optgroup>
                  )}
                </select>
              </div>
            )}
            {settings !== null && active !== null && !active.local && chat?.cloud_allowed !== true && (
              <p className="aelo-warn">
                <Icon name="alert" size={13} />
                <span>Cloud models are off for this project, so this one will not be asked. Turn on Allow cloud models in Models and access.</span>
              </p>
            )}
            {agent !== null && chat !== null && !chat.cloud_allowed && (
              <p className="aelo-warn">
                <Icon name="alert" size={13} />
                <span>
                  {visibleName(agent.name)} sends what it reads to its provider, and cloud models are off for this project, so it will
                  not start. Turn on Allow cloud models in Models and access.
                </span>
              </p>
            )}
            {agent !== null && !agent.verified && (
              <p className="aelo-warn">
                <Icon name="alert" size={13} />
                <span>{visibleName(agent.name)} is not yet verified with Aegis.</span>
              </p>
            )}
            {running !== null && projectId !== null && (
              <div className="aelo-running">
                <span className="aelo-running-dot" aria-hidden="true" />
                <span className="aelo-running-text">{visibleName(running)} is running in its sandbox</span>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  title={`Ends ${running}, its sandbox and its access to this project. Your next message starts it again.`}
                  onClick={() => {
                    aiAgentStop(projectId).then((c) => mounted.current && setChat(c), fail);
                  }}
                >
                  <Icon name="stop" size={12} />
                  Stop {running}
                </button>
              </div>
            )}
            <label className="sr-only" htmlFor={`${ids}-input`}>
              Message Aelo
            </label>
            <textarea
              id={`${ids}-input`}
              ref={inputRef}
              className="aelo-input"
              rows={3}
              maxLength={MAX_MESSAGE}
              value={draft}
              placeholder={`Ask ${visibleName(speaker)}… (Enter sends, Shift+Enter for a new line)`}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={onKey}
            />
            <div className="aelo-composer-bar">
              {open !== undefined && (
                <label className="checkbox-label aelo-context" title="Sent with your message so Aelo knows what you mean">
                  <input type="checkbox" checked={withContext} onChange={(e) => setWithContext(e.target.checked)} />
                  <span>Include what is open in {open}</span>
                </label>
              )}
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
