// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import {
  aiReferencesDescribe,
  envList,
  envSetActive,
  historyExchange,
  repeaterDelete,
  repeaterFollow,
  repeaterSave,
  repeaterSend,
  repeaterSettings,
  repeaterSettingsSet,
  repeaterTabs,
} from "../api";
import type { AiFilledSecret } from "../bindings/AiFilledSecret";
import type { Environments } from "../bindings/Environments";
import type { ProjectId } from "../bindings/ProjectId";
import type { RedirectFollow } from "../bindings/RedirectFollow";
import type { RepeaterHop } from "../bindings/RepeaterHop";
import type { RepeaterRedirect } from "../bindings/RepeaterRedirect";
import type { RepeaterResponse } from "../bindings/RepeaterResponse";
import type { RepeaterResult } from "../bindings/RepeaterResult";
import type { RepeaterSettings } from "../bindings/RepeaterSettings";
import type { RepeaterTabView } from "../bindings/RepeaterTabView";
import type { RepeaterVersion } from "../bindings/RepeaterVersion";
import type { Scheme } from "../bindings/Scheme";
import { HttpView } from "../ui/HttpView";
import { Icon } from "../ui/Icon";
import { EmptyState, SplitPane } from "../ui/primitives";
import { useReportFocus } from "../aelo/context";
import { formatBytes, parsePort, restoreLineEndings, visibleText, visibleName } from "./text";
import { EnvironmentsPanel } from "./EnvironmentsPanel";
import { ImportPanel } from "./ImportPanel";
import "./workbench.css";
import { SIDE_BY_SIDE } from "../ui/layout";
import { MessageEditor } from "../ui/MessageEditor";
import { useKeptRef } from "./kept";
import { onFlush } from "./pendingSaves";

const SAVE_DELAY_MS = 800;

/** One send of a tab: the operator's own, or a redirect followed after it. */
interface Step {
  exchangeId: number;
  method: string | null;
  url: string | null;
  /** The request as sent, for a redirect followed (the tab shows the first). */
  request: string | null;
  response: RepeaterResponse | null;
  error: string | null;
  ms: number;
}

function hopStep(hop: RepeaterHop): Step {
  return {
    exchangeId: hop.exchange_id,
    method: hop.method,
    url: hop.url,
    request: hop.request,
    response: hop.response,
    error: hop.error,
    ms: hop.duration_ms,
  };
}

const FOLLOW_LABELS: Record<RedirectFollow, string> = {
  never: "When I press Follow",
  same_host: "On their own, same host",
  in_scope: "On their own, in scope",
};

/** What the response pane shows for a tab. */
type Shown =
  | {
      kind: "result";
      result: RepeaterResult;
      /** The send and each redirect followed after it, in order. */
      steps: Step[];
      selected: number;
      redirect: RepeaterRedirect | null;
      note: string | null;
    }
  | { kind: "stored"; text: string; status: number | null; ms: number | null }
  | { kind: "error"; message: string };

function defaultPort(scheme: Scheme): number {
  return scheme === "https" ? 443 : 80;
}

function authority(host: string, port: number, scheme: Scheme): string {
  const h = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return port === defaultPort(scheme) ? h : `${h}:${port}`;
}

function template(version: RepeaterVersion, host: string): string {
  return version === "http2"
    ? `GET / HTTP/2\nhost: ${host}\n\n`
    : `GET / HTTP/1.1\nHost: ${host}\nConnection: close\n\n`;
}

/** Keeps the Host line in step with the target while it still names the old one. */
export function syncHost(request: string, oldAuthority: string, newAuthority: string): string {
  const lines = request.split("\n");
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (line === "" || line === "\r") break;
    const m = /^(host:\s*)(.*?)(\r?)$/i.exec(line);
    if (m !== null) {
      if ((m[2] ?? "").trim() === oldAuthority) {
        lines[i] = `${m[1] ?? ""}${newAuthority}${m[3] ?? ""}`;
      }
      break;
    }
  }
  return lines.join("\n");
}

let nextLocalId = -1;

/** The project stores a tab only once it names where to send. */
function canSave(t: RepeaterTabView): boolean {
  return t.host.trim() !== "" && t.port !== 0;
}

/** References look like this; the engine checks them properly. */
const REFERENCE_START = "{{secret:";

/**
 * A tab that holds references (Aelo or an agent put them there): what Send
 * will fill in, for this host only, by reference, field and origin, never by
 * value. Or why Send would be refused.
 */
function HiddenValues(props: { projectId: ProjectId; tab: RepeaterTabView }) {
  const { projectId, tab } = props;
  const [state, setState] = useState<{ filled: AiFilledSecret[] } | { refused: string } | null>(null);
  const holds = tab.request.includes(REFERENCE_START);
  useEffect(() => {
    if (!holds) return;
    let live = true;
    const timer = window.setTimeout(() => {
      aiReferencesDescribe(projectId, tab).then(
        (filled) => live && setState({ filled }),
        (err: unknown) => live && setState({ refused: formatError(err) }),
      );
    }, 250);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [projectId, tab, holds]);
  if (!holds || state === null) return null;
  if ("refused" in state) {
    return (
      <p className="notice notice-error ws-alert" role="status">
        {visibleText(state.refused)}
      </p>
    );
  }
  if (state.filled.length === 0) return null;
  return (
    <div className="notice notice-caution ws-alert" role="status">
      <p>Send fills in these hidden values from your captured traffic, for this host only:</p>
      <ul>
        {state.filled.map((f) => (
          <li key={f.reference}>
            <span className="mono">{visibleText(f.reference)}</span>: the {visibleText(f.field)} captured from{" "}
            <span className="mono">{visibleText(f.origin)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Names the {{markers}} a send left as written, so nothing changes silently. */
function unsetNotice(names: string[]) {
  if (names.length === 0) return null;
  return (
    <p className="notice notice-caution ws-alert">
      {`Sent as written, because the active environment does not set ${names.length === 1 ? "it" : "them"}: `}
      <span className="mono">{names.map((n) => `{{${n}}}`).join(", ")}</span>
    </p>
  );
}

export function RepeaterView(props: {
  projectId: ProjectId;
  /** False while another tool is shown; the view stays mounted behind it. */
  visible?: boolean;
  incoming: RepeaterTabView | null;
  onIncomingTaken: () => void;
}) {
  const { projectId, incoming, onIncomingTaken } = props;
  const visible = props.visible ?? true;
  const [tabs, setTabs] = useState<RepeaterTabView[] | null>(null);
  const [active, setActive] = useState<number | null>(null);
  const [shown, setShown] = useState<Record<number, Shown>>({});
  const [sending, setSending] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [closing, setClosing] = useState<number | null>(null);
  const [portText, setPortText] = useState<Record<number, string>>({});
  const [envs, setEnvs] = useState<Environments>({ active: null, environments: [] });
  const [showEnvs, setShowEnvs] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [following, setFollowing] = useState<number | null>(null);
  const [redirects, setRedirects] = useState<RepeaterSettings | null>(null);
  const mounted = useRef(true);
  const sendingNow = useRef(false);
  const saveTimers = useRef(new Map<number, number>());
  /**
   * The project's id of each tab. A tab keeps the id it was opened with here
   * (a negative one when it was made here), so a send or a save that ends
   * later still finds it.
   */
  const storedIds = useRef(new Map<number, number>());
  /** The last write of each tab; writes of one tab never overtake each other. */
  const writes = useRef(new Map<number, Promise<number>>());
  /** Tabs without a host cannot be saved in the project; they stay with the window. */
  const draftsRef = useKeptRef<RepeaterTabView[]>(projectId, "repeater.drafts", []);
  const latest = useRef<RepeaterTabView[]>([]);
  const tabsRead = useRef(false);
  /** Tabs closed here, which a list read meanwhile may still hold. */
  const closed = useRef(new Set<number>());
  /** The text as loaded, to restore CRLF line ends in bodies after edits. */
  const originals = useRef(new Map<number, string>());

  useEffect(() => {
    latest.current = tabs ?? [];
  }, [tabs]);

  /** Writes a tab as it is now and returns its id in the project. */
  const store = useCallback(
    (key: number): Promise<number> => {
      const before = writes.current.get(key) ?? Promise.resolve(0);
      const write = before
        .catch(() => 0)
        .then(async () => {
          const now = latest.current.find((t) => t.id === key);
          if (now === undefined) throw new Error("The tab was closed.");
          const saved = await repeaterSave(projectId, { ...now, id: storedIds.current.get(key) ?? 0 });
          storedIds.current.set(key, saved.id);
          return saved.id;
        });
      writes.current.set(key, write);
      return write;
    },
    [projectId],
  );

  /** Saves every tab whose edit still waits for the typing to stop. */
  const flush = useCallback((): Promise<unknown> => {
    const waiting = [...saveTimers.current.entries()];
    saveTimers.current.clear();
    return Promise.allSettled(
      waiting.map(([key, timer]) => {
        window.clearTimeout(timer);
        return store(key);
      }),
    );
  }, [store]);

  useEffect(() => {
    mounted.current = true;
    const forget = onFlush(flush);
    const inProject = storedIds.current;
    return () => {
      mounted.current = false;
      forget();
      if (tabsRead.current) draftsRef.current = latest.current.filter((t) => !inProject.has(t.id) && !canSave(t));
      void flush();
    };
  }, [flush, draftsRef]);

  // Read when the project opens and each time Repeater is shown: Aelo and
  // agents open tabs of their own. What is open here is newer than its saved
  // copy, so only tabs not seen yet are added.
  useEffect(() => {
    if (!visible && tabsRead.current) return;
    repeaterTabs(projectId).then(
      (list) => {
        if (!mounted.current) return;
        const known = new Set(storedIds.current.values());
        const fresh = list.filter((t) => !known.has(t.id) && !closed.current.has(t.id));
        fresh.forEach((t) => {
          storedIds.current.set(t.id, t.id);
          originals.current.set(t.id, t.request);
        });
        const first = !tabsRead.current;
        tabsRead.current = true;
        const kept = first ? draftsRef.current : [];
        setTabs((open) => [...(open ?? []), ...fresh, ...kept]);
        setActive((a) => a ?? fresh[0]?.id ?? kept[0]?.id ?? null);
      },
      (err: unknown) => {
        if (mounted.current) setError(formatError(err));
      },
    );
  }, [projectId, visible, draftsRef]);

  useEffect(() => {
    envList(projectId).then(
      (e) => {
        if (mounted.current) setEnvs(e);
      },
      (err: unknown) => {
        if (mounted.current) setError(formatError(err));
      },
    );
  }, [projectId]);

  useEffect(() => {
    repeaterSettings(projectId).then(
      (r) => {
        if (mounted.current) setRedirects(r);
      },
      (err: unknown) => {
        if (mounted.current) setError(formatError(err));
      },
    );
  }, [projectId]);

  const changeRedirects = (next: RepeaterSettings) => {
    setError(null);
    repeaterSettingsSet(projectId, next).then(
      (r) => {
        if (mounted.current) setRedirects(r);
      },
      (err: unknown) => {
        if (mounted.current) setError(formatError(err));
      },
    );
  };

  const chooseEnvironment = (value: string) => {
    setError(null);
    envSetActive(projectId, value === "" ? null : Number(value)).then(
      (e) => {
        if (mounted.current) setEnvs(e);
      },
      (err: unknown) => {
        if (mounted.current) setError(formatError(err));
      },
    );
  };

  // A request sent here from History arrives already saved as a tab.
  useEffect(() => {
    if (incoming === null || tabs === null) return;
    storedIds.current.set(incoming.id, incoming.id);
    originals.current.set(incoming.id, incoming.request);
    setTabs((list) => (list === null ? [incoming] : [...list.filter((t) => t.id !== incoming.id), incoming]));
    setActive(incoming.id);
    onIncomingTaken();
  }, [incoming, tabs, onIncomingTaken]);

  const tab = tabs?.find((t) => t.id === active) ?? null;
  const portProblem = tab !== null && portText[tab.id] !== undefined && parsePort(portText[tab.id] ?? "") === null;
  useReportFocus(
    visible
      ? {
          request_text: tab === null ? null : tab.request,
          target:
            tab === null || tab.host.trim() === ""
              ? null
              : `${tab.scheme}://${authority(tab.host.trim(), tab.port, tab.scheme)}`,
        }
      : {},
  );

  // Show the last response of a reopened tab from history.
  useEffect(() => {
    if (!visible || tab === null || tab.last_exchange === null || shown[tab.id] !== undefined) return;
    const tabId = tab.id;
    historyExchange(projectId, tab.last_exchange).then(
      (view) => {
        if (!mounted.current) return;
        const response = view.response;
        const text =
          response === null
            ? (view.row.error ?? "No response was received.")
            : `${response.head.replace(/\r\n/g, "\n").replace(/\n+$/, "")}\n\n${response.body?.decoded ?? response.body?.raw ?? ""}`;
        setShown((s) => ({
          ...s,
          [tabId]: { kind: "stored", text, status: view.row.status, ms: view.row.duration_ms },
        }));
      },
      () => undefined,
    );
  }, [projectId, tab, shown, visible]);

  const persist = useCallback(
    (t: RepeaterTabView) => {
      const existing = saveTimers.current.get(t.id);
      if (existing !== undefined) window.clearTimeout(existing);
      saveTimers.current.delete(t.id);
      if (!canSave(t)) return;
      const timer = window.setTimeout(() => {
        saveTimers.current.delete(t.id);
        store(t.id).catch((err: unknown) => {
          if (mounted.current) setError(formatError(err));
        });
      }, SAVE_DELAY_MS);
      saveTimers.current.set(t.id, timer);
    },
    [store],
  );

  const update = (patch: Partial<RepeaterTabView>) => {
    if (tab === null) return;
    const next = { ...tab, ...patch };
    setTabs((list) => list?.map((t) => (t.id === tab.id ? next : t)) ?? null);
    persist(next);
  };

  const setTarget = (scheme: Scheme, host: string, port: number, version: RepeaterVersion) => {
    if (tab === null) return;
    const before = authority(tab.host.trim(), tab.port, tab.scheme);
    const after = authority(host.trim(), port, scheme);
    update({
      scheme,
      host,
      port,
      version,
      request: syncHost(tab.request, before, after),
    });
  };

  const newTab = () => {
    const id = nextLocalId--;
    const position = (tabs ?? []).reduce((m, t) => Math.max(m, t.position + 1), 0);
    const created: RepeaterTabView = {
      id,
      position,
      title: `Request ${position + 1}`,
      scheme: "https",
      host: "",
      port: 443,
      version: "http1",
      request: template("http1", ""),
      update_length: true,
      last_exchange: null,
    };
    originals.current.set(id, created.request);
    setTabs((list) => [...(list ?? []), created]);
    setActive(id);
  };

  const openImported = useCallback((opened: RepeaterTabView[]) => {
    opened.forEach((t) => {
      storedIds.current.set(t.id, t.id);
      originals.current.set(t.id, t.request);
    });
    setTabs((list) => [...(list ?? []).filter((t) => !opened.some((o) => o.id === t.id)), ...opened]);
    setActive((a) => opened[0]?.id ?? a);
  }, []);

  const closeTab = async (id: number) => {
    setError(null);
    try {
      const timer = saveTimers.current.get(id);
      if (timer !== undefined) window.clearTimeout(timer);
      saveTimers.current.delete(id);
      // A save on its way finishes first, so it cannot bring the tab back.
      await writes.current.get(id)?.catch(() => 0);
      const stored = storedIds.current.get(id);
      if (stored !== undefined) {
        await repeaterDelete(projectId, stored);
        closed.current.add(stored);
      }
      if (!mounted.current) return;
      const rest = (tabs ?? []).filter((t) => t.id !== id);
      setTabs((list) => list?.filter((t) => t.id !== id) ?? null);
      setActive((a) => (a === id ? (rest[0]?.id ?? null) : a));
      setClosing(null);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    }
  };

  const send = async () => {
    // Ctrl+Enter reaches here while the button is off.
    if (tab === null || sendingNow.current) return;
    if (tab.host.trim() === "") {
      setError("Enter the host to send to.");
      return;
    }
    if (portProblem) {
      setError("Enter a port from 1 to 65535.");
      return;
    }
    const key = tab.id;
    sendingNow.current = true;
    setSending(key);
    setError(null);
    try {
      const waiting = saveTimers.current.get(key);
      if (waiting !== undefined) window.clearTimeout(waiting);
      saveTimers.current.delete(key);
      // A new tab gets its place in the project once, before the send, so a
      // refused send tried again does not leave a copy each time.
      if (storedIds.current.get(key) === undefined) await store(key);
      else await writes.current.get(key)?.catch(() => 0);
      const result = await repeaterSend(projectId, { ...tab, id: storedIds.current.get(key) ?? 0 });
      if (!mounted.current) return;
      setTabs((list) => list?.map((t) => (t.id === key ? { ...t, last_exchange: result.exchange_id } : t)) ?? null);
      const steps: Step[] = [
        {
          exchangeId: result.exchange_id,
          method: null,
          url: null,
          request: null,
          response: result.response,
          error: result.error,
          ms: result.duration_ms,
        },
        ...result.hops.map(hopStep),
      ];
      setShown((s) => ({
        ...s,
        [key]: {
          kind: "result",
          result,
          steps,
          selected: steps.length - 1,
          redirect: result.redirect,
          note: result.follow_note,
        },
      }));
    } catch (err: unknown) {
      if (mounted.current) {
        setShown((s) => ({ ...s, [key]: { kind: "error", message: formatError(err) } }));
      }
    } finally {
      sendingNow.current = false;
      if (mounted.current) setSending(null);
    }
  };

  const follow = async (tabId: number, redirect: RepeaterRedirect) => {
    setFollowing(tabId);
    try {
      const followed = await repeaterFollow(projectId, redirect.from_exchange);
      if (!mounted.current) return;
      setShown((s) => {
        const was = s[tabId];
        if (was?.kind !== "result") return s;
        const steps = [...was.steps, hopStep(followed.hop)];
        return {
          ...s,
          [tabId]: {
            ...was,
            steps,
            selected: steps.length - 1,
            redirect: followed.redirect,
            note: followed.follow_note,
          },
        };
      });
    } catch (err: unknown) {
      if (!mounted.current) return;
      setShown((s) => {
        const was = s[tabId];
        return was?.kind === "result" ? { ...s, [tabId]: { ...was, note: formatError(err) } } : s;
      });
    } finally {
      if (mounted.current) setFollowing(null);
    }
  };

  if (tabs === null) {
    return (
      <div className="ws">
        <div className="ws-toolbar">
          <h1>Repeater</h1>
        </div>
        {error !== null ? (
          <div className="notice notice-error ws-alert" role="alert">
            {error}
          </div>
        ) : (
          <p className="muted panel-pad">Loading tabs…</p>
        )}
      </div>
    );
  }

  const current = tab === null ? undefined : shown[tab.id];
  const response = (() => {
    if (current === undefined) {
      return <p className="muted panel-pad">Send the request to see the response.</p>;
    }
    if (current.kind === "error") {
      return (
        <div className="notice notice-error ws-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{current.message}</span>
        </div>
      );
    }
    if (current.kind === "stored") {
      return (
        <>
          <p className="muted panel-pad">
            Last response, from history{current.ms !== null ? ` (${current.ms} ms)` : ""}.
          </p>
          <HttpView raw={current.text} label="Last response" />
        </>
      );
    }
    const { result, steps, selected, redirect, note } = current;
    const step = steps[selected] ?? steps[0];
    const first = selected === 0;
    const tabId = tab?.id ?? 0;
    const chain =
      steps.length > 1 ? (
        <div className="tabs panel-pad" role="group" aria-label="Redirects followed">
          {steps.map((s, i) => (
            <button
              key={s.exchangeId}
              type="button"
              className="tab"
              aria-pressed={i === selected}
              onClick={() =>
                setShown((all) => ({ ...all, [tabId]: { ...current, selected: i } }))
              }
            >
              {i === 0 ? "Sent" : `Redirect ${i}`}: {s.response?.status ?? "no response"}
            </button>
          ))}
        </div>
      ) : null;
    const offer =
      redirect !== null && selected === steps.length - 1 ? (
        <div className="panel-pad">
          <p className="muted">
            It redirects to <code>{visibleText(redirect.url)}</code> with {redirect.method}
            {redirect.in_scope ? "." : ", which the scope does not allow, so it is not sent."}
          </p>
          <button
            type="button"
            className="btn btn-sm"
            disabled={following !== null || !redirect.in_scope}
            onClick={() => void follow(tabId, redirect)}
          >
            {following === tabId ? "Following…" : "Follow redirect"}
          </button>
        </div>
      ) : null;
    const noteLine = note !== null ? <p className="muted panel-pad">{note}</p> : null;
    const sentRequest =
      step?.request != null ? (
        <details className="panel-pad">
          <summary>
            Request sent: {step.method} {step.url}
          </summary>
          <HttpView raw={step.request.replace(/\r\n/g, "\n")} label="Request sent" />
        </details>
      ) : null;
    if (step === undefined || step.response === null) {
      return (
        <>
          {chain}
          {sentRequest}
          <div className="notice notice-error ws-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>{step?.error ?? "No response was received."}</span>
          </div>
          {first && unsetNotice(result.variables_unset)}
          {noteLine}
        </>
      );
    }
    const r = step.response;
    return (
      <>
        {chain}
        {sentRequest}
        {step.error !== null && (
          <div className="notice notice-error ws-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>This is not the whole response: {step.error}</span>
          </div>
        )}
        <p className="muted panel-pad" role="status">
          {r.http_version} {r.status} · {step.ms} ms · body {formatBytes(r.body_size)}
          {r.body_truncated ? " (only the start was kept)" : ""}
          {first && result.variables_used.length > 0 ? ` · variables: ${result.variables_used.join(", ")}` : ""}
        </p>
        {first && unsetNotice(result.variables_unset)}
        {offer}
        {noteLine}
        <HttpView raw={r.text.replace(/\r\n/g, "\n")} label="Response" />
      </>
    );
  })();

  return (
    <div className="ws">
      <div className="ws-toolbar">
        <h1>Repeater</h1>
        <div className="tabs repeater-tabs" role="group" aria-label="Repeater tabs">
          {tabs.map((t) => (
            <span key={t.id} className="repeater-tab">
              <button
                type="button"
                className="tab"
                aria-pressed={t.id === active}
                onClick={() => setActive(t.id)}
              >
                {visibleText(t.title) || "Untitled"}
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label={`Close ${visibleText(t.title) || "tab"}`}
                onClick={() => setClosing(t.id)}
              >
                <Icon name="close" size={12} />
              </button>
            </span>
          ))}
        </div>
        <button type="button" className="btn btn-sm" onClick={newTab}>
          <Icon name="plus" size={13} /> New tab
        </button>
        <span className="grow" />
        <label className="toolbar-field">
          Environment
          <select
            className="select-input"
            value={envs.active === null ? "" : String(envs.active)}
            onChange={(e) => chooseEnvironment(e.target.value)}
          >
            <option value="">None</option>
            {envs.environments.map((env) => (
              <option key={env.id} value={String(env.id)}>
                {visibleName(env.name)}
              </option>
            ))}
          </select>
        </label>
        <label className="toolbar-field">
          Follow redirects
          <select
            className="select-input"
            value={redirects?.follow ?? "never"}
            disabled={redirects === null}
            onChange={(e) =>
              redirects !== null && changeRedirects({ ...redirects, follow: e.target.value as RedirectFollow })
            }
          >
            {(Object.keys(FOLLOW_LABELS) as RedirectFollow[]).map((f) => (
              <option key={f} value={f}>
                {FOLLOW_LABELS[f]}
              </option>
            ))}
          </select>
        </label>
        <label className="checkbox-label" title="Cookies a redirect sets go with the next request it leads to.">
          <input
            type="checkbox"
            checked={redirects?.cookies ?? false}
            disabled={redirects === null}
            onChange={(e) => redirects !== null && changeRedirects({ ...redirects, cookies: e.target.checked })}
          />
          Send cookies redirects set
        </label>
        <button
          type="button"
          className="btn btn-sm"
          aria-expanded={showEnvs}
          aria-controls="repeater-environments"
          onClick={() => setShowEnvs((v) => !v)}
        >
          Variables
        </button>
        <button
          type="button"
          className="btn btn-sm"
          aria-expanded={showImport}
          aria-controls="repeater-import"
          onClick={() => setShowImport((v) => !v)}
        >
          Import API
        </button>
      </div>
      {showImport && (
        <div id="repeater-import">
          <ImportPanel
            projectId={projectId}
            nextPosition={tabs.reduce((m, t) => Math.max(m, t.position + 1), 0)}
            onOpened={openImported}
            onEnvironments={setEnvs}
            onClose={() => setShowImport(false)}
          />
        </div>
      )}
      {showEnvs && (
        <div id="repeater-environments">
          <EnvironmentsPanel
            projectId={projectId}
            environments={envs}
            onChanged={setEnvs}
            onClose={() => setShowEnvs(false)}
          />
        </div>
      )}
      {closing !== null && (
        <div className="confirm-box ws-alert" role="group" aria-label="Close tab">
          <p>Close this tab? Its request is removed from the project; history keeps what was sent.</p>
          <div className="inline-confirm">
            <button type="button" className="btn btn-danger" onClick={() => void closeTab(closing)}>
              Close tab
            </button>
            <button type="button" className="btn" onClick={() => setClosing(null)}>
              Keep it
            </button>
          </div>
        </div>
      )}
      {error !== null && (
        <div className="notice notice-error ws-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {tab === null ? (
        <div className="ws-intro">
          <EmptyState
            icon="repeater"
            title="No requests yet"
            level={2}
            actions={
              <button type="button" className="btn btn-primary" onClick={newTab}>
                New tab
              </button>
            }
          >
            Write a request here, pick one in History and choose Send to Repeater, or use Import API to open the
            requests of an OpenAPI or Postman description.
          </EmptyState>
        </div>
      ) : (
        <div className="ws-body">
          <div className="target-row">
            <label>
              Title
              <input className="text-input" value={tab.title} onChange={(e) => update({ title: e.target.value })} />
            </label>
            <label>
              Scheme
              <select
                className="select-input"
                value={tab.scheme}
                onChange={(e) => {
                  const scheme = e.target.value as Scheme;
                  const port = tab.port === defaultPort(tab.scheme) ? defaultPort(scheme) : tab.port;
                  // The field shows the port in use, not what was typed for the other scheme.
                  setPortText((all) => Object.fromEntries(Object.entries(all).filter(([k]) => k !== String(tab.id))));
                  setTarget(scheme, tab.host, port, scheme === "http" ? "http1" : tab.version);
                }}
              >
                <option value="https">https</option>
                <option value="http">http</option>
              </select>
            </label>
            <label className="grow">
              Host
              <input
                className="text-input mono"
                value={tab.host}
                spellCheck={false}
                onChange={(e) => setTarget(tab.scheme, e.target.value, tab.port, tab.version)}
              />
            </label>
            <label>
              Port
              <input
                className="text-input port-input"
                inputMode="numeric"
                value={portText[tab.id] ?? String(tab.port)}
                aria-invalid={portProblem}
                aria-describedby={portProblem ? "repeater-port-problem" : undefined}
                onChange={(e) => {
                  const text = e.target.value;
                  setPortText((p) => ({ ...p, [tab.id]: text }));
                  const port = parsePort(text);
                  if (port !== null) setTarget(tab.scheme, tab.host, port, tab.version);
                }}
              />
            </label>
            <label>
              Protocol
              <select
                className="select-input"
                value={tab.version}
                onChange={(e) => {
                  const version = e.target.value as RepeaterVersion;
                  const untouched = tab.request === template(tab.version, authority(tab.host.trim(), tab.port, tab.scheme));
                  update({
                    version,
                    request: untouched ? template(version, authority(tab.host.trim(), tab.port, tab.scheme)) : tab.request,
                  });
                }}
              >
                <option value="http1">HTTP/1.1</option>
                <option value="http2" disabled={tab.scheme === "http"}>
                  HTTP/2 (HTTPS only)
                </option>
              </select>
            </label>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={tab.update_length}
                onChange={(e) => update({ update_length: e.target.checked })}
              />
              Update Content-Length
            </label>
            <button
              type="button"
              className="btn btn-primary"
              disabled={sending !== null || portProblem}
              onClick={() => void send()}
            >
              <Icon name="send" size={13} /> {sending === tab.id ? "Sending…" : "Send"}
            </button>
          </div>
          {portProblem && (
            <p className="field-hint ws-alert" id="repeater-port-problem">
              The port must be a number from 1 to 65535.
            </p>
          )}
          {!canSave(tab) && (
            <p className="field-hint ws-alert">
              This tab is kept until Aegis closes. It is saved in the project once it has a host.
            </p>
          )}
          <SplitPane
            direction="auto"
            rowFrom={SIDE_BY_SIDE.editorPair}
            id="repeater.request"
            initial={50}
            label="Resize the request editor"
            a={
              <div className="panel">
                <div className="panel-head">Request</div>
                <div className="panel-body panel-pad msg-editor-host">
                  <HiddenValues projectId={projectId} tab={tab} />
                  <MessageEditor
                    fill
                    id="repeater-request"
                    label="Request text"
                    value={tab.request}
                    onChange={(text) =>
                      update({
                        request: restoreLineEndings(text, originals.current.get(tab.id) ?? ""),
                      })
                    }
                    onRun={() => void send()}
                  />
                </div>
              </div>
            }
            b={
              <div className="panel">
                <div className="panel-head">Response</div>
                <div className="panel-body">{response}</div>
              </div>
            }
          />
        </div>
      )}
    </div>
  );
}
