// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import { oobClear, oobInteractions, oobPayloadNew, oobSettings, oobSettingsSet } from "../api";
import type { OobInteractionView } from "../bindings/OobInteractionView";
import type { OobPayloadView } from "../bindings/OobPayloadView";
import type { OobProtocol } from "../bindings/OobProtocol";
import type { OobSettingsView } from "../bindings/OobSettingsView";
import type { ProjectId } from "../bindings/ProjectId";
import { DataTable, type Column } from "../ui/DataTable";
import { EmptyState } from "../ui/primitives";
import { copyToClipboard } from "../ui/clipboard";
import { notify } from "../ui/toast";
import { useFocusNext } from "../ui/useFocusNext";
import type { CollaboratorPoller } from "./collaboratorPoller";
import { formatTime, visibleText, visibleName } from "./text";
import "./workbench.css";

/** How often the open screen asks the server for new callbacks. */
/** Callbacks shown. */
const SHOWN = 200;

const PROTOCOL_WORDS: Record<OobProtocol, string> = { dns: "DNS", http: "HTTP", https: "HTTPS" };

/** What a callback is about, in one line. */
export function callbackSummary(c: OobInteractionView): string {
  if (c.payload !== null) return c.payload.note === null ? visibleText(c.payload.host) : visibleName(c.payload.note);
  return c.token === null ? "No token" : `Token ${visibleText(c.token)}`;
}

/** The engine's limits on a poll secret (aegis-core `checked_secret`). */
export const MIN_SECRET = 32;
export const MAX_SECRET = 512;

/**
 * The poll address as the engine keeps it, or why it would be refused. The
 * same forms and rules as aegis-core `checked_poll_url` and aegis-oob
 * `--poll-addr`: host:port (as aegis-oob prints it), [::1]:port, or an
 * http:// or https:// URL; written as an IP it must be on this machine. Whether
 * the scope covers it is checked by the engine when it is saved.
 */
export function checkPollAddress(raw: string): { url: string } | { problem: string } {
  const text = raw.trim();
  const lower = text.toLowerCase();
  let scheme = "";
  let rest = text;
  if (lower.startsWith("http://")) {
    scheme = "http";
    rest = text.slice(7);
  } else if (lower.startsWith("https://")) {
    scheme = "https";
    rest = text.slice(8);
  } else if (text.includes("://")) {
    return { problem: "Use http:// or https://, or just host:port such as 127.0.0.1:8666." };
  }
  rest = rest.replace(/\/+$/, "");
  if (rest === "" || /[?#@ \\]/.test(rest)) {
    return { problem: "Give a plain address such as 127.0.0.1:8666, with no user name, query or spaces." };
  }
  const authority = rest.split("/")[0] ?? "";
  let host: string;
  let port: string | null;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close < 0) return { problem: "Close the IPv6 address with ], such as [::1]:8666." };
    host = authority.slice(1, close);
    const after = authority.slice(close + 1);
    port = after.startsWith(":") ? after.slice(1) : after === "" ? null : "bad";
  } else {
    const colons = authority.split(":").length - 1;
    if (colons > 1) return { problem: "Write an IPv6 address in brackets with its port, such as [::1]:8666." };
    const colon = authority.indexOf(":");
    host = colon < 0 ? authority : authority.slice(0, colon);
    port = colon < 0 ? null : authority.slice(colon + 1);
  }
  if (scheme === "") {
    if (rest.includes("/")) {
      return { problem: "Give a plain address such as 127.0.0.1:8666, with no user name, query or spaces." };
    }
    if (port === null) return { problem: "Add the poll port that aegis-oob prints when it starts, such as 127.0.0.1:8666." };
    scheme = "http";
  }
  if (port !== null && !(/^\d{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535)) {
    return { problem: "The poll port is a number from 1 to 65535." };
  }
  if (host === "") return { problem: "Give a plain address such as 127.0.0.1:8666, with no user name, query or spaces." };
  if (isIpLiteral(host) && !isLoopback(host)) {
    return {
      problem:
        "The poll address must be on this machine (127.0.0.1, ::1 or localhost). Reach a remote aegis-oob through an SSH tunnel to its loopback poll port.",
    };
  }
  return { url: `${scheme}://${rest}` };
}

function isIpLiteral(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

function isLoopback(host: string): boolean {
  const h = host.toLowerCase();
  if (/^127(\.\d{1,3}){3}$/.test(h)) return true;
  if (h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
  const mapped = /^::ffff:(\d{1,3}(\.\d{1,3}){3})$/.exec(h);
  return mapped !== null && (mapped[1] ?? "").startsWith("127.");
}

/** Why a typed poll secret would be refused, or null when it fits. */
export function secretProblem(secret: string): string | null {
  if (!/^[\x21-\x7e]*$/.test(secret)) return "Use visible ASCII characters only, with no spaces.";
  if (secret.length < MIN_SECRET)
    return `${secret.length} of at least ${MIN_SECRET} characters.`;
  if (secret.length > MAX_SECRET) return `At most ${MAX_SECRET} characters.`;
  return null;
}

const COLUMNS: Column<OobInteractionView>[] = [
  { key: "at", header: "Time", width: "11rem", mono: true, render: (c) => formatTime(c.at).slice(0, 19) },
  { key: "type", header: "Type", width: "5rem", render: (c) => PROTOCOL_WORDS[c.protocol] },
  { key: "from", header: "From", width: "12rem", mono: true, clip: true, render: (c) => visibleText(c.source) },
  { key: "payload", header: "Payload", clip: true, render: callbackSummary },
];


/**
 * Collaborator: the out-of-band client (ADR-0038). The operator points the
 * project at their own aegis-oob server, hands out payload hosts to plant,
 * and sees the DNS and HTTP callbacks those hosts receive. The poll secret
 * goes to the OS keyring. The project's poller asks the server while the
 * project is open and the client is on (ADR-0038 rule 5); this screen shows
 * what it brings and tells it when the settings change.
 */
export function CollaboratorView(props: { projectId: ProjectId; poller: CollaboratorPoller }) {
  const { projectId, poller } = props;
  const { polling, lastGood: lastPoll, problem: pollProblem } = poller.state;
  const [settings, setSettings] = useState<OobSettingsView | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [pollUrl, setPollUrl] = useState("");
  const [domain, setDomain] = useState("");
  const [secret, setSecret] = useState("");
  const [secretTouched, setSecretTouched] = useState(false);
  const [pollTouched, setPollTouched] = useState(false);
  const pollRef = useRef<HTMLInputElement>(null);
  const secretRef = useRef<HTMLInputElement>(null);
  const [saving, setSaving] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [payloads, setPayloads] = useState<OobPayloadView[]>([]);
  const [callbacks, setCallbacks] = useState<OobInteractionView[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [clearProblem, setClearProblem] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [loadProblem, setLoadProblem] = useState<string | null>(null);
  const [settingsProblem, setSettingsProblem] = useState<string | null>(null);
  const [payloadProblem, setPayloadProblem] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  // The confirmation takes focus when it opens and gives it back when it closes.
  const { root: callbacksRef, focusNext } = useFocusNext<HTMLElement>();
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const apply = (s: OobSettingsView) => {
    setSettings(s);
    setEnabled(s.enabled);
    setPollUrl(s.poll_url);
    setDomain(s.payload_domain);
    setSecret("");
  };

  const loadSettings = useCallback(() => {
    oobSettings(projectId).then(
      (s) => {
        if (!mounted.current) return;
        apply(s);
        setSettingsProblem(null);
      },
      (err: unknown) => {
        if (mounted.current) setSettingsProblem(formatError(err));
      },
    );
  }, [projectId]);

  const loadCallbacks = useCallback(() => {
    oobInteractions(projectId, null, SHOWN).then(
      (list) => {
        if (!mounted.current) return;
        setCallbacks(list);
        setLoadProblem(null);
      },
      (err: unknown) => {
        if (mounted.current) setLoadProblem(`Kept callbacks could not be loaded: ${formatError(err)}`);
      },
    );
  }, [projectId]);

  useEffect(() => {
    loadSettings();
    loadCallbacks();
  }, [loadSettings, loadCallbacks]);

  // What each poll brought, added to the list once. The poller counts its
  // polls; a count this screen has not shown yet means a new report.
  const [shownSeq, setShownSeq] = useState(poller.state.seq);
  if (poller.state.seq !== shownSeq) {
    setShownSeq(poller.state.seq);
    const report = poller.state.report;
    if (report !== null) {
      if (report.added.length > 0) {
        setCallbacks((list) => {
          const fresh = report.added.filter((c) => !list.some((o) => o.id === c.id));
          return [...fresh, ...list].slice(0, SHOWN);
        });
      }
      if (report.warnings.length > 0) setWarnings((old) => [...report.warnings, ...old].slice(0, 5));
    }
  }

  const on = settings?.enabled === true;

  const store = (on: boolean, newSecret: string | null, done: (s: OobSettingsView) => string) => {
    setSaving(true);
    setProblem(null);
    setSaved(null);
    oobSettingsSet(projectId, {
      enabled: on,
      poll_url: pollUrl,
      payload_domain: domain,
      secret: newSecret,
    }).then(
      (s) => {
        if (!mounted.current) return;
        apply(s);
        setSaved(done(s));
        setSaving(false);
        poller.settingsChanged();
      },
      (err: unknown) => {
        if (!mounted.current) return;
        setProblem(formatError(err));
        setSaving(false);
      },
    );
  };

  const save = (e: FormEvent) => {
    e.preventDefault();
    if (pollIssue !== null) {
      setPollTouched(true);
      pollRef.current?.focus();
      return;
    }
    if (secret !== "" && secretProblem(secret) !== null) {
      setSecretTouched(true);
      secretRef.current?.focus();
      return;
    }
    store(enabled, secret === "" ? null : secret, (s) =>
      s.enabled ? "Saved. The client is on." : "Saved. The client is off.",
    );
  };

  // An empty secret asks the engine to remove the kept one; the client is
  // turned off with it, since it cannot poll without one.
  const forget = () => {
    setEnabled(false);
    store(false, "", () => "The secret was removed from the keyring. The client is off.");
  };

  const newPayload = (e: FormEvent) => {
    e.preventDefault();
    if (!on) return;
    setPayloadProblem(null);
    oobPayloadNew(projectId, note.trim() === "" ? null : note.trim()).then(
      (p) => {
        if (!mounted.current) return;
        setPayloads((list) => [p, ...list].slice(0, 20));
        setNote("");
      },
      (err: unknown) => {
        if (mounted.current) setPayloadProblem(`No payload was made: ${formatError(err)}`);
      },
    );
  };

  // Removes the kept callbacks so collecting goes on when the project is
  // full; payloads and findings stay.
  const clear = () => {
    setClearing(true);
    setClearProblem(null);
    oobClear(projectId).then(
      (removed) => {
        if (!mounted.current) return;
        setCallbacks([]);
        setSelected(null);
        setWarnings([]);
        setConfirmClear(false);
        setClearing(false);
        focusNext("[data-collab-poll]", "#collab-callbacks");
        notify("ok", `Cleared ${removed} callback${removed === 1 ? "" : "s"}.`);
      },
      (err: unknown) => {
        if (!mounted.current) return;
        setClearProblem(`Callbacks were not cleared: ${formatError(err)}`);
        setConfirmClear(false);
        setClearing(false);
        focusNext("[data-collab-clear]");
      },
    );
  };

  const askClear = () => {
    focusNext("[data-collab-confirm]");
    setConfirmClear(true);
  };

  const keepCallbacks = () => {
    focusNext("[data-collab-clear]");
    setConfirmClear(false);
  };

  const shown = callbacks.find((c) => c.id === selected) ?? null;
  const secretIssue = secret === "" ? null : secretProblem(secret);
  const pollChecked = pollUrl.trim() === "" ? null : checkPollAddress(pollUrl);
  const pollIssue = pollChecked !== null && "problem" in pollChecked ? pollChecked.problem : null;
  const showPollIssue = pollTouched && pollIssue !== null;
  // Said once the operator leaves the field or tries to save, not on the first key.
  const showSecretProblem = secretTouched && secretIssue !== null;

  return (
    <div className="view-container view-container-wide collab-view">
      <header className="view-header">
        <div>
          <h1>Collaborator</h1>
          <p className="view-sub">
            Finds blind issues. Plant a payload host where the target may look it up, and see the
            DNS and HTTP callbacks it receives. Callbacks arrive at your own aegis-oob server; Aegis
            only reads its log.
          </p>
        </div>
        <span className={on ? "collab-state is-on" : "collab-state"} role="status">
          <span className="engagement-dot" aria-hidden="true" />
          {settings !== null
            ? on
              ? "Client on"
              : "Client off"
            : settingsProblem !== null
              ? "Settings not read"
              : "Reading settings…"}
        </span>
      </header>

      <div className="collab-grid">
        <div className="collab-side">
          <section className="engagement-card collab-card" aria-labelledby="collab-server">
            <h2 id="collab-server">Callback server</h2>
            {settingsProblem !== null && (
              <div className="notice notice-error" role="alert">
                <span>The settings could not be read, so nothing can be saved yet: {settingsProblem}</span>{" "}
                <button type="button" className="btn btn-sm" onClick={loadSettings}>
                  Try again
                </button>
              </div>
            )}
            <form className="collab-form" onSubmit={save} noValidate>
              <label className="checkbox-label">
                <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
                Use a callback server for this project
              </label>
              <div className="form-field">
                <label className="form-label" htmlFor="collab-poll">
                  Poll address of your aegis-oob server
                </label>
                <input
                  id="collab-poll"
                  ref={pollRef}
                  className="text-input mono"
                  spellCheck={false}
                  value={pollUrl}
                  aria-invalid={showPollIssue}
                  aria-describedby={showPollIssue ? "collab-poll-problem collab-poll-hint" : "collab-poll-hint"}
                  onChange={(e) => setPollUrl(e.target.value)}
                  onBlur={() => setPollTouched(pollUrl.trim() !== "")}
                />
                {showPollIssue && (
                  <span id="collab-poll-problem" className="field-error">
                    {pollIssue}
                  </span>
                )}
                <span id="collab-poll-hint" className="field-hint">
                  As aegis-oob prints it when it starts (host:port), or an http:// or https:// address.
                </span>
              </div>
              <label className="form-field">
                <span className="form-label">Payload domain (the server's own domain)</span>
                <input
                  className="text-input mono"
                  spellCheck={false}
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                />
              </label>
              <div className="form-field">
                <label className="form-label" htmlFor="collab-secret">
                  Poll secret
                </label>
                <input
                  id="collab-secret"
                  ref={secretRef}
                  className="text-input mono"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  value={secret}
                  aria-invalid={showSecretProblem}
                  aria-describedby={showSecretProblem ? "collab-secret-problem collab-secret-hint" : "collab-secret-hint"}
                  onChange={(e) => setSecret(e.target.value)}
                  onBlur={() => setSecretTouched(secret !== "")}
                />
                {showSecretProblem && (
                  <span id="collab-secret-problem" className="field-error">
                    {secretIssue}
                  </span>
                )}
                <span id="collab-secret-hint" className="field-hint">
                  {MIN_SECRET} to {MAX_SECRET} visible characters, no spaces. aegis-oob prints one when
                  started without --secret.
                  {settings?.secret_set === true
                    ? " One is kept in the keyring; leave this blank to keep it, or type a new one to replace it."
                    : ""}
                </span>
              </div>
              <p className="field-hint">
                The poll address must be on this machine (127.0.0.1, ::1 or localhost): reach a remote
                server through an SSH tunnel to its poll port. Its port must not be one this
                project's scope covers on this machine (every loopback address and localhost count
                as one host), so the poll never goes to a target; another port is fine. The address
                is checked when you save. The payload domain must not be in scope, so a payload is
                never a target.
              </p>
              {settings?.secret_problem != null && (
                <div className="notice notice-error" role="alert">
                  The keyring could not be read: {visibleText(settings.secret_problem)}
                </div>
              )}
              <div className="collab-actions">
                <button type="submit" className="btn btn-primary" disabled={saving || settings === null}>
                  {saving ? "Saving…" : "Save"}
                </button>
                {settings?.secret_set === true && (
                  <button type="button" className="btn" disabled={saving} onClick={forget}>
                    Forget secret
                  </button>
                )}
                {saved !== null && (
                  <span className="muted" role="status">
                    {saved}
                  </span>
                )}
              </div>
            </form>
            {problem !== null && (
              <div className="notice notice-error" role="alert">
                {problem}
              </div>
            )}
          </section>

          <section className="engagement-card collab-card" aria-labelledby="collab-payloads">
            <h2 id="collab-payloads">Payloads</h2>
            <form className="collab-actions" onSubmit={newPayload}>
              <label className="form-field grow">
                <span className="form-label">What it is for (kept with the payload)</span>
                <input className="text-input" value={note} onChange={(e) => setNote(e.target.value)} />
              </label>
              <button type="submit" className="btn" disabled={!on}>
                New payload
              </button>
            </form>
            {!on && <p className="muted">Turn the client on and save to hand out payloads.</p>}
            {payloadProblem !== null && (
              <div className="notice notice-error" role="alert">
                {payloadProblem}
              </div>
            )}
            {payloads.length > 0 && (
              <ul className="collab-payloads" aria-label="Payloads handed out">
                {payloads.map((p) => (
                  <li key={p.id}>
                    <div className="collab-payload-text">
                      <span className="mono">{visibleText(p.host)}</span>
                      {p.note !== null && <span className="muted">{visibleName(p.note)}</span>}
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      aria-label={`Copy ${visibleText(p.host)}`}
                      onClick={() => void copyToClipboard(p.host)}
                    >
                      Copy
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>

        <section
          ref={callbacksRef}
          className="engagement-card collab-card collab-callbacks"
          aria-labelledby="collab-callbacks"
        >
          <div className="collab-bar">
            <h2 id="collab-callbacks" tabIndex={-1}>
              Callbacks
            </h2>
            <span className="grow" />
            <span className="muted" role="status">
              {lastPoll === null
                ? on
                  ? "Polls every 10 seconds while the project is open."
                  : "Not polling: the client is off."
                : `${pollProblem !== null ? "Last good poll at" : "Polled at"} ${formatTime(lastPoll.at).slice(11, 19)}: ${lastPoll.added} new.${
                    lastPoll.ignored > 0
                      ? ` ${lastPoll.ignored} for other projects or unknown payloads were not kept.`
                      : ""
                  }`}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              data-collab-poll=""
              disabled={!on || polling}
              onClick={poller.pollNow}
            >
              {polling ? "Polling…" : "Poll now"}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              data-collab-clear=""
              aria-expanded={confirmClear}
              disabled={clearing || (callbacks.length === 0 && warnings.length === 0)}
              onClick={askClear}
            >
              Clear callbacks
            </button>
          </div>
          {confirmClear && (
            <div
              className="notice notice-caution collab-confirm"
              role="group"
              aria-label="Confirm clearing callbacks"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  keepCallbacks();
                }
              }}
            >
              <span className="grow">
                Remove every callback this project keeps? Payloads and Scanner findings stay.
              </span>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                data-collab-confirm=""
                disabled={clearing}
                onClick={clear}
              >
                {clearing ? "Clearing…" : "Clear them"}
              </button>
              <button type="button" className="btn btn-sm" disabled={clearing} onClick={keepCallbacks}>
                Keep them
              </button>
            </div>
          )}
          {pollProblem !== null && (
            <div className="notice notice-error" role="alert">
              {pollProblem}
              {poller.state.retryAt !== null &&
                ` Trying again at ${formatTime(poller.state.retryAt).slice(11, 19)}.`}
            </div>
          )}
          {clearProblem !== null && (
            <div className="notice notice-error" role="alert">
              {clearProblem}
            </div>
          )}
          {warnings.length > 0 && (
            <div className="notice notice-caution collab-warnings" role="alert">
              <ul aria-label="Warnings from the callback server">
                {warnings.map((w, i) => (
                  <li key={`${i}-${w}`}>{w}</li>
                ))}
              </ul>
              <button type="button" className="btn btn-sm" aria-label="Dismiss warnings" onClick={() => setWarnings([])}>
                Dismiss
              </button>
            </div>
          )}
          {loadProblem !== null && (
            <div className="notice notice-error" role="alert">
              <span>{loadProblem}</span>{" "}
              <button type="button" className="btn btn-sm" onClick={loadCallbacks}>
                Try again
              </button>
            </div>
          )}
          {callbacks.length === 0 && loadProblem !== null ? null : callbacks.length === 0 ? (
            <EmptyState
              icon="callback"
              aelo={on ? "curious" : undefined}
              title={on ? "No callbacks yet" : "The client is off"}
              level={3}
            >
              {on
                ? "Plant a payload host in a request. When the target looks it up or fetches it, the callback shows here."
                : "Point this project at your aegis-oob server, turn the client on and save."}
            </EmptyState>
          ) : (
            <div className="collab-body">
              <div className="collab-list">
                <DataTable
                  label="Callbacks received"
                  columns={COLUMNS}
                  rows={callbacks}
                  rowId={(c) => String(c.id)}
                  selectedId={selected === null ? null : String(selected)}
                  onSelect={(id) => setSelected(Number(id))}
                />
              </div>
              {shown === null ? (
                <p className="muted collab-hint">Select a callback to see what it carried.</p>
              ) : (
                <section className="socket-detail" aria-labelledby="collab-detail">
                  <h3 id="collab-detail" className="collab-detail-title">
                    {PROTOCOL_WORDS[shown.protocol]} from <span className="mono">{visibleText(shown.source)}</span>
                    {shown.payload !== null && (
                      <>
                        {" "}for <span className="mono">{visibleText(shown.payload.host)}</span>
                      </>
                    )}
                  </h3>
                  <pre className="code-block" tabIndex={0} aria-label="What the callback carried">
                    <code>{visibleText(shown.detail)}</code>
                  </pre>
                </section>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
