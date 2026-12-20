// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import { oobInteractions, oobPayloadNew, oobPoll, oobSettings, oobSettingsSet } from "../api";
import type { OobInteractionView } from "../bindings/OobInteractionView";
import type { OobPayloadView } from "../bindings/OobPayloadView";
import type { OobProtocol } from "../bindings/OobProtocol";
import type { OobSettingsView } from "../bindings/OobSettingsView";
import type { ProjectId } from "../bindings/ProjectId";
import { formatTime } from "./text";
import "./workbench.css";

/** How often the open screen asks the server for new callbacks. */
const POLL_MS = 10_000;
/** Callbacks shown. */
const SHOWN = 200;

const PROTOCOL_WORDS: Record<OobProtocol, string> = { dns: "DNS", http: "HTTP", https: "HTTPS" };

/** What a callback is about, in one line. */
export function callbackSummary(c: OobInteractionView): string {
  if (c.payload !== null) return c.payload.note ?? c.payload.host;
  return c.token === null ? "No token" : `Token ${c.token} (not from this project)`;
}

/**
 * Collaborator: the out-of-band client (ADR-0038). The operator points the
 * project at their own aegis-oob server, hands out payload hosts to plant,
 * and sees the DNS and HTTP callbacks those hosts receive. The poll secret
 * goes to the OS keyring; the screen polls only while it is open.
 */
export function CollaboratorView(props: { projectId: ProjectId }) {
  const { projectId } = props;
  const [settings, setSettings] = useState<OobSettingsView | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [pollUrl, setPollUrl] = useState("");
  const [domain, setDomain] = useState("");
  const [secret, setSecret] = useState("");
  const [saving, setSaving] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [payloads, setPayloads] = useState<OobPayloadView[]>([]);
  const [callbacks, setCallbacks] = useState<OobInteractionView[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [polling, setPolling] = useState(false);
  const [lastPoll, setLastPoll] = useState<{ at: number; added: number } | null>(null);
  const [pollProblem, setPollProblem] = useState<string | null>(null);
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

  useEffect(() => {
    oobSettings(projectId).then(
      (s) => {
        if (mounted.current) apply(s);
      },
      (err: unknown) => {
        if (mounted.current) setProblem(formatError(err));
      },
    );
    oobInteractions(projectId, null, SHOWN).then(
      (list) => {
        if (mounted.current) setCallbacks(list);
      },
      () => undefined,
    );
  }, [projectId]);

  const poll = useCallback(() => {
    setPolling(true);
    return oobPoll(projectId).then(
      (report) => {
        if (!mounted.current) return;
        setCallbacks((list) => [...report.added, ...list].slice(0, SHOWN));
        setLastPoll({ at: Date.now(), added: report.added.length });
        setPollProblem(null);
        setPolling(false);
      },
      (err: unknown) => {
        if (!mounted.current) return;
        setPollProblem(formatError(err));
        setPolling(false);
      },
    );
  }, [projectId]);

  // While this screen is open and the client is on, ask now and then.
  const on = settings?.enabled === true;
  useEffect(() => {
    if (!on) return;
    const timer = window.setInterval(() => void poll(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [on, poll]);

  const save = (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setProblem(null);
    setSaved(null);
    oobSettingsSet(projectId, {
      enabled,
      poll_url: pollUrl,
      payload_domain: domain,
      secret: secret === "" ? null : secret,
    }).then(
      (s) => {
        if (!mounted.current) return;
        apply(s);
        setSaved(s.enabled ? "Saved. The client is on." : "Saved. The client is off.");
        setSaving(false);
      },
      (err: unknown) => {
        if (!mounted.current) return;
        setProblem(formatError(err));
        setSaving(false);
      },
    );
  };

  const newPayload = () => {
    setProblem(null);
    oobPayloadNew(projectId, note.trim() === "" ? null : note.trim()).then(
      (p) => {
        if (!mounted.current) return;
        setPayloads((list) => [p, ...list].slice(0, 20));
        setNote("");
      },
      (err: unknown) => {
        if (mounted.current) setProblem(formatError(err));
      },
    );
  };

  const copy = (text: string) => {
    void navigator.clipboard?.writeText(text).catch(() => undefined);
  };

  const shown = callbacks.find((c) => c.id === selected) ?? null;

  return (
    <div className="collab-view">
      <header className="view-header">
        <h1>Collaborator</h1>
        <p className="view-sub">
          Finds blind issues: plant a payload host where the target may look it up, and see the
          DNS and HTTP callbacks it receives. Callbacks arrive at your own aegis-oob server; Aegis
          only reads its log.
        </p>
      </header>

      <section className="collab-section" aria-labelledby="collab-server">
        <h2 id="collab-server">Callback server</h2>
        <form className="collab-form" onSubmit={save} noValidate>
          <label className="checkbox-label">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            Use a callback server for this project
          </label>
          <label className="form-field">
            <span className="form-label">Poll address of your aegis-oob server</span>
            <input
              className="text-input mono"
              spellCheck={false}
              value={pollUrl}
              onChange={(e) => setPollUrl(e.target.value)}
            />
          </label>
          <label className="form-field">
            <span className="form-label">Payload domain (the server's own domain)</span>
            <input
              className="text-input mono"
              spellCheck={false}
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
            />
          </label>
          <label className="form-field">
            <span className="form-label">
              Poll secret{settings?.secret_set === true ? " (kept in the keyring; type to replace)" : ""}
            </span>
            <input
              className="text-input mono"
              type="password"
              autoComplete="off"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
            />
          </label>
          <div className="collab-actions">
            <button type="submit" className="btn btn-primary" disabled={saving || settings === null}>
              {saving ? "Saving…" : "Save"}
            </button>
            {saved !== null && (
              <span className="muted" role="status">
                {saved}
              </span>
            )}
          </div>
          <p className="view-sub">
            The poll address and the payload domain must not be in this project's scope, so the
            secret never goes to a target and a payload is never one.
          </p>
        </form>
        {problem !== null && (
          <div className="notice notice-error" role="alert">
            {problem}
          </div>
        )}
      </section>

      <section className="collab-section" aria-labelledby="collab-payloads">
        <h2 id="collab-payloads">Payloads</h2>
        <div className="collab-actions">
          <label className="form-field grow">
            <span className="form-label">What it is for (kept with the payload)</span>
            <input className="text-input" value={note} onChange={(e) => setNote(e.target.value)} />
          </label>
          <button type="button" className="btn" disabled={!on} onClick={newPayload}>
            New payload
          </button>
        </div>
        {!on && <p className="muted">Turn the client on to hand out payloads.</p>}
        {payloads.length > 0 && (
          <ul className="collab-payloads">
            {payloads.map((p) => (
              <li key={p.id}>
                <span className="mono">{p.host}</span>
                {p.note !== null && <span className="muted"> {p.note}</span>}{" "}
                <button
                  type="button"
                  className="btn btn-sm"
                  aria-label={`Copy ${p.host}`}
                  onClick={() => copy(p.host)}
                >
                  Copy
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="collab-section" aria-labelledby="collab-callbacks">
        <h2 id="collab-callbacks">Callbacks</h2>
        <div className="collab-actions">
          <button type="button" className="btn" disabled={!on || polling} onClick={() => void poll()}>
            {polling ? "Polling…" : "Poll now"}
          </button>
          <span className="muted" role="status">
            {lastPoll === null
              ? on
                ? "Polls every 10 seconds while this screen is open."
                : "Off."
              : `Polled at ${formatTime(lastPoll.at).slice(11, 19)}: ${lastPoll.added} new.`}
          </span>
        </div>
        {pollProblem !== null && (
          <div className="notice notice-error" role="alert">
            {pollProblem}
          </div>
        )}
        {callbacks.length === 0 ? (
          <p className="muted">No callbacks yet.</p>
        ) : (
          <div className="table-wrap collab-table">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Type</th>
                  <th scope="col">From</th>
                  <th scope="col">Payload</th>
                </tr>
              </thead>
              <tbody>
                {callbacks.map((c) => (
                  <tr key={c.id} aria-selected={c.id === selected} className={c.id === selected ? "selected" : undefined}>
                    <td className="mono">{formatTime(c.at).slice(0, 19)}</td>
                    <td>{PROTOCOL_WORDS[c.protocol]}</td>
                    <td className="mono">{c.source}</td>
                    <td>
                      <button
                        type="button"
                        className="btn-ghost socket-pick"
                        aria-label={`Show callback ${c.id}`}
                        onClick={() => setSelected(c.id)}
                      >
                        {callbackSummary(c)}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {shown !== null && (
          <section className="socket-detail" aria-label="Selected callback">
            <p className="muted">
              {PROTOCOL_WORDS[shown.protocol]} from {shown.source}
              {shown.payload !== null && ` for ${shown.payload.host}`}
            </p>
            <pre className="code-block">
              <code>{shown.detail}</code>
            </pre>
          </section>
        )}
      </section>
    </div>
  );
}
