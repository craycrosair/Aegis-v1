// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useState, type FormEvent } from "react";
import { formatError } from "../App";
import { envSave, importParse, repeaterSave } from "../api";
import type { Environments } from "../bindings/Environments";
import type { ImportPreview } from "../bindings/ImportPreview";
import type { ImportedRequest } from "../bindings/ImportedRequest";
import type { ProjectId } from "../bindings/ProjectId";
import type { RepeaterTabView } from "../bindings/RepeaterTabView";
import { visibleText, visibleName } from "./text";

/** Largest description read, the same as the engine's limit. */
export const MAX_IMPORT_BYTES = 20 * 1024 * 1024;
/** Most tabs opened by one press, so a large API does not bury Repeater. */
export const MAX_OPEN_AT_ONCE = 100;
const MAX_TITLE_CHARS = 80;

/** What the scope says about one request, in words. */
export function scopeLabel(r: ImportedRequest): string {
  if (r.in_scope === null) return "Host from a variable";
  return r.in_scope ? "In scope" : "Out of scope";
}

/** The Repeater tab an imported request becomes. */
export function tabFor(r: ImportedRequest, position: number): RepeaterTabView {
  return {
    id: 0,
    position,
    title: [...`${r.method} ${r.name}`].slice(0, MAX_TITLE_CHARS).join(""),
    scheme: r.scheme,
    host: r.host,
    port: r.port,
    version: "http1",
    request: r.request,
    update_length: true,
    last_exchange: null,
  };
}

/**
 * Reads an OpenAPI 3, Swagger 2 or Postman 2 description and opens the
 * requests the operator picks as Repeater tabs. Nothing is sent; Repeater's
 * scope gate still decides every send.
 */
export function ImportPanel(props: {
  projectId: ProjectId;
  nextPosition: number;
  onOpened: (tabs: RepeaterTabView[]) => void;
  onEnvironments: (next: Environments) => void;
  onClose: () => void;
}) {
  const [text, setText] = useState("");
  const [fileName, setFileName] = useState<string | null>(null);
  const [baseUrl, setBaseUrl] = useState("");
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [envName, setEnvName] = useState("");

  const readFile = async (file: File | undefined) => {
    setProblem(null);
    setDone(null);
    if (file === undefined) return;
    if (file.size > MAX_IMPORT_BYTES) {
      setProblem("The file is larger than 20 MB.");
      return;
    }
    try {
      setText(await file.text());
      setFileName(file.name);
      setPreview(null);
    } catch (err: unknown) {
      setProblem(`The file could not be read: ${formatError(err)}`);
    }
  };

  const parse = async (e: FormEvent) => {
    e.preventDefault();
    setProblem(null);
    setDone(null);
    if (text.trim() === "") {
      setProblem("Choose a file or paste a description first.");
      return;
    }
    setBusy(true);
    try {
      const result = await importParse(props.projectId, text, baseUrl.trim() === "" ? null : baseUrl.trim());
      setPreview(result);
      setEnvName([...result.title].slice(0, 64).join(""));
      // Out-of-scope requests start unticked; Repeater would refuse to send them.
      setPicked(new Set(result.requests.flatMap((r, i) => (r.in_scope === false ? [] : [i]))));
    } catch (err: unknown) {
      setPreview(null);
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const toggle = (i: number) =>
    setPicked((p) => {
      const next = new Set(p);
      if (next.has(i)) next.delete(i);
      else next.add(i);
      return next;
    });

  const open = async () => {
    if (preview === null) return;
    const chosen = [...picked].sort((a, b) => a - b).slice(0, MAX_OPEN_AT_ONCE);
    setBusy(true);
    setProblem(null);
    setDone(null);
    const opened: RepeaterTabView[] = [];
    try {
      for (const i of chosen) {
        const r = preview.requests[i];
        if (r === undefined) continue;
        opened.push(await repeaterSave(props.projectId, tabFor(r, props.nextPosition + opened.length)));
      }
      setDone(`Opened ${opened.length} ${opened.length === 1 ? "tab" : "tabs"} in Repeater.`);
      setPicked((p) => new Set([...p].filter((i) => !chosen.includes(i))));
    } catch (err: unknown) {
      setProblem(`Opened ${opened.length}, then: ${formatError(err)}`);
    } finally {
      if (opened.length > 0) props.onOpened(opened);
      setBusy(false);
    }
  };

  const createEnvironment = async () => {
    if (preview === null) return;
    const name = envName.trim();
    if (name === "") {
      setProblem("Name the environment first.");
      return;
    }
    setBusy(true);
    setProblem(null);
    setDone(null);
    try {
      const next = await envSave(props.projectId, { id: 0, name, variables: preview.variables });
      props.onEnvironments(next);
      setDone(`Saved the environment "${name}". Pick it in the Environment list to use it.`);
    } catch (err: unknown) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const count = Math.min(picked.size, MAX_OPEN_AT_ONCE);

  return (
    <section className="env-panel ws-alert" aria-labelledby="import-panel-title">
      <div className="env-panel-head">
        <h2 id="import-panel-title">Import API</h2>
        <p className="field-hint">
          OpenAPI 3, Swagger 2 or a Postman 2 collection, as JSON. Nothing is sent: each request opens as a Repeater
          tab, and values the description does not give become <code>{"{{variables}}"}</code>.
        </p>
        <span className="grow" />
        <button type="button" className="btn btn-sm" onClick={props.onClose}>
          Close
        </button>
      </div>
      <form className="annotation-form" onSubmit={(e) => void parse(e)}>
        <label className="form-field">
          <span className="form-label">File</span>
          <input
            type="file"
            accept=".json,application/json"
            onChange={(e) => void readFile(e.target.files?.[0])}
          />
        </label>
        <label className="form-field">
          <span className="form-label">Or paste it</span>
          <textarea
            className="text-input mono import-text"
            rows={5}
            spellCheck={false}
            value={fileName === null ? text : ""}
            placeholder={fileName === null ? "Paste an OpenAPI, Swagger or Postman description" : `Read from ${visibleText(fileName)}`}
            onChange={(e) => {
              setFileName(null);
              setText(e.target.value);
              setPreview(null);
            }}
          />
        </label>
        <label className="form-field">
          <span className="form-label">Base URL (optional; replaces the server it names)</span>
          <input
            className="text-input mono"
            value={baseUrl}
            spellCheck={false}
            onChange={(e) => setBaseUrl(e.target.value)}
          />
        </label>
        <div className="inline-confirm">
          <button type="submit" className="btn btn-primary" disabled={busy}>
            Read requests
          </button>
        </div>
      </form>
      {problem !== null && (
        <p className="notice notice-error" role="alert">
          {problem}
        </p>
      )}
      {done !== null && (
        <p className="muted" role="status">
          {done}
        </p>
      )}
      {preview !== null && (
        <div className="import-preview">
          <p role="status">
            {preview.format}: {visibleName(preview.title)} · {preview.requests.length}{" "}
            {preview.requests.length === 1 ? "request" : "requests"}
          </p>
          {preview.warnings.length > 0 && (
            <ul className="notice notice-caution import-warnings" aria-label="Import warnings">
              {preview.warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          )}
          <div className="inline-confirm">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setPicked(new Set(preview.requests.map((_, i) => i)))}
            >
              Select all
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setPicked(new Set())}>
              Select none
            </button>
          </div>
          <ul className="import-list" aria-label="Requests found">
            {preview.requests.map((r, i) => (
              <li key={i}>
                <label>
                  <input type="checkbox" checked={picked.has(i)} onChange={() => toggle(i)} />
                  <span className="mono import-method">{r.method}</span>
                  <span className="grow">{visibleName(r.name)}</span>
                  <span className="mono muted">{visibleText(r.host)}</span>
                  <span className={r.in_scope === false ? "import-out" : "muted"}>{scopeLabel(r)}</span>
                </label>
              </li>
            ))}
          </ul>
          {picked.size > MAX_OPEN_AT_ONCE && (
            <p className="muted">The first {MAX_OPEN_AT_ONCE} ticked open now; press again for the rest.</p>
          )}
          <div className="inline-confirm">
            <button type="button" className="btn btn-primary" disabled={busy || count === 0} onClick={() => void open()}>
              Open {count} in Repeater
            </button>
          </div>
          {preview.variables.length > 0 && (
            <div className="import-env">
              <p>
                The collection sets {preview.variables.length}{" "}
                {preview.variables.length === 1 ? "variable" : "variables"}. Values that look like credentials are
                kept secret.
              </p>
              <label className="form-field">
                <span className="form-label">Environment name</span>
                <input className="text-input" value={envName} onChange={(e) => setEnvName(e.target.value)} />
              </label>
              <button type="button" className="btn" disabled={busy} onClick={() => void createEnvironment()}>
                Create environment
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
