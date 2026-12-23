// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState, type FormEvent } from "react";
import { formatError } from "../App";
import { scopeCheck } from "../api";
import type { HostKind } from "../bindings/HostKind";
import type { ProjectDetail } from "../bindings/ProjectDetail";
import type { ProjectId } from "../bindings/ProjectId";
import type { RuleAction } from "../bindings/RuleAction";
import type { Scheme } from "../bindings/Scheme";
import type { ScopeRuleInput } from "../bindings/ScopeRuleInput";
import type { ScopeVerdict } from "../bindings/ScopeVerdict";
import { Icon } from "../ui/Icon";
import { EmptyState } from "../ui/primitives";
import { RuleRow } from "./scope/RuleRow";
import { visibleText, visibleName } from "../tools/text";
import "./scope/scope.css";

interface ScopeViewProps {
  detail: ProjectDetail;
  onAddRule: (projectId: ProjectId, rule: ScopeRuleInput) => Promise<void>;
  onRemoveRule: (projectId: ProjectId, ruleId: number) => Promise<void>;
}

export function ScopeView({ detail, onAddRule, onRemoveRule }: ScopeViewProps) {
  const projectId = detail.project.id;
  const mountedRef = useRef(true);
  const checkSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Rules table removal state
  const [confirmRemoveId, setConfirmRemoveId] = useState<number | null>(null);
  const [removingId, setRemovingId] = useState<number | null>(null);
  const [removeError, setRemoveError] = useState<string | null>(null);

  // Add-rule form state
  const [action, setAction] = useState<RuleAction>("include");
  const [hostKind, setHostKind] = useState<HostKind>("exact");
  const [host, setHost] = useState("");
  const [scheme, setScheme] = useState<Scheme | "">("https");
  const [portText, setPortText] = useState("");
  const [pathPrefix, setPathPrefix] = useState("");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [note, setNote] = useState("");
  const [adding, setAdding] = useState(false);
  const [added, setAdded] = useState<string | null>(null);
  const [addError, setAddError] = useState<string | null>(null);

  // Check-URL form state
  const [checkUrl, setCheckUrl] = useState("");
  const [checking, setChecking] = useState(false);
  const [checkError, setCheckError] = useState<string | null>(null);
  const [checked, setChecked] = useState<{ of: ProjectDetail["rules"]; result: ScopeVerdict } | null>(null);
  // A verdict holds for the rules it was asked with, and no others.
  const verdict = checked !== null && checked.of === detail.rules ? checked.result : null;

  let includeCount = 0;
  let excludeCount = 0;
  for (const item of detail.rules) {
    if (item.rule.action === "include") {
      includeCount += 1;
    } else {
      excludeCount += 1;
    }
  }

  const handleActionChange = (nextAction: RuleAction) => {
    setAction(nextAction);
    if (nextAction === "exclude") {
      setAllowPrivate(false);
    }
  };

  const handleRemoveConfirm = async (ruleId: number) => {
    setRemoveError(null);
    setRemovingId(ruleId);
    try {
      await onRemoveRule(projectId, ruleId);
      if (!mountedRef.current) return;
      setConfirmRemoveId(null);
      // The row that held focus is gone; keep keyboard users in place.
      document.getElementById("section-rules")?.focus();
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setRemoveError(formatError(err));
    } finally {
      if (mountedRef.current) {
        setRemovingId(null);
      }
    }
  };

  const handleAddSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setAddError(null);
    setAdded(null);

    const trimmedPort = portText.trim();
    let parsedPort: number | null = null;
    if (trimmedPort !== "") {
      if (!/^\d+$/.test(trimmedPort)) {
        setAddError("Port must be a number from 1 to 65535.");
        return;
      }
      const n = Number(trimmedPort);
      if (!Number.isSafeInteger(n) || n > 65535) {
        setAddError("Port must be a number from 1 to 65535.");
        return;
      }
      parsedPort = n;
    }

    const rule: ScopeRuleInput = {
      action,
      scheme: scheme === "" ? null : scheme,
      host_kind: hostKind,
      host: host.trim(),
      port: parsedPort,
      path_prefix: pathPrefix.trim() === "" ? null : pathPrefix.trim(),
      allow_private: action === "include" ? allowPrivate : false,
      note: note.trim() === "" ? null : note.trim(),
    };

    setAdding(true);
    try {
      await onAddRule(projectId, rule);
      if (!mountedRef.current) return;
      setAction("include");
      setHostKind("exact");
      setHost("");
      setScheme("https");
      setPortText("");
      setPathPrefix("");
      setAllowPrivate(false);
      setNote("");
      // Ready for the next rule: the form stays, focus goes back to its host.
      setAdded(`${rule.action === "include" ? "Included" : "Excluded"} ${visibleText(rule.host)}.`);
      document.getElementById("scope-host")?.focus();
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setAddError(formatError(err));
    } finally {
      if (mountedRef.current) {
        setAdding(false);
      }
    }
  };

  const handleCheckSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const seq = ++checkSeqRef.current;
    const rules = detail.rules;
    setCheckError(null);
    setChecking(true);

    try {
      const result = await scopeCheck(projectId, checkUrl);
      if (!mountedRef.current || seq !== checkSeqRef.current) return;
      setChecked({ of: rules, result });
    } catch (err: unknown) {
      if (!mountedRef.current || seq !== checkSeqRef.current) return;
      setChecked(null);
      setCheckError(formatError(err));
    } finally {
      if (mountedRef.current && seq === checkSeqRef.current) {
        setChecking(false);
      }
    }
  };

  return (
    <div className="view-container view-container-wide scope-view">
      <header className="view-header">
        <h1>Scope — {visibleName(detail.project.name)}</h1>
      </header>

      <div className="scope-summary">
        <div className="scope-summary-stats" aria-label="Scope summary">
          <span className="scope-stat">
            <span className="mono scope-stat-val">{detail.rules.length}</span>
            <span className="scope-stat-label">
              {detail.rules.length === 1 ? "rule" : "rules"}
            </span>
          </span>
          <span className="scope-stat-sep" aria-hidden="true">
            ·
          </span>
          <span className="scope-stat">
            <span className="mono scope-stat-val scope-stat-include">
              {includeCount}
            </span>
            <span className="scope-stat-label">include</span>
          </span>
          <span className="scope-stat-sep" aria-hidden="true">
            ·
          </span>
          <span className="scope-stat">
            <span className="mono scope-stat-val scope-stat-exclude">
              {excludeCount}
            </span>
            <span className="scope-stat-label">exclude</span>
          </span>
          <span className="scope-stat-sep" aria-hidden="true">
            ·
          </span>
          <span className="scope-stat">
            <span className="scope-stat-label">revision</span>
            <span className="mono scope-stat-val">{detail.scope_revision}</span>
          </span>
        </div>

        <div className="hint scope-policy-hint" role="group" aria-label="Guidance">
          <Icon name="info" />
          <span>
            Exclude rules always win. Anything not included is out of scope: Aegis&apos;s tools, Aelo and agents
            will not send to it, and the proxy passes its traffic through without recording it.
          </span>
        </div>
      </div>

      <section className="section" aria-labelledby="section-rules">
        <h2 id="section-rules" tabIndex={-1}>Rules</h2>
        {removeError !== null && (
          <div className="notice notice-error section-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>{removeError}</span>
          </div>
        )}
        {detail.rules.length === 0 ? (
          <div className="notice scope-empty">
            <EmptyState icon="scope" title="Nothing is in scope">
              <span>Aegis will not contact any host until one is.</span>{" "}
              <span>Add an include rule in the form below.</span>
            </EmptyState>
          </div>
        ) : (
          <div className="scope-table-wrap">
            <table className="data-table scope-table">
              <colgroup>
                <col className="scope-col-action" />
                <col />
                <col />
                <col className="scope-col-actions" />
              </colgroup>
              <thead>
                <tr>
                  <th scope="col">Action</th>
                  <th scope="col">Target</th>
                  <th scope="col">Notes</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {detail.rules.map((item) => (
                  <RuleRow
                    key={item.id}
                    item={item}
                    confirming={confirmRemoveId === item.id}
                    busy={removingId === item.id}
                    onStartRemove={(ruleId) => {
                      setRemoveError(null);
                      setConfirmRemoveId(ruleId);
                    }}
                    onCancelRemove={() => setConfirmRemoveId(null)}
                    onConfirmRemove={(ruleId) => void handleRemoveConfirm(ruleId)}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="scope-forms-grid">
        <section className="section" aria-labelledby="section-add-rule">
          <h2 id="section-add-rule">Add rule</h2>
          <form
            className="form-panel scope-panel"
            onSubmit={(e) => void handleAddSubmit(e)}
            noValidate
          >
            <p className="sr-only" role="status">
              {added ?? ""}
            </p>
            {addError !== null && (
              <div className="notice notice-error section-alert" role="alert">
                <span
                  className="status-mark status-mark-error"
                  aria-hidden="true"
                />
                <span>{addError}</span>
              </div>
            )}
            <div className="scope-add-grid">
              <div className="form-field">
                <label className="form-label" htmlFor="scope-action">
                  Action
                </label>
                <select
                  id="scope-action"
                  className="select-input"
                  value={action}
                  onChange={(e) =>
                    handleActionChange(e.target.value as RuleAction)
                  }
                >
                  <option value="include">Include</option>
                  <option value="exclude">Exclude</option>
                </select>
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="scope-host-kind">
                  Type
                </label>
                <select
                  id="scope-host-kind"
                  className="select-input"
                  value={hostKind}
                  onChange={(e) => setHostKind(e.target.value as HostKind)}
                >
                  <option value="exact">Exact</option>
                  <option value="subdomains">Subdomains of</option>
                  <option value="cidr">IP range</option>
                </select>
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="scope-scheme">
                  Scheme
                </label>
                <select
                  id="scope-scheme"
                  className="select-input"
                  value={scheme}
                  onChange={(e) => setScheme(e.target.value as Scheme | "")}
                >
                  <option value="https">https</option>
                  <option value="http">http</option>
                  <option value="">any</option>
                </select>
              </div>

              <div className="form-field scope-field-host">
                <label className="form-label" htmlFor="scope-host">
                  Host
                </label>
                <input
                  id="scope-host"
                  type="text"
                  className="text-input mono"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="scope-port">
                  Port <span className="field-hint">(blank = any)</span>
                </label>
                <input
                  id="scope-port"
                  type="text"
                  inputMode="numeric"
                  className="text-input mono"
                  value={portText}
                  onChange={(e) => setPortText(e.target.value)}
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="scope-path-prefix">
                  Path prefix <span className="field-hint">(optional)</span>
                </label>
                <input
                  id="scope-path-prefix"
                  type="text"
                  className="text-input mono"
                  value={pathPrefix}
                  onChange={(e) => setPathPrefix(e.target.value)}
                />
              </div>

              <div
                className={`form-field ${action === "include" ? "scope-field-note" : "scope-field-note-wide"}`}
              >
                <label className="form-label" htmlFor="scope-note">
                  Note <span className="field-hint">(optional)</span>
                </label>
                <input
                  id="scope-note"
                  type="text"
                  className="text-input"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
              </div>

              {action === "include" && (
                <div className="scope-field-private">
                  <label
                    className="checkbox-label scope-checkbox"
                    htmlFor="scope-allow-private"
                  >
                    <input
                      id="scope-allow-private"
                      type="checkbox"
                      checked={allowPrivate}
                      onChange={(e) => setAllowPrivate(e.target.checked)}
                    />
                    <span>Allow private and loopback addresses</span>
                  </label>
                </div>
              )}

              <div className="scope-add-submit">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={adding}
                >
                  {adding ? "Adding…" : "Add rule"}
                </button>
              </div>
            </div>
          </form>
        </section>

        <section className="section" aria-labelledby="section-scope-check">
          <h2 id="section-scope-check">Check a URL</h2>
          <form
            className="form-panel scope-panel"
            onSubmit={(e) => void handleCheckSubmit(e)}
            noValidate
          >
            <div className="form-row scope-check-row">
              <div className="form-field form-field-grow">
                <label className="form-label" htmlFor="scope-check-url">
                  URL
                </label>
                <input
                  id="scope-check-url"
                  type="text"
                  className="text-input mono"
                  value={checkUrl}
                  onChange={(e) => setCheckUrl(e.target.value)}
                />
              </div>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={checking}
              >
                {checking ? "Checking…" : "Check URL"}
              </button>
            </div>

            <p className="muted scope-check-note">
              Checks against saved rules only. Makes no network request and does
              not resolve DNS.
            </p>

            {checkError !== null && (
              <div className="notice notice-error verdict-box" role="alert">
                <span
                  className="status-mark status-mark-error"
                  aria-hidden="true"
                />
                <span>{checkError}</span>
              </div>
            )}

            {verdict !== null && (
              <dl className="kv-list scope-verdict">
                <div className="kv-row">
                  <dt>Verdict</dt>
                  <dd>
                    <span
                      className={`status-badge ${verdict.allowed ? "status-listening" : "status-error"}`}
                    >
                      <span
                        className={`status-mark ${verdict.allowed ? "status-mark-listening" : "status-mark-error"}`}
                        aria-hidden="true"
                      />
                      <span>{verdict.allowed ? "Allowed" : "Refused"}</span>
                    </span>
                  </dd>
                </div>
                <div className="kv-row">
                  <dt>Canonical URL</dt>
                  <dd className={verdict.canonical !== null ? "mono" : "muted"}>
                    {visibleText(verdict.canonical ?? "Not a valid URL")}
                  </dd>
                </div>
                <div className="kv-row">
                  <dt>Reason</dt>
                  <dd>{visibleText(verdict.reason)}</dd>
                </div>
              </dl>
            )}
          </form>
        </section>
      </div>
    </div>
  );
}
