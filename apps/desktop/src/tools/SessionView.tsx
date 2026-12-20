// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useEffect, useState } from "react";
import { formatError } from "../App";
import {
  sessionCookieDelete,
  sessionCookies,
  sessionCookiesClear,
  sessionCookieSave,
  sessionMacroDelete,
  sessionMacroRun,
  sessionMacros,
  sessionMacroSave,
  sessionRuleDelete,
  sessionRules,
  sessionRuleSave,
} from "../api";
import type { MacroExtractSource } from "../bindings/MacroExtractSource";
import type { MacroExtractor } from "../bindings/MacroExtractor";
import type { MacroRunReport } from "../bindings/MacroRunReport";
import type { ProjectId } from "../bindings/ProjectId";
import type { SessionCookie } from "../bindings/SessionCookie";
import type { SessionMacro } from "../bindings/SessionMacro";
import type { SessionMacroStep } from "../bindings/SessionMacroStep";
import type { SessionRule } from "../bindings/SessionRule";
import { EmptyState, Tabs } from "../ui/primitives";
import "./workbench.css";

type SessionTab = "rules" | "macros" | "cookies";

const SESSION_TABS: Array<{ id: SessionTab; label: string }> = [
  { id: "rules", label: "Session rules" },
  { id: "macros", label: "Login macros" },
  { id: "cookies", label: "Cookie jar" },
];

function blankCookie(): SessionCookie {
  return {
    id: 0,
    domain: "",
    path: "/",
    name: "",
    value: "",
    secure: true,
    http_only: true,
    expires_at: null,
    updated_at: 0,
  };
}

function blankExtractor(): MacroExtractor {
  return { name: "csrf", source: "input_field", pattern: "csrf_token" };
}

function blankStep(): SessionMacroStep {
  return {
    scheme: "https",
    host: "",
    port: 443,
    protocol: "http1",
    request: "GET /login HTTP/1.1\r\nHost: \r\n\r\n",
    extractors: [],
  };
}

function blankMacro(): SessionMacro {
  return { id: 0, name: "", steps: [blankStep()] };
}

function blankRule(): SessionRule {
  return {
    id: 0,
    enabled: true,
    name: "",
    position: 0,
    host_pattern: "",
    apply_repeater: true,
    apply_scanner: true,
    apply_intruder: false,
    apply_crawler: true,
    use_cookie_jar: true,
    macro_id: null,
    refresh_before_send: false,
    validity: { status_codes: [401, 403], redirect_contains: null, body_contains: null },
  };
}

function parseStatusCodes(text: string): { codes: number[]; error: string | null } {
  const trimmed = text.trim();
  if (trimmed === "") return { codes: [], error: null };
  const codes: number[] = [];
  for (const part of trimmed.split(",")) {
    const n = Number(part.trim());
    if (!Number.isInteger(n) || n < 100 || n > 599) {
      return { codes: [], error: `Invalid HTTP status code "${part.trim()}".` };
    }
    codes.push(n);
  }
  return { codes, error: null };
}

export function SessionView({ projectId }: { projectId: ProjectId }) {
  const [tab, setTab] = useState<SessionTab>("rules");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [cookies, setCookies] = useState<SessionCookie[]>([]);
  const [macros, setMacros] = useState<SessionMacro[]>([]);
  const [rules, setRules] = useState<SessionRule[]>([]);

  const [cookieDraft, setCookieDraft] = useState<SessionCookie>(blankCookie);
  const [revealValues, setRevealValues] = useState(false);
  const [confirmClearJar, setConfirmClearJar] = useState(false);

  const [macroDraft, setMacroDraft] = useState<SessionMacro>(blankMacro);
  const [macroReport, setMacroReport] = useState<MacroRunReport | null>(null);

  const [ruleDraft, setRuleDraft] = useState<SessionRule>(blankRule);
  const [statusText, setStatusText] = useState("401, 403");

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      sessionCookies(projectId),
      sessionMacros(projectId),
      sessionRules(projectId),
    ]).then(
      ([c, m, r]) => {
        if (cancelled) return;
        setCookies(c);
        setMacros(m);
        setRules(r);
        setLoading(false);
      },
      (err) => {
        if (cancelled) return;
        setError(formatError(err));
        setLoading(false);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  const handleSaveRule = async () => {
    const parsed = parseStatusCodes(statusText);
    if (parsed.error !== null) {
      setError(parsed.error);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const validity =
        parsed.codes.length === 0 &&
        (ruleDraft.validity?.redirect_contains ?? "").trim() === "" &&
        (ruleDraft.validity?.body_contains ?? "").trim() === ""
          ? null
          : {
              status_codes: parsed.codes,
              redirect_contains: ruleDraft.validity?.redirect_contains ?? null,
              body_contains: ruleDraft.validity?.body_contains ?? null,
            };
      const updated = await sessionRuleSave(projectId, { ...ruleDraft, validity });
      setRules(updated);
      setRuleDraft(blankRule());
      setStatusText("401, 403");
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteRule = async (ruleId: number) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await sessionRuleDelete(projectId, ruleId);
      setRules(updated);
      if (ruleDraft.id === ruleId) setRuleDraft(blankRule());
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveMacro = async () => {
    setBusy(true);
    setError(null);
    try {
      const updated = await sessionMacroSave(projectId, macroDraft);
      setMacros(updated);
      setMacroDraft(blankMacro());
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteMacro = async (macroId: number) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await sessionMacroDelete(projectId, macroId);
      setMacros(updated);
      if (macroDraft.id === macroId) setMacroDraft(blankMacro());
      const freshRules = await sessionRules(projectId);
      setRules(freshRules);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRunMacro = async (macroId: number) => {
    setBusy(true);
    setError(null);
    setMacroReport(null);
    try {
      const report = await sessionMacroRun(projectId, macroId);
      setMacroReport(report);
      const freshCookies = await sessionCookies(projectId);
      setCookies(freshCookies);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveCookie = async () => {
    setBusy(true);
    setError(null);
    try {
      const updated = await sessionCookieSave(projectId, cookieDraft);
      setCookies(updated);
      setCookieDraft(blankCookie());
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteCookie = async (cookieId: number) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await sessionCookieDelete(projectId, cookieId);
      setCookies(updated);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleClearCookies = async () => {
    setBusy(true);
    setError(null);
    try {
      await sessionCookiesClear(projectId);
      setCookies([]);
      setConfirmClearJar(false);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const editRule = (r: SessionRule) => {
    setRuleDraft(r);
    setStatusText((r.validity?.status_codes ?? []).join(", "));
  };

  return (
    <div className="view-container view-container-wide">
      <header className="view-header">
        <h1>Session</h1>
        <p className="muted">
          Keep authenticated sessions alive across Repeater, Scanner, Intruder, and Crawl.
          Every macro step and retry is checked by project scope.
        </p>
      </header>

      <Tabs
        label="Session sections"
        tabs={SESSION_TABS}
        active={tab}
        onChange={(next) => setTab(next as SessionTab)}
      />

      {error !== null && (
        <div className="notice notice-error section-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <p className="muted">Loading session configuration…</p>
      ) : tab === "rules" ? (
        <div className="stack">
          <section className="panel">
            <h2 className="panel-title">
              {ruleDraft.id === 0 ? "New session rule" : `Edit rule: ${ruleDraft.name}`}
            </h2>
            <div className="form-grid">
              <label className="field">
                <span>Rule name</span>
                <input
                  className="text-input"
                  value={ruleDraft.name}
                  placeholder="Keep app session alive"
                  onChange={(e) => setRuleDraft({ ...ruleDraft, name: e.target.value })}
                />
              </label>
              <label className="field">
                <span>Host pattern (optional, e.g. .example.test)</span>
                <input
                  className="text-input mono"
                  value={ruleDraft.host_pattern}
                  placeholder="All in-scope hosts"
                  onChange={(e) => setRuleDraft({ ...ruleDraft, host_pattern: e.target.value })}
                />
              </label>
              <label className="field">
                <span>Refresh macro</span>
                <select
                  className="text-input"
                  value={ruleDraft.macro_id ?? ""}
                  onChange={(e) =>
                    setRuleDraft({
                      ...ruleDraft,
                      macro_id: e.target.value === "" ? null : Number(e.target.value),
                    })
                  }
                >
                  <option value="">None (cookie jar only)</option>
                  {macros.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.name}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>Invalid status codes</span>
                <input
                  className="text-input mono"
                  value={statusText}
                  placeholder="401, 403"
                  onChange={(e) => setStatusText(e.target.value)}
                />
              </label>
              <label className="field">
                <span>Invalid redirect contains</span>
                <input
                  className="text-input mono"
                  value={ruleDraft.validity?.redirect_contains ?? ""}
                  placeholder="/login"
                  onChange={(e) =>
                    setRuleDraft({
                      ...ruleDraft,
                      validity: {
                        status_codes: ruleDraft.validity?.status_codes ?? [],
                        redirect_contains: e.target.value || null,
                        body_contains: ruleDraft.validity?.body_contains ?? null,
                      },
                    })
                  }
                />
              </label>
              <label className="field">
                <span>Invalid body contains</span>
                <input
                  className="text-input mono"
                  value={ruleDraft.validity?.body_contains ?? ""}
                  placeholder="Session expired"
                  onChange={(e) =>
                    setRuleDraft({
                      ...ruleDraft,
                      validity: {
                        status_codes: ruleDraft.validity?.status_codes ?? [],
                        redirect_contains: ruleDraft.validity?.redirect_contains ?? null,
                        body_contains: e.target.value || null,
                      },
                    })
                  }
                />
              </label>
            </div>
            <div className="inline-controls">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={ruleDraft.enabled}
                  onChange={(e) => setRuleDraft({ ...ruleDraft, enabled: e.target.checked })}
                />
                <span>Enabled</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={ruleDraft.use_cookie_jar}
                  onChange={(e) =>
                    setRuleDraft({ ...ruleDraft, use_cookie_jar: e.target.checked })
                  }
                />
                <span>Use cookie jar</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={ruleDraft.refresh_before_send}
                  onChange={(e) =>
                    setRuleDraft({ ...ruleDraft, refresh_before_send: e.target.checked })
                  }
                />
                <span>Run macro before send</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={ruleDraft.apply_repeater}
                  onChange={(e) =>
                    setRuleDraft({ ...ruleDraft, apply_repeater: e.target.checked })
                  }
                />
                <span>Repeater</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={ruleDraft.apply_scanner}
                  onChange={(e) => setRuleDraft({ ...ruleDraft, apply_scanner: e.target.checked })}
                />
                <span>Scanner</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={ruleDraft.apply_intruder}
                  onChange={(e) =>
                    setRuleDraft({ ...ruleDraft, apply_intruder: e.target.checked })
                  }
                />
                <span>Intruder</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={ruleDraft.apply_crawler}
                  onChange={(e) => setRuleDraft({ ...ruleDraft, apply_crawler: e.target.checked })}
                />
                <span>Crawl</span>
              </label>
            </div>
            <div className="inline-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void handleSaveRule()}
              >
                Save rule
              </button>
              {ruleDraft.id !== 0 && (
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() => {
                    setRuleDraft(blankRule());
                    setStatusText("401, 403");
                  }}
                >
                  Cancel edit
                </button>
              )}
            </div>
          </section>

          <section className="panel">
            <h2 className="panel-title">Configured session rules ({rules.length})</h2>
            {rules.length === 0 ? (
              <EmptyState icon="lock" title="No session rules">
                Add a rule above to inject cookies from the jar or refresh expired sessions automatically.
              </EmptyState>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Host</th>
                    <th>State</th>
                    <th>Macro</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td>{r.name}</td>
                      <td className="mono">{r.host_pattern || "All hosts"}</td>
                      <td>{r.enabled ? "Enabled" : "Disabled"}</td>
                      <td>
                        {r.macro_id === null
                          ? "Cookie jar only"
                          : macros.find((m) => m.id === r.macro_id)?.name ?? `#${r.macro_id}`}
                      </td>
                      <td className="inline-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => editRule(r)}
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => void handleDeleteRule(r.id)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </div>
      ) : tab === "macros" ? (
        <div className="stack">
          <section className="panel">
            <h2 className="panel-title">
              {macroDraft.id === 0 ? "New login macro" : `Edit macro: ${macroDraft.name}`}
            </h2>
            <label className="field">
              <span>Macro name</span>
              <input
                className="text-input"
                value={macroDraft.name}
                placeholder="CSRF login flow"
                onChange={(e) => setMacroDraft({ ...macroDraft, name: e.target.value })}
              />
            </label>

            {macroDraft.steps.map((step, sIdx) => (
              <div key={sIdx} className="panel stack">
                <div className="inline-actions">
                  <strong>Step {sIdx + 1}</strong>
                  {macroDraft.steps.length > 1 && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        setMacroDraft({
                          ...macroDraft,
                          steps: macroDraft.steps.filter((_, i) => i !== sIdx),
                        })
                      }
                    >
                      Remove step
                    </button>
                  )}
                </div>
                <div className="form-grid">
                  <label className="field">
                    <span>Scheme</span>
                    <select
                      className="text-input"
                      value={step.scheme}
                      onChange={(e) => {
                        const steps = [...macroDraft.steps];
                        steps[sIdx] = { ...step, scheme: e.target.value as "http" | "https" };
                        setMacroDraft({ ...macroDraft, steps });
                      }}
                    >
                      <option value="https">https</option>
                      <option value="http">http</option>
                    </select>
                  </label>
                  <label className="field">
                    <span>Host</span>
                    <input
                      className="text-input mono"
                      value={step.host}
                      placeholder="app.example.test"
                      onChange={(e) => {
                        const steps = [...macroDraft.steps];
                        steps[sIdx] = { ...step, host: e.target.value };
                        setMacroDraft({ ...macroDraft, steps });
                      }}
                    />
                  </label>
                  <label className="field">
                    <span>Port</span>
                    <input
                      type="number"
                      className="text-input mono"
                      value={step.port}
                      onChange={(e) => {
                        const steps = [...macroDraft.steps];
                        steps[sIdx] = { ...step, port: Number(e.target.value) || 443 };
                        setMacroDraft({ ...macroDraft, steps });
                      }}
                    />
                  </label>
                </div>
                <label className="field">
                  <span>Raw HTTP request (supports {"{{macro.name}}"})</span>
                  <textarea
                    rows={5}
                    className="text-input mono"
                    value={step.request}
                    onChange={(e) => {
                      const steps = [...macroDraft.steps];
                      steps[sIdx] = { ...step, request: e.target.value };
                      setMacroDraft({ ...macroDraft, steps });
                    }}
                  />
                </label>

                <div className="stack">
                  <div className="inline-actions">
                    <span className="muted">Variable extractors ({step.extractors.length})</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        const steps = [...macroDraft.steps];
                        steps[sIdx] = {
                          ...step,
                          extractors: [...step.extractors, blankExtractor()],
                        };
                        setMacroDraft({ ...macroDraft, steps });
                      }}
                    >
                      Add extractor
                    </button>
                  </div>
                  {step.extractors.map((ex, eIdx) => (
                    <div key={eIdx} className="inline-controls">
                      <input
                        className="text-input mono"
                        aria-label={`Step ${sIdx + 1} extractor ${eIdx + 1} name`}
                        value={ex.name}
                        placeholder="csrf"
                        onChange={(e) => {
                          const steps = [...macroDraft.steps];
                          const exs = [...step.extractors];
                          exs[eIdx] = { ...ex, name: e.target.value };
                          steps[sIdx] = { ...step, extractors: exs };
                          setMacroDraft({ ...macroDraft, steps });
                        }}
                      />
                      <select
                        className="text-input"
                        aria-label={`Step ${sIdx + 1} extractor ${eIdx + 1} source`}
                        value={ex.source}
                        onChange={(e) => {
                          const steps = [...macroDraft.steps];
                          const exs = [...step.extractors];
                          exs[eIdx] = { ...ex, source: e.target.value as MacroExtractSource };
                          steps[sIdx] = { ...step, extractors: exs };
                          setMacroDraft({ ...macroDraft, steps });
                        }}
                      >
                        <option value="input_field">HTML input field</option>
                        <option value="header">Response header</option>
                        <option value="body_regex">Body regex</option>
                      </select>
                      <input
                        className="text-input mono"
                        aria-label={`Step ${sIdx + 1} extractor ${eIdx + 1} pattern`}
                        value={ex.pattern}
                        placeholder="csrf_token"
                        onChange={(e) => {
                          const steps = [...macroDraft.steps];
                          const exs = [...step.extractors];
                          exs[eIdx] = { ...ex, pattern: e.target.value };
                          steps[sIdx] = { ...step, extractors: exs };
                          setMacroDraft({ ...macroDraft, steps });
                        }}
                      />
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          const steps = [...macroDraft.steps];
                          steps[sIdx] = {
                            ...step,
                            extractors: step.extractors.filter((_, j) => j !== eIdx),
                          };
                          setMacroDraft({ ...macroDraft, steps });
                        }}
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            ))}

            <div className="inline-actions">
              <button
                type="button"
                className="btn"
                onClick={() =>
                  setMacroDraft({ ...macroDraft, steps: [...macroDraft.steps, blankStep()] })
                }
              >
                Add step
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void handleSaveMacro()}
              >
                Save macro
              </button>
              {macroDraft.id !== 0 && (
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() => setMacroDraft(blankMacro())}
                >
                  Cancel edit
                </button>
              )}
            </div>
          </section>

          <section className="panel">
            <h2 className="panel-title">Saved macros ({macros.length})</h2>
            {macros.length === 0 ? (
              <EmptyState icon="lock" title="No login macros">
                Create a multi-step macro above to fetch CSRF tokens and refresh session cookies.
              </EmptyState>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Steps</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {macros.map((m) => (
                    <tr key={m.id}>
                      <td>{m.name}</td>
                      <td>{m.steps.length}</td>
                      <td className="inline-actions">
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={busy}
                          onClick={() => void handleRunMacro(m.id)}
                        >
                          Run macro
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setMacroDraft(m)}
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => void handleDeleteMacro(m.id)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {macroReport !== null && (
              <div className="notice">
                <strong>
                  Macro #{macroReport.macro_id}:{" "}
                  {macroReport.succeeded ? "Succeeded" : "Failed"} (
                  {macroReport.cookies_updated} cookies updated)
                </strong>
                <ul className="plain-list">
                  {macroReport.steps.map((s) => (
                    <li key={s.step}>
                      Step {s.step}: {s.status !== null ? `HTTP ${s.status}` : s.error ?? "Failed"}
                      {s.extracted.length > 0 &&
                        ` — extracted: ${s.extracted.map((v) => v.name).join(", ")}`}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        </div>
      ) : (
        <div className="stack">
          <section className="panel">
            <h2 className="panel-title">Add or update cookie</h2>
            <div className="form-grid">
              <label className="field">
                <span>Domain</span>
                <input
                  className="text-input mono"
                  value={cookieDraft.domain}
                  placeholder=".example.test"
                  onChange={(e) => setCookieDraft({ ...cookieDraft, domain: e.target.value })}
                />
              </label>
              <label className="field">
                <span>Path</span>
                <input
                  className="text-input mono"
                  value={cookieDraft.path}
                  placeholder="/"
                  onChange={(e) => setCookieDraft({ ...cookieDraft, path: e.target.value })}
                />
              </label>
              <label className="field">
                <span>Name</span>
                <input
                  className="text-input mono"
                  value={cookieDraft.name}
                  placeholder="session_id"
                  onChange={(e) => setCookieDraft({ ...cookieDraft, name: e.target.value })}
                />
              </label>
              <label className="field">
                <span>Value</span>
                <input
                  className="text-input mono"
                  value={cookieDraft.value}
                  placeholder="token"
                  onChange={(e) => setCookieDraft({ ...cookieDraft, value: e.target.value })}
                />
              </label>
            </div>
            <div className="inline-controls">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={cookieDraft.secure}
                  onChange={(e) => setCookieDraft({ ...cookieDraft, secure: e.target.checked })}
                />
                <span>Secure</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={cookieDraft.http_only}
                  onChange={(e) => setCookieDraft({ ...cookieDraft, http_only: e.target.checked })}
                />
                <span>HttpOnly</span>
              </label>
            </div>
            <div className="inline-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void handleSaveCookie()}
              >
                Save cookie
              </button>
            </div>
          </section>

          <section className="panel">
            <div className="inline-actions">
              <h2 className="panel-title">Project cookie jar ({cookies.length})</h2>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setRevealValues((v) => !v)}
              >
                {revealValues ? "Mask values" : "Reveal values"}
              </button>
              {cookies.length > 0 && !confirmClearJar && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setConfirmClearJar(true)}
                >
                  Clear jar
                </button>
              )}
              {confirmClearJar && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={busy}
                  onClick={() => void handleClearCookies()}
                >
                  Confirm clear jar
                </button>
              )}
            </div>
            {cookies.length === 0 ? (
              <EmptyState icon="lock" title="Cookie jar is empty">
                Cookies captured from Set-Cookie headers or added manually appear here.
              </EmptyState>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Path</th>
                    <th>Name</th>
                    <th>Value</th>
                    <th>Flags</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {cookies.map((c) => (
                    <tr key={c.id}>
                      <td className="mono">{c.domain}</td>
                      <td className="mono">{c.path}</td>
                      <td className="mono">{c.name}</td>
                      <td className="mono">{revealValues ? c.value : "••••••••"}</td>
                      <td>
                        {[c.secure ? "Secure" : null, c.http_only ? "HttpOnly" : null]
                          .filter(Boolean)
                          .join(", ") || "—"}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => void handleDeleteCookie(c.id)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
