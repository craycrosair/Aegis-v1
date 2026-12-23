// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import {
  sessionCookieDelete,
  sessionCookies,
  sessionCookiesClear,
  sessionCookieSave,
  sessionMacroCancel,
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
import type { RepeaterVersion } from "../bindings/RepeaterVersion";
import type { SessionCookie } from "../bindings/SessionCookie";
import type { SessionMacro } from "../bindings/SessionMacro";
import type { SessionMacroStep } from "../bindings/SessionMacroStep";
import type { SessionRule } from "../bindings/SessionRule";
import { primaryActionKey } from "../ui/primaryAction";
import { EmptyState, Hint, Tabs } from "../ui/primitives";
import { visibleText, visibleName } from "./text";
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
  return { name: "", source: "input_field", pattern: "" };
}

function blankStep(): SessionMacroStep {
  return {
    scheme: "https",
    host: "",
    port: 443,
    protocol: "http1",
    request: "",
    extractors: [],
  };
}

function blankMacro(): SessionMacro {
  return { id: 0, name: "", steps: [blankStep()] };
}

function blankRule(position = 0): SessionRule {
  return {
    id: 0,
    enabled: true,
    name: "",
    position,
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

function formatExpiry(expiresAt: number | null): string {
  if (expiresAt === null) return "Session";
  const dt = new Date(expiresAt);
  if (Number.isNaN(dt.getTime())) return "Session";
  return dt.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

function toolSummary(rule: SessionRule): string[] {
  const out: string[] = [];
  if (rule.apply_repeater) out.push("Repeater");
  if (rule.apply_scanner) out.push("Scanner");
  if (rule.apply_intruder) out.push("Intruder");
  if (rule.apply_crawler) out.push("Crawl");
  return out;
}

function validitySummary(rule: SessionRule): string {
  const parts: string[] = [];
  if (rule.refresh_before_send) parts.push("Refresh before send");
  if (rule.validity !== null) {
    if (rule.validity.status_codes.length > 0) {
      parts.push(`Status ${rule.validity.status_codes.join(", ")}`);
    }
    if (rule.validity.redirect_contains !== null) {
      parts.push(`Redirect "${visibleText(rule.validity.redirect_contains)}"`);
    }
    if (rule.validity.body_contains !== null) {
      parts.push(`Body "${visibleText(rule.validity.body_contains)}"`);
    }
  }
  return parts.length > 0 ? parts.join(" · ") : "Cookie jar only";
}

/** One past the last rule, wherever gaps are left by deleted ones. */
const nextRulePosition = (list: SessionRule[]): number =>
  list.reduce((max, r) => Math.max(max, r.position + 1), 0);

export function SessionView({
  projectId,
  visible = true,
}: {
  projectId: ProjectId;
  /** False while another tool is shown; the view stays mounted behind it. */
  visible?: boolean;
}) {
  const [tab, setTab] = useState<SessionTab>("rules");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [runningMacroId, setRunningMacroId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [cookies, setCookies] = useState<SessionCookie[]>([]);
  const [macros, setMacros] = useState<SessionMacro[]>([]);
  const [rules, setRules] = useState<SessionRule[]>([]);

  const [cookieDraft, setCookieDraft] = useState<SessionCookie>(blankCookie);
  const [revealDraftValue, setRevealDraftValue] = useState(false);
  const [revealValues, setRevealValues] = useState(false);
  const [cookieFilter, setCookieFilter] = useState("");
  const [confirmClearJar, setConfirmClearJar] = useState(false);
  const clearJarBtnRef = useRef<HTMLButtonElement>(null);
  const cancelClearBtnRef = useRef<HTMLButtonElement>(null);

  const [macroDraft, setMacroDraft] = useState<SessionMacro>(blankMacro);
  const [macroReport, setMacroReport] = useState<MacroRunReport | null>(null);
  const [revealExtracted, setRevealExtracted] = useState(false);

  const [ruleDraft, setRuleDraft] = useState<SessionRule>(() => blankRule(0));
  const [statusText, setStatusText] = useState("401, 403");

  // Counts what was saved here, so a read that started before it does not put
  // the older list back.
  const changes = useRef({ cookies: 0, macros: 0, rules: 0 });
  // Read again each time Session or its cookie jar is shown: requests and
  // macros store cookies while other tools are open. What is being written in
  // the forms stays.
  const jarShown = visible && tab === "cookies";
  useEffect(() => {
    if (!visible) return;
    let cancelled = false;
    const read = async (): Promise<void> => {
      const at = { ...changes.current };
      try {
        const [c, m, r] = await Promise.all([
          sessionCookies(projectId),
          sessionMacros(projectId),
          sessionRules(projectId),
        ]);
        if (cancelled) return;
        if (at.cookies === changes.current.cookies) setCookies(c);
        if (at.macros === changes.current.macros) setMacros(m);
        if (at.rules === changes.current.rules) {
          setRules(r);
          setRuleDraft((prev) => (prev.id === 0 ? { ...prev, position: nextRulePosition(r) } : prev));
        }
        setLoading(false);
      } catch (err: unknown) {
        if (cancelled) return;
        setLoading(false);
        setError(formatError(err));
      }
    };
    void read();
    return () => {
      cancelled = true;
    };
  }, [projectId, visible, jarShown]);

  useEffect(() => {
    if (confirmClearJar) {
      cancelClearBtnRef.current?.focus();
    }
  }, [confirmClearJar]);

  const handleSaveRule = async () => {
    const parsed = parseStatusCodes(statusText);
    if (parsed.error !== null) {
      setError(parsed.error);
      return;
    }
    if (ruleDraft.refresh_before_send && ruleDraft.macro_id === null) {
      setError("Run macro before send requires selecting a login macro.");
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
      changes.current.rules += 1;
      setRules(updated);
      setRuleDraft(blankRule(nextRulePosition(updated)));
      setStatusText("401, 403");
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleMoveRule = async (index: number, delta: -1 | 1) => {
    const targetIndex = index + delta;
    const current = rules[index];
    const neighbor = rules[targetIndex];
    if (current === undefined || neighbor === undefined) return;
    setBusy(true);
    setError(null);
    try {
      const posA = current.position === neighbor.position ? index : current.position;
      const posB = current.position === neighbor.position ? targetIndex : neighbor.position;
      await sessionRuleSave(projectId, { ...current, position: posB });
      const updated = await sessionRuleSave(projectId, { ...neighbor, position: posA });
      changes.current.rules += 1;
      setRules(updated);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleRuleEnabled = async (rule: SessionRule) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await sessionRuleSave(projectId, { ...rule, enabled: !rule.enabled });
      changes.current.rules += 1;
      setRules(updated);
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
      changes.current.rules += 1;
      setRules(updated);
      if (ruleDraft.id === ruleId) {
        setRuleDraft(blankRule(nextRulePosition(updated)));
        setStatusText("401, 403");
      }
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
      changes.current.macros += 1;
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
      changes.current.macros += 1;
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
    setRunningMacroId(macroId);
    setError(null);
    setMacroReport(null);
    setRevealExtracted(false);
    try {
      const report = await sessionMacroRun(projectId, macroId);
      setMacroReport(report);
      const freshCookies = await sessionCookies(projectId);
      changes.current.cookies += 1;
      setCookies(freshCookies);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setRunningMacroId(null);
      setBusy(false);
    }
  };

  const handleCancelMacro = async () => {
    try {
      await sessionMacroCancel(projectId);
    } catch (err) {
      setError(formatError(err));
    }
  };

  const moveStep = (index: number, delta: -1 | 1) => {
    const target = index + delta;
    if (target < 0 || target >= macroDraft.steps.length) return;
    const steps = [...macroDraft.steps];
    const a = steps[index];
    const b = steps[target];
    if (a === undefined || b === undefined) return;
    steps[index] = b;
    steps[target] = a;
    setMacroDraft({ ...macroDraft, steps });
  };

  const handleSaveCookie = async () => {
    setBusy(true);
    setError(null);
    try {
      const updated = await sessionCookieSave(projectId, cookieDraft);
      changes.current.cookies += 1;
      setCookies(updated);
      setCookieDraft(blankCookie());
      setRevealDraftValue(false);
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
      changes.current.cookies += 1;
      setCookies(updated);
      if (cookieDraft.id === cookieId) {
        setCookieDraft(blankCookie());
      }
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
      changes.current.cookies += 1;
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

  const editCookie = (c: SessionCookie) => {
    setCookieDraft({ ...c });
    setRevealDraftValue(false);
  };

  const filteredCookies = cookies.filter((c) => {
    const needle = cookieFilter.trim().toLowerCase();
    if (needle === "") return true;
    return (
      c.domain.toLowerCase().includes(needle) ||
      c.path.toLowerCase().includes(needle) ||
      c.name.toLowerCase().includes(needle)
    );
  });

  const runningMacroName =
    runningMacroId !== null
      ? macros.find((m) => m.id === runningMacroId)?.name ?? `#${runningMacroId}`
      : null;

  return (
    <div className="view-container view-container-wide">
      <header className="view-header">
        <h1>Session</h1>
        <p className="view-sub">
          Keep authenticated sessions alive across Repeater, Scanner, Intruder, and Crawl.
          Every macro step and retry is checked by project scope. Ctrl+Enter saves the rule,
          macro or cookie being edited.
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
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            aria-label="Dismiss error"
            onClick={() => setError(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {loading ? (
        <p className="view-sub" role="status">
          Loading session configuration…
        </p>
      ) : (
        <div
          id={`panel-${tab}`}
          role="tabpanel"
          aria-labelledby={`tab-${tab}`}
          className="session-stack"
        >
          {tab === "rules" ? (
            <>
              <section
                className="panel session-panel"
                aria-label="Rule editor"
                onKeyDown={(e) => primaryActionKey(() => void handleSaveRule(), !busy)(e)}
              >
                <div className="panel-head">
                  <span>
                    {ruleDraft.id === 0 ? "New session rule" : `Edit rule: ${visibleName(ruleDraft.name)}`}
                  </span>
                </div>
                <div className="session-panel-body">
                  <div className="form-grid">
                    <label className="form-field">
                      <span className="form-label">Rule name</span>
                      <input
                        className="text-input"
                        value={ruleDraft.name}
                        onChange={(e) => setRuleDraft({ ...ruleDraft, name: e.target.value })}
                      />
                    </label>
                    <label className="form-field">
                      <span className="form-label">Host pattern</span>
                      <input
                        className="text-input mono"
                        value={ruleDraft.host_pattern}
                        placeholder="Blank: every in-scope host"
                        onChange={(e) =>
                          setRuleDraft({ ...ruleDraft, host_pattern: e.target.value })
                        }
                      />
                    </label>
                    <label className="form-field">
                      <span className="form-label">Refresh macro</span>
                      <select
                        className="text-input select-input"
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
                            {visibleName(m.name)}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="form-field">
                      <span className="form-label">Invalid status codes</span>
                      <input
                        className="text-input mono"
                        value={statusText}
                        onChange={(e) => setStatusText(e.target.value)}
                      />
                    </label>
                    <label className="form-field">
                      <span className="form-label">Invalid redirect contains</span>
                      <input
                        className="text-input mono"
                        value={ruleDraft.validity?.redirect_contains ?? ""}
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
                    <label className="form-field">
                      <span className="form-label">Invalid body contains</span>
                      <input
                        className="text-input mono"
                        value={ruleDraft.validity?.body_contains ?? ""}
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
                  <div className="session-checks">
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={ruleDraft.enabled}
                        onChange={(e) => setRuleDraft({ ...ruleDraft, enabled: e.target.checked })}
                      />
                      <span>Enabled</span>
                    </label>
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={ruleDraft.use_cookie_jar}
                        onChange={(e) =>
                          setRuleDraft({ ...ruleDraft, use_cookie_jar: e.target.checked })
                        }
                      />
                      <span>Use cookie jar</span>
                    </label>
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={ruleDraft.refresh_before_send}
                        onChange={(e) =>
                          setRuleDraft({ ...ruleDraft, refresh_before_send: e.target.checked })
                        }
                      />
                      <span>Run macro before send</span>
                    </label>
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={ruleDraft.apply_repeater}
                        onChange={(e) =>
                          setRuleDraft({ ...ruleDraft, apply_repeater: e.target.checked })
                        }
                      />
                      <span>Repeater</span>
                    </label>
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={ruleDraft.apply_scanner}
                        onChange={(e) =>
                          setRuleDraft({ ...ruleDraft, apply_scanner: e.target.checked })
                        }
                      />
                      <span>Scanner</span>
                    </label>
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={ruleDraft.apply_intruder}
                        onChange={(e) =>
                          setRuleDraft({ ...ruleDraft, apply_intruder: e.target.checked })
                        }
                      />
                      <span>Intruder</span>
                    </label>
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={ruleDraft.apply_crawler}
                        onChange={(e) =>
                          setRuleDraft({ ...ruleDraft, apply_crawler: e.target.checked })
                        }
                      />
                      <span>Crawl</span>
                    </label>
                  </div>
                  {ruleDraft.refresh_before_send && (
                    <Hint title="Fail-closed pre-send refresh:">
                      If this macro fails or is blocked by scope, requests matching this rule are
                      stopped rather than sent with stale credentials.
                    </Hint>
                  )}
                  <div className="form-actions">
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
                          setRuleDraft(blankRule(nextRulePosition(rules)));
                          setStatusText("401, 403");
                        }}
                      >
                        Cancel edit
                      </button>
                    )}
                  </div>
                </div>
              </section>

              <section className="panel session-panel">
                <div className="panel-head session-panel-head">
                  <span>Configured session rules ({rules.length})</span>
                  <span className="field-hint">Evaluated top to bottom</span>
                </div>
                <div className="session-panel-body">
                  {rules.length === 0 ? (
                    <EmptyState icon="lock" title="No session rules">
                      Add a rule above to inject cookies from the jar or refresh expired sessions
                      automatically.
                    </EmptyState>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Order</th>
                            <th>Name</th>
                            <th>Host</th>
                            <th>Tools</th>
                            <th>Trigger &amp; Macro</th>
                            <th>State</th>
                            <th>Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {rules.map((r, idx) => {
                            const macroName =
                              r.macro_id === null
                                ? null
                                : macros.find((m) => m.id === r.macro_id)?.name ??
                                  `#${r.macro_id}`;
                            return (
                              <tr key={r.id}>
                                <td className="mono">#{idx + 1}</td>
                                <td>{visibleName(r.name)}</td>
                                <td className="mono">{visibleText(r.host_pattern) || "All hosts"}</td>
                                <td>
                                  <div className="session-badges">
                                    {toolSummary(r).map((tool) => (
                                      <span key={tool} className="badge">
                                        {tool}
                                      </span>
                                    ))}
                                  </div>
                                </td>
                                <td>
                                  <div>
                                    {macroName !== null ? (
                                      <span className="badge badge-accent">{visibleName(macroName)}</span>
                                    ) : r.refresh_before_send ? (
                                      <span className="badge badge-caution">Macro missing</span>
                                    ) : (
                                      <span className="badge">Cookie jar only</span>
                                    )}
                                  </div>
                                  <div className="field-hint">{validitySummary(r)}</div>
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className={`badge ${r.enabled ? "badge-include" : ""}`}
                                    aria-label={`Toggle ${visibleName(r.name)} ${r.enabled ? "off" : "on"}`}
                                    disabled={busy}
                                    onClick={() => void handleToggleRuleEnabled(r)}
                                  >
                                    {r.enabled ? "Enabled" : "Disabled"}
                                  </button>
                                </td>
                                <td>
                                  <div className="session-panel-actions">
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      aria-label={`Move rule ${visibleName(r.name)} up`}
                                      disabled={busy || idx === 0}
                                      onClick={() => void handleMoveRule(idx, -1)}
                                    >
                                      Up
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      aria-label={`Move rule ${visibleName(r.name)} down`}
                                      disabled={busy || idx === rules.length - 1}
                                      onClick={() => void handleMoveRule(idx, 1)}
                                    >
                                      Down
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      onClick={() => editRule(r)}
                                    >
                                      Edit
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-danger"
                                      disabled={busy}
                                      onClick={() => void handleDeleteRule(r.id)}
                                    >
                                      Delete
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </section>
            </>
          ) : tab === "macros" ? (
            <>
              <section
                className="panel session-panel"
                aria-label="Macro editor"
                onKeyDown={(e) => primaryActionKey(() => void handleSaveMacro(), !busy)(e)}
              >
                <div className="panel-head">
                  <span>
                    {macroDraft.id === 0 ? "New login macro" : `Edit macro: ${visibleName(macroDraft.name)}`}
                  </span>
                </div>
                <div className="session-panel-body">
                  <label className="form-field">
                    <span className="form-label">Macro name</span>
                    <input
                      className="text-input"
                      value={macroDraft.name}
                      onChange={(e) => setMacroDraft({ ...macroDraft, name: e.target.value })}
                    />
                  </label>

                  <Hint title="Variables &amp; cookies:">
                    Cookies set by Step 1 are stored in the project jar and sent on Step 2.
                    Extracted values can be referenced in later steps via{" "}
                    <code>{"{{macro.name}}"}</code> alongside active environment variables.
                  </Hint>

                  {macroDraft.steps.map((step, sIdx) => (
                    <div key={sIdx} className="session-step-card">
                      <div className="session-step-head">
                        <strong>Step {sIdx + 1}</strong>
                        <div className="session-panel-actions">
                          <button
                            type="button"
                            className="btn btn-sm"
                            aria-label={`Move step ${sIdx + 1} up`}
                            disabled={sIdx === 0}
                            onClick={() => moveStep(sIdx, -1)}
                          >
                            Move up
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            aria-label={`Move step ${sIdx + 1} down`}
                            disabled={sIdx === macroDraft.steps.length - 1}
                            onClick={() => moveStep(sIdx, 1)}
                          >
                            Move down
                          </button>
                          {macroDraft.steps.length > 1 && (
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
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
                      </div>
                      <div className="form-grid">
                        <label className="form-field">
                          <span className="form-label">Scheme</span>
                          <select
                            className="text-input select-input"
                            value={step.scheme}
                            onChange={(e) => {
                              const nextScheme = e.target.value as "http" | "https";
                              const steps = [...macroDraft.steps];
                              const nextPort =
                                nextScheme === "http" && step.port === 443
                                  ? 80
                                  : nextScheme === "https" && step.port === 80
                                    ? 443
                                    : step.port;
                              steps[sIdx] = {
                                ...step,
                                scheme: nextScheme,
                                port: nextPort,
                                protocol: nextScheme === "http" ? "http1" : step.protocol,
                              };
                              setMacroDraft({ ...macroDraft, steps });
                            }}
                          >
                            <option value="https">https</option>
                            <option value="http">http</option>
                          </select>
                        </label>
                        <label className="form-field">
                          <span className="form-label">Protocol</span>
                          <select
                            className="text-input select-input"
                            value={step.protocol}
                            disabled={step.scheme === "http"}
                            onChange={(e) => {
                              const steps = [...macroDraft.steps];
                              steps[sIdx] = {
                                ...step,
                                protocol: e.target.value as RepeaterVersion,
                              };
                              setMacroDraft({ ...macroDraft, steps });
                            }}
                          >
                            <option value="http1">HTTP/1.1</option>
                            <option value="http2">HTTP/2</option>
                          </select>
                        </label>
                        <label className="form-field">
                          <span className="form-label">Host</span>
                          <input
                            className="text-input mono"
                            value={step.host}
                            onChange={(e) => {
                              const steps = [...macroDraft.steps];
                              steps[sIdx] = { ...step, host: e.target.value };
                              setMacroDraft({ ...macroDraft, steps });
                            }}
                          />
                        </label>
                        <label className="form-field">
                          <span className="form-label">Port</span>
                          <input
                            type="number"
                            className="text-input mono"
                            min={1}
                            max={65535}
                            value={step.port}
                            onChange={(e) => {
                              const steps = [...macroDraft.steps];
                              steps[sIdx] = { ...step, port: Number(e.target.value) || 443 };
                              setMacroDraft({ ...macroDraft, steps });
                            }}
                          />
                        </label>
                      </div>
                      <label className="form-field">
                        <span className="form-label">
                          Raw HTTP request (supports {"{{macro.name}}"})
                        </span>
                        <textarea
                          rows={5}
                          className="text-input text-area"
                          value={step.request}
                          spellCheck={false}
                          onChange={(e) => {
                            const steps = [...macroDraft.steps];
                            steps[sIdx] = { ...step, request: e.target.value };
                            setMacroDraft({ ...macroDraft, steps });
                          }}
                        />
                      </label>

                      <div className="session-panel-actions">
                        <span className="form-label">
                          Variable extractors ({step.extractors.length})
                        </span>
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
                        <div key={eIdx} className="session-extractor-row">
                          <input
                            className="text-input mono"
                            aria-label={`Step ${sIdx + 1} extractor ${eIdx + 1} name`}
                            value={ex.name}
                            spellCheck={false}
                            onChange={(e) => {
                              const steps = [...macroDraft.steps];
                              const exs = [...step.extractors];
                              exs[eIdx] = { ...ex, name: e.target.value };
                              steps[sIdx] = { ...step, extractors: exs };
                              setMacroDraft({ ...macroDraft, steps });
                            }}
                          />
                          <select
                            className="text-input select-input"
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
                            spellCheck={false}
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
                            className="btn btn-sm btn-danger"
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
                      {step.extractors.length > 0 && (
                        <p className="field-hint">
                          The pattern is the field&apos;s name for an HTML input field, the
                          header&apos;s name for a response header, or a regular expression whose
                          first group is the value for a body regex.
                        </p>
                      )}
                    </div>
                  ))}

                  <div className="form-actions">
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
                </div>
              </section>

              <section className="panel session-panel">
                <div className="panel-head session-panel-head">
                  <span>Saved macros ({macros.length})</span>
                </div>
                <div className="session-panel-body">
                  {macros.length === 0 ? (
                    <EmptyState icon="lock" title="No login macros">
                      Create a multi-step macro above to fetch CSRF tokens and refresh session
                      cookies.
                    </EmptyState>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Name</th>
                            <th>Steps</th>
                            <th>Extractors</th>
                            <th>Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {macros.map((m) => {
                            const extractorCount = m.steps.reduce(
                              (sum, s) => sum + s.extractors.length,
                              0,
                            );
                            return (
                              <tr key={m.id}>
                                <td>{visibleName(m.name)}</td>
                                <td className="mono">{m.steps.length}</td>
                                <td className="mono">{extractorCount}</td>
                                <td>
                                  <div className="session-panel-actions">
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-primary"
                                      disabled={busy}
                                      onClick={() => void handleRunMacro(m.id)}
                                    >
                                      {runningMacroId === m.id ? "Running…" : "Run macro"}
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      disabled={busy}
                                      onClick={() => setMacroDraft(m)}
                                    >
                                      Edit
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-danger"
                                      disabled={busy}
                                      onClick={() => void handleDeleteMacro(m.id)}
                                    >
                                      Delete
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {runningMacroName !== null && (
                    <div className="notice" role="status">
                      <span>Running macro &ldquo;{visibleName(runningMacroName)}&rdquo;…</span>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        onClick={() => void handleCancelMacro()}
                      >
                        Cancel run
                      </button>
                    </div>
                  )}

                  {macroReport !== null && (
                    <div
                      className={`notice session-report ${
                        macroReport.succeeded ? "notice-ok" : "notice-error"
                      }`}
                    >
                      <div className="session-report-head">
                        <div className="session-panel-actions">
                          <span
                            className={`badge ${
                              macroReport.succeeded ? "badge-include" : "badge-exclude"
                            }`}
                          >
                            {macroReport.succeeded ? "Succeeded" : "Failed"}
                          </span>
                          <strong>
                            {visibleName(
                              macros.find((m) => m.id === macroReport.macro_id)?.name ??
                                `Macro #${macroReport.macro_id}`,
                            )}
                          </strong>
                          <span className="field-hint">
                            {macroReport.cookies_updated} cookies updated
                          </span>
                        </div>
                        {macroReport.steps.some((s) => s.extracted.length > 0) && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setRevealExtracted((v) => !v)}
                          >
                            {revealExtracted ? "Mask extracted values" : "Reveal extracted values"}
                          </button>
                        )}
                      </div>
                      <ul className="plain-list">
                        {macroReport.steps.map((s) => (
                          <li key={s.step} className="session-step-result">
                            <strong>Step {s.step}</strong>
                            {s.status !== null && (
                              <span className="badge mono">HTTP {s.status}</span>
                            )}
                            {s.exchange_id !== null && (
                              <span className="field-hint mono">Exchange #{s.exchange_id}</span>
                            )}
                            {s.error !== null && <span>{visibleText(s.error)}</span>}
                            {s.extracted.length > 0 && (
                              <span className="session-panel-actions">
                                <span>extracted:</span>
                                {s.extracted.map((v) => (
                                  <span key={v.name} className="session-secret-chip">
                                    {visibleText(v.name)}={revealExtracted ? visibleText(v.value) : "••••••••"}
                                  </span>
                                ))}
                              </span>
                            )}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </section>
            </>
          ) : (
            <>
              <section
                className="panel session-panel"
                aria-label="Cookie editor"
                onKeyDown={(e) => primaryActionKey(() => void handleSaveCookie(), !busy)(e)}
              >
                <div className="panel-head">
                  <span>{cookieDraft.id === 0 ? "Add or update cookie" : "Edit cookie"}</span>
                </div>
                <div className="session-panel-body">
                  <div className="form-grid">
                    <label className="form-field">
                      <span className="form-label">Domain</span>
                      <input
                        className="text-input mono"
                        value={cookieDraft.domain}
                        spellCheck={false}
                        onChange={(e) => setCookieDraft({ ...cookieDraft, domain: e.target.value })}
                      />
                    </label>
                    <label className="form-field">
                      <span className="form-label">Path</span>
                      <input
                        className="text-input mono"
                        value={cookieDraft.path}
                        spellCheck={false}
                        onChange={(e) => setCookieDraft({ ...cookieDraft, path: e.target.value })}
                      />
                    </label>
                    <label className="form-field">
                      <span className="form-label">Name</span>
                      <input
                        className="text-input mono"
                        value={cookieDraft.name}
                        spellCheck={false}
                        onChange={(e) => setCookieDraft({ ...cookieDraft, name: e.target.value })}
                      />
                    </label>
                    <label className="form-field">
                      <span className="form-label">Value</span>
                      <div className="session-cookie-value-row">
                        <input
                          type={revealDraftValue ? "text" : "password"}
                          className="text-input mono"
                          value={cookieDraft.value}
                          autoComplete="off"
                          spellCheck={false}
                          onChange={(e) =>
                            setCookieDraft({ ...cookieDraft, value: e.target.value })
                          }
                        />
                        <button
                          type="button"
                          className="btn btn-sm"
                          aria-label={revealDraftValue ? "Hide value" : "Show value"}
                          onClick={() => setRevealDraftValue((v) => !v)}
                        >
                          {revealDraftValue ? "Hide" : "Show"}
                        </button>
                      </div>
                    </label>
                  </div>
                  <div className="session-checks">
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={cookieDraft.secure}
                        onChange={(e) =>
                          setCookieDraft({ ...cookieDraft, secure: e.target.checked })
                        }
                      />
                      <span>Secure</span>
                    </label>
                    <label className="checkbox-label">
                      <input
                        type="checkbox"
                        checked={cookieDraft.http_only}
                        onChange={(e) =>
                          setCookieDraft({ ...cookieDraft, http_only: e.target.checked })
                        }
                      />
                      <span>HttpOnly</span>
                    </label>
                  </div>
                  <div className="form-actions">
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={busy}
                      onClick={() => void handleSaveCookie()}
                    >
                      Save cookie
                    </button>
                    {cookieDraft.id !== 0 && (
                      <button
                        type="button"
                        className="btn"
                        disabled={busy}
                        onClick={() => {
                          setCookieDraft(blankCookie());
                          setRevealDraftValue(false);
                        }}
                      >
                        Cancel edit
                      </button>
                    )}
                  </div>
                </div>
              </section>

              <section className="panel session-panel">
                <div className="panel-head session-panel-head">
                  <span>Project cookie jar ({cookies.length})</span>
                  <div className="session-panel-actions">
                    <input
                      type="search"
                      className="text-input session-filter-input"
                      aria-label="Filter cookies"
                      placeholder="Filter by domain, path, or name"
                      value={cookieFilter}
                      onChange={(e) => setCookieFilter(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setRevealValues((v) => !v)}
                    >
                      {revealValues ? "Mask values" : "Reveal values"}
                    </button>
                    {cookies.length > 0 && !confirmClearJar && (
                      <button
                        ref={clearJarBtnRef}
                        type="button"
                        className="btn btn-sm btn-danger"
                        onClick={() => setConfirmClearJar(true)}
                      >
                        Clear jar
                      </button>
                    )}
                    {confirmClearJar && (
                      <span className="inline-confirm">
                        <button
                          ref={cancelClearBtnRef}
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => {
                            setConfirmClearJar(false);
                            clearJarBtnRef.current?.focus();
                          }}
                          onKeyDown={(e) => {
                            if (e.key === "Escape") {
                              setConfirmClearJar(false);
                              clearJarBtnRef.current?.focus();
                            }
                          }}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busy}
                          onClick={() => void handleClearCookies()}
                        >
                          Confirm clear jar
                        </button>
                      </span>
                    )}
                  </div>
                </div>
                <div className="session-panel-body">
                  {cookies.length === 0 ? (
                    <EmptyState icon="lock" title="Cookie jar is empty">
                      Cookies captured from Set-Cookie headers or added manually appear here.
                    </EmptyState>
                  ) : filteredCookies.length === 0 ? (
                    <EmptyState icon="lock" title="No matching cookies">
                      No cookies match &ldquo;{cookieFilter}&rdquo;.
                    </EmptyState>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Domain</th>
                            <th>Path</th>
                            <th>Name</th>
                            <th>Value</th>
                            <th>Flags</th>
                            <th>Expires</th>
                            <th>Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredCookies.map((c) => (
                            <tr key={c.id}>
                              <td className="mono">
                                <span>{visibleText(c.domain)}</span>{" "}
                                <span className="badge">
                                  {c.domain.startsWith(".") ? "Domain" : "Host-only"}
                                </span>
                              </td>
                              <td className="mono">{visibleText(c.path)}</td>
                              <td className="mono">{visibleText(c.name)}</td>
                              <td className="mono">{revealValues ? visibleText(c.value) : "••••••••"}</td>
                              <td>
                                {[c.secure ? "Secure" : null, c.http_only ? "HttpOnly" : null]
                                  .filter(Boolean)
                                  .join(", ") || "—"}
                              </td>
                              <td className="mono">{formatExpiry(c.expires_at)}</td>
                              <td>
                                <div className="session-panel-actions">
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    onClick={() => editCookie(c)}
                                  >
                                    Edit
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-danger"
                                    disabled={busy}
                                    onClick={() => void handleDeleteCookie(c.id)}
                                  >
                                    Delete
                                  </button>
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </section>
            </>
          )}
        </div>
      )}
    </div>
  );
}
