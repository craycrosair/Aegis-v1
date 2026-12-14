// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useState, type FormEvent } from "react";
import { formatError } from "../App";
import { scopeCheck } from "../api";
import type { ProjectId } from "../bindings/ProjectId";
import type { Scheme } from "../bindings/Scheme";
import type { ScopeRuleInput } from "../bindings/ScopeRuleInput";
import type { ScopeVerdict } from "../bindings/ScopeVerdict";
import { Icon } from "../ui/Icon";
import { Hint } from "../ui/primitives";

const STEPS = ["Name the project", "Add a target", "Check it"] as const;

interface Props {
  /** Creates the project and opens it; resolves with its id. */
  onCreate: (name: string) => Promise<ProjectId>;
  onAddRule: (projectId: ProjectId, rule: ScopeRuleInput) => Promise<void>;
  onFinish: () => void;
  /** The heading; the start screen calls it a new project. */
  title?: string;
  /** The label of the last step's main button. */
  finishLabel?: string;
  /** The first step's way out; null leaves it out. */
  skipLabel?: string | null;
}

/** First launch: a project, one in-scope target, and proof that scope works. All on existing commands. */
export function OnboardingView({ onCreate, onAddRule, onFinish, title = "Set up your first project", finishLabel = "Open dashboard", skipLabel = "Skip setup" }: Props) {
  const [step, setStep] = useState(0);
  const [name, setName] = useState("");
  const [projectId, setProjectId] = useState<ProjectId | null>(null);
  const [host, setHost] = useState("");
  const [subdomains, setSubdomains] = useState(false);
  const [scheme, setScheme] = useState<Scheme>("https");
  const [isLocal, setIsLocal] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [url, setUrl] = useState("");
  const [verdict, setVerdict] = useState<ScopeVerdict | null>(null);

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const submitName = (e: FormEvent) => {
    e.preventDefault();
    if (name.trim() === "") return;
    void run(async () => {
      if (projectId === null) setProjectId(await onCreate(name.trim()));
      setStep(1);
    });
  };

  const submitTarget = (e: FormEvent) => {
    e.preventDefault();
    if (projectId === null || host.trim() === "") return;
    void run(async () => {
      const h = host.trim();
      await onAddRule(projectId, {
        action: "include",
        scheme,
        host_kind: subdomains ? "subdomains" : "exact",
        host: h,
        port: null,
        path_prefix: null,
        allow_private: isLocal,
        note: "Added by setup",
      });
      setUrl(`${scheme}://${h}/`);
      setStep(2);
    });
  };

  const submitCheck = (e: FormEvent) => {
    e.preventDefault();
    if (projectId === null || url.trim() === "") return;
    void run(async () => setVerdict(await scopeCheck(projectId, url.trim())));
  };

  return (
    <div className="wizard">
      <h2 className="wizard-title">{title}</h2>
      <p className="muted">
        A project holds your scope and, later, your traffic. This takes about a minute and sends nothing.
      </p>
      <ol className="wizard-steps" aria-label="Setup progress">
        {STEPS.map((label, i) => (
          <li key={label} aria-current={i === step ? "step" : undefined} data-done={i < step}>
            {label}
          </li>
        ))}
      </ol>

      {error !== null && (
        <div className="notice notice-error section-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {step === 0 && (
        <form className="form-panel" onSubmit={submitName}>
          <Hint title="Tip.">Use one project per engagement, for example the client or application name.</Hint>
          <div className="form-field">
            <label className="form-label" htmlFor="wiz-name">Project name</label>
            <input
              id="wiz-name"
              className="text-input"
              value={name}
              maxLength={120}
              autoFocus
              onChange={(e) => setName(e.target.value)}
              placeholder="Example: Acme web app"
            />
          </div>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={busy || name.trim() === ""}>
              Create project <Icon name="chevron" size={14} />
            </button>
            {skipLabel !== null && (
              <button type="button" className="btn btn-ghost" onClick={onFinish}>{skipLabel}</button>
            )}
          </div>
        </form>
      )}

      {step === 1 && (
        <form className="form-panel" onSubmit={submitTarget}>
          <Hint title="What is scope?">
            Scope is the list of sites you are authorised to test. Aegis refuses everything else. Add only systems you
            have permission to test.
          </Hint>
          <div className="form-grid">
            <div className="form-field form-field-span">
              <label className="form-label" htmlFor="wiz-host">Host name or IP address</label>
              <input
                id="wiz-host"
                className="text-input mono"
                value={host}
                autoFocus
                onChange={(e) => setHost(e.target.value)}
                placeholder="app.example.com"
              />
              <span className="field-hint">Without https:// or a path.</span>
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="wiz-scheme">Protocol</label>
              <select id="wiz-scheme" className="select-input" value={scheme} onChange={(e) => setScheme(e.target.value as Scheme)}>
                <option value="https">https only</option>
                <option value="http">http only</option>
              </select>
            </div>
            <div className="form-field">
              <span className="form-label">Options</span>
              <label className="checkbox-label">
                <input type="checkbox" checked={subdomains} onChange={(e) => setSubdomains(e.target.checked)} />
                Include its subdomains
              </label>
              <label className="checkbox-label">
                <input type="checkbox" checked={isLocal} onChange={(e) => setIsLocal(e.target.checked)} />
                This is a local or private address
              </label>
            </div>
          </div>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={busy || host.trim() === ""}>
              Add to scope <Icon name="chevron" size={14} />
            </button>
            <button type="button" className="btn" onClick={onFinish}>
              Finish without a target
            </button>
          </div>
          <p className="field-hint">With no target, Aegis contacts nothing.</p>
        </form>
      )}

      {step === 2 && (
        <form className="form-panel" onSubmit={submitCheck}>
          <Hint title="A dry run.">
            Aegis asks the scope rules whether a URL would be allowed. No DNS lookup is made and nothing is sent.
          </Hint>
          <div className="form-field">
            <label className="form-label" htmlFor="wiz-url">URL to check</label>
            <input id="wiz-url" className="text-input mono" value={url} autoFocus onChange={(e) => setUrl(e.target.value)} />
          </div>
          <div className="form-actions">
            <button type="submit" className="btn" disabled={busy || url.trim() === ""}>Check URL</button>
            <button type="button" className="btn btn-primary" onClick={onFinish}>
              {finishLabel}
            </button>
          </div>
          {verdict !== null && (
            <div className={`notice verdict-box${verdict.allowed ? " notice-ok" : ""}`} role="status">
              <strong>{verdict.allowed ? "Allowed" : "Refused"}.</strong> {verdict.reason}
            </div>
          )}
        </form>
      )}
    </div>
  );
}
