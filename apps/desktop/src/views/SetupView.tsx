// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Set up: the optional, step-by-step configuration of a project, after the
// one-form start or whenever the operator reopens it (Dashboard, Settings,
// Ctrl+K). Every step can be taken in any order or skipped, and each one says
// whether it is done from the engine's own state, so leaving and coming back
// resumes where things stand. Nothing here is required: the proxy still starts
// by itself and the certificate is still offered when HTTPS needs it.
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { caCreate, caStatus, caUnlock, proxyStart, proxyStop } from "../api";
import { formatError } from "../App";
import type { CaStatus } from "../bindings/CaStatus";
import type { ProjectDetail } from "../bindings/ProjectDetail";
import type { ProjectSettings } from "../bindings/ProjectSettings";
import type { ProxyStatus } from "../bindings/ProxyStatus";
import type { ScopeRuleInput } from "../bindings/ScopeRuleInput";
import { BrowserLauncher } from "../ui/BrowserLauncher";
import { Icon } from "../ui/Icon";
import { useFocusNext } from "../ui/useFocusNext";
import { parseTarget, ruleUrl } from "../ui/target";
import { LimitsSection } from "./settings/LimitsSection";
import { visibleText, visibleName } from "../tools/text";

export type SetupStepId = "scope" | "proxy" | "certificate" | "browser" | "options";

const STEP_TITLES: Record<SetupStepId, string> = {
  scope: "Scope",
  proxy: "Proxy listener",
  certificate: "Certificate",
  browser: "Browser",
  options: "Project options",
};
const ORDER: SetupStepId[] = ["scope", "proxy", "certificate", "browser", "options"];

export function SetupView(props: {
  detail: ProjectDetail;
  proxy: ProxyStatus | null;
  /** The proxy changed here; the shell re-reads its status. */
  onProxyChanged: (status: ProxyStatus) => void;
  onAddRule: (rule: ScopeRuleInput) => Promise<void>;
  onSaveSettings: (id: ProjectDetail["project"]["id"], settings: ProjectSettings) => Promise<void>;
  onOpenScope: () => void;
  /** Leaves setup for the project's live traffic. */
  onDone: () => void;
}) {
  const { detail, proxy } = props;
  const projectId = detail.project.id;
  const [step, setStep] = useState<SetupStepId>("scope");
  const { root: panelRef, focusNext } = useFocusNext<HTMLElement>();
  const [ca, setCa] = useState<CaStatus | null>(null);
  const [caError, setCaError] = useState<string | null>(null);

  const readCa = () =>
    caStatus().then(setCa, (err: unknown) => setCaError(formatError(err)));
  useEffect(() => {
    let cancelled = false;
    caStatus().then(
      (status) => {
        if (!cancelled) setCa(status);
      },
      (err: unknown) => {
        if (!cancelled) setCaError(formatError(err));
      },
    );
    return () => {
      cancelled = true;
    };
  }, []);

  const includes = detail.rules.filter((r) => r.rule.action === "include");
  const firstTarget = includes[0]?.rule ?? null;
  const done: Record<SetupStepId, boolean | null> = {
    scope: includes.length > 0,
    proxy: proxy === null ? null : proxy.running,
    certificate: ca === null ? null : ca.state === "unlocked",
    browser: null,
    options: null,
  };
  const index = ORDER.indexOf(step);
  const next = ORDER[index + 1];

  return (
    <div className="view-container setup">
      <header className="view-header">
        <div>
          <h1>Set up {visibleName(detail.project.name)}</h1>
          <p className="view-sub">
            Optional. Take the steps in any order, skip any of them, and come back from the Dashboard,
            Settings or Ctrl K.
          </p>
        </div>
        <button type="button" className="btn" onClick={props.onDone}>
          Close setup
        </button>
      </header>

      <div className="setup-body">
        <nav className="setup-steps" aria-label="Setup steps">
          <ol>
            {ORDER.map((id, i) => (
              <li key={id}>
                <button
                  type="button"
                  className="setup-step"
                  aria-current={id === step ? "step" : undefined}
                  onClick={() => setStep(id)}
                >
                  <span className={`setup-step-mark ${done[id] === true ? "is-done" : ""}`} aria-hidden="true">
                    {done[id] === true ? <Icon name="check" size={12} /> : i + 1}
                  </span>
                  <span className="setup-step-label">{STEP_TITLES[id]}</span>
                  {done[id] === true && <span className="sr-only">, done</span>}
                </button>
              </li>
            ))}
          </ol>
        </nav>

        <section ref={panelRef} className="setup-panel" aria-labelledby="setup-step-title">
          <h2 id="setup-step-title" tabIndex={-1}>
            {STEP_TITLES[step]}
          </h2>
          {step === "scope" && (
            <ScopeStep detail={detail} onAddRule={props.onAddRule} onOpenScope={props.onOpenScope} />
          )}
          {step === "proxy" && (
            <ProxyStep projectId={projectId} proxy={proxy} onChanged={props.onProxyChanged} />
          )}
          {step === "certificate" && (
            <CertificateStep
              ca={ca}
              error={caError}
              onChanged={(status) => {
                setCa(status);
                setCaError(null);
              }}
              onError={setCaError}
              onRefresh={() => void readCa()}
            />
          )}
          {step === "browser" && (
            <Explained
              text={
                <>
                  Each browser Aegis opens has its own profile: the proxy is set, HTTP/3 is off and only that
                  profile trusts the certificate. Your own browsers are never changed.
                  {firstTarget !== null ? " It opens on your first target." : " Add a target first to open on it."}
                </>
              }
            >
              <BrowserLauncher
                projectId={projectId}
                url={firstTarget !== null ? ruleUrl(firstTarget) : null}
                proxyRunning={proxy?.running === true}
              />
            </Explained>
          )}
          {step === "options" && (
            <Explained text="How hard Aegis's own tools may push the targets in this project. The proxy passes the browser's own pace through.">
              <LimitsSection detail={detail} onSaveSettings={props.onSaveSettings} />
            </Explained>
          )}

          <div className="setup-nav">
            {next !== undefined ? (
              <>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    // The panel's content is replaced; the reader starts at its heading.
                    focusNext("#setup-step-title");
                    setStep(next);
                  }}
                >
                  Next: {STEP_TITLES[next]}
                </button>
                <button type="button" className="btn btn-ghost" onClick={props.onDone}>
                  Skip the rest
                </button>
              </>
            ) : (
              <button type="button" className="btn btn-primary" onClick={props.onDone}>
                Go to traffic
              </button>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

function Explained(props: { text: ReactNode; children: ReactNode }) {
  return (
    <>
      <p className="setup-text">{props.text}</p>
      {props.children}
    </>
  );
}

function ScopeStep(props: {
  detail: ProjectDetail;
  onAddRule: (rule: ScopeRuleInput) => Promise<void>;
  onOpenScope: () => void;
}) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const add = async (e: FormEvent) => {
    e.preventDefault();
    const parsed = parseTarget(text);
    if ("error" in parsed) {
      setError(parsed.error);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await props.onAddRule(parsed.rule);
      setText("");
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };
  const rules = props.detail.rules;
  return (
    <>
      <p className="setup-text">
        Aegis's tools send only to these targets, and the proxy records only their traffic. Add each one you are
        authorised to test.
      </p>
      <form className="setup-inline" onSubmit={(e) => void add(e)}>
        <label className="sr-only" htmlFor="setup-target">
          Target to add
        </label>
        <input
          id="setup-target"
          className="text-input mono grow"
          value={text}
          spellCheck={false}
          autoCapitalize="off"
          aria-describedby="setup-target-hint"
          onChange={(e) => setText(e.target.value)}
        />
        <button type="submit" className="btn btn-primary" disabled={busy || text.trim() === ""}>
          Add target
        </button>
      </form>
      <span id="setup-target-hint" className="field-hint">
        A host, an address or a URL; start it with *. to include subdomains.
      </span>
      {error !== null && (
        <p className="notice notice-error" role="alert">
          {error}
        </p>
      )}
      {rules.length === 0 ? (
        <p className="muted">No targets yet.</p>
      ) : (
        <ul className="eng-list" aria-label="Scope rules">
          {rules.map((r) => (
            <li key={r.id}>
              <span className={`badge ${r.rule.action === "include" ? "" : "badge-caution"}`}>
                {r.rule.action === "include" ? "Include" : "Exclude"}
              </span>
              <span className="eng-url mono">
                {r.rule.host_kind === "subdomains" ? "*." : ""}
                {visibleText(r.rule.host)}
                {r.rule.port !== null ? `:${r.rule.port}` : ""}
                {visibleText(r.rule.path_prefix ?? "")}
              </span>
              <span className="muted">{r.rule.scheme ?? "http and https"}</span>
            </li>
          ))}
        </ul>
      )}
      <button type="button" className="btn-link" onClick={props.onOpenScope}>
        Exclusions, address ranges and checks: open the full scope editor
      </button>
    </>
  );
}

function ProxyStep(props: {
  projectId: ProjectDetail["project"]["id"];
  proxy: ProxyStatus | null;
  onChanged: (status: ProxyStatus) => void;
}) {
  const [portText, setPortText] = useState("8080");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const running = props.proxy?.running === true;
  const port = Number(portText);
  const portValid = /^\d+$/.test(portText) && port >= 1 && port <= 65535;
  const act = async (work: () => Promise<ProxyStatus>) => {
    setBusy(true);
    setError(null);
    try {
      props.onChanged(await work());
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <p className="setup-text">
        The proxy listens on this computer only (127.0.0.1). It starts by itself once a target is in scope; here you
        can choose its port.
      </p>
      <p className="setup-status">
        <span className={`engagement-dot ${running ? "is-on" : ""}`} aria-hidden="true" />
        {props.proxy === null
          ? "Reading the proxy's state…"
          : running
            ? `Listening on ${props.proxy.address ?? "127.0.0.1"}`
            : "Not listening"}
      </p>
      <div className="setup-inline">
        <label className="form-label" htmlFor="setup-port">
          Port on 127.0.0.1
        </label>
        <input
          id="setup-port"
          className="text-input mono setup-port"
          inputMode="numeric"
          value={portText}
          disabled={running}
          onChange={(e) => setPortText(e.target.value.trim())}
        />
        {running ? (
          <button type="button" className="btn" disabled={busy} onClick={() => void act(() => proxyStop(props.projectId))}>
            Stop proxy
          </button>
        ) : (
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || !portValid}
            onClick={() => void act(() => proxyStart(props.projectId, port))}
          >
            Start proxy
          </button>
        )}
      </div>
      {!portValid && <span className="field-hint">The port must be a number from 1 to 65535.</span>}
      {error !== null && (
        <p className="notice notice-error" role="alert">
          {error}
        </p>
      )}
    </>
  );
}

function CertificateStep(props: {
  ca: CaStatus | null;
  error: string | null;
  onChanged: (status: CaStatus) => void;
  onError: (message: string) => void;
  onRefresh: () => void;
}) {
  const [protect, setProtect] = useState<"keyring" | "passphrase">("keyring");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const act = async (work: () => Promise<CaStatus>) => {
    setBusy(true);
    try {
      props.onChanged(await work());
    } catch (err: unknown) {
      props.onError(formatError(err));
    } finally {
      setBusy(false);
    }
  };
  const ca = props.ca;
  return (
    <>
      <p className="setup-text">
        Aegis signs a certificate for each HTTPS site with this authority, so it can read in-scope HTTPS. Only the
        browsers Aegis opens trust it; your system and your own browsers never do.
      </p>
      {ca === null && props.error === null && <p className="muted">Reading the certificate's state…</p>}
      {ca?.state === "unlocked" && (
        <p className="setup-status">
          <Icon name="check" size={14} /> Ready, kept {ca.protection === "passphrase" ? "in a passphrase-sealed file" : "in the desktop keyring"}.
        </p>
      )}
      {ca?.state === "locked" && (
        <div className="setup-inline">
          {ca.protection === "passphrase" && (
            <>
              <label className="form-label" htmlFor="setup-unlock">
                Passphrase
              </label>
              <input
                id="setup-unlock"
                type="password"
                className="text-input"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
              />
            </>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || (ca.protection === "passphrase" && passphrase === "")}
            onClick={() => void act(() => caUnlock(ca.protection === "passphrase" ? passphrase : null))}
          >
            Unlock
          </button>
        </div>
      )}
      {ca?.state === "missing" && (
        <>
          <fieldset className="setup-choice">
            <legend className="form-label">Protect the private key with</legend>
            <label className="checkbox-label">
              <input type="radio" name="setup-protect" checked={protect === "keyring"} onChange={() => setProtect("keyring")} />
              The desktop keyring, unlocked when you sign in
            </label>
            <label className="checkbox-label">
              <input
                type="radio"
                name="setup-protect"
                checked={protect === "passphrase"}
                onChange={() => setProtect("passphrase")}
              />
              A passphrase, asked for each time Aegis starts
            </label>
          </fieldset>
          {protect === "passphrase" && (
            <div className="form-field">
              <label className="form-label" htmlFor="setup-passphrase">
                Passphrase
              </label>
              <input
                id="setup-passphrase"
                type="password"
                className="text-input"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
              />
            </div>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || (protect === "passphrase" && passphrase === "")}
            onClick={() => void act(() => caCreate(protect === "passphrase" ? passphrase : null))}
          >
            Create certificate
          </button>
        </>
      )}
      {props.error !== null && (
        <p className="notice notice-error" role="alert">
          {props.error}{" "}
          <button type="button" className="btn-link" onClick={props.onRefresh}>
            Check again
          </button>
        </p>
      )}
    </>
  );
}
