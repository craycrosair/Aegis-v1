// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { formatError } from "../App";
import {
  browserOpen,
  browserRemoveTrust,
  browserStatus,
  caCreate,
  caDelete,
  caLock,
  caStatus,
  caUnlock,
  DEFAULT_PROXY_PORT,
  proxyStart,
  proxyStatus,
  proxyStop,
} from "../api";
import type { BrowserKind } from "../bindings/BrowserKind";
import type { BrowserStatus } from "../bindings/BrowserStatus";
import type { CaStatus } from "../bindings/CaStatus";
import type { ProjectId } from "../bindings/ProjectId";
import type { ProxyStatus } from "../bindings/ProxyStatus";
import { Hint } from "../ui/primitives";
import { useFocusNext } from "../ui/useFocusNext";
import { parsePort, visibleText } from "./text";

const STATUS_POLL_MS = 1000;
const MIN_PASSPHRASE = 12;
const BROWSER_NAMES: Record<BrowserKind, string> = {
  firefox: "Firefox ESR",
  chromium: "Chromium",
};
const BROWSER_PACKAGES: Record<BrowserKind, string> = {
  firefox: "firefox-esr",
  chromium: "chromium",
};

function ErrorNotice({ message }: { message: string | null }) {
  if (message === null) return null;
  return (
    <div className="notice notice-error section-alert" role="alert">
      <span className="status-mark status-mark-error" aria-hidden="true" />
      <span>{message}</span>
    </div>
  );
}

function formatDate(rfc3339: string | null): string {
  if (rfc3339 === null) return "";
  const d = new Date(rfc3339);
  return Number.isNaN(d.getTime()) ? rfc3339 : d.toLocaleDateString(undefined, { dateStyle: "medium" });
}

/** The interception certificate authority, shared by every project. */
function CaSection({ ca, onChange }: { ca: CaStatus | null; onChange: (ca: CaStatus) => void }) {
  const [useKeyring, setUseKeyring] = useState(true);
  const [passphrase, setPassphrase] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showPem, setShowPem] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteText, setDeleteText] = useState("");
  // Each state replaces the form that had focus; its own first control takes it.
  const { root, focusNext } = useFocusNext<HTMLElement>();
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const run = async (action: () => Promise<CaStatus>) => {
    setBusy(true);
    setError(null);
    try {
      const next = await action();
      if (!mounted.current) return;
      setPassphrase("");
      setConfirm("");
      setDeleting(false);
      setDeleteText("");
      focusNext("#ca-unlock", "[data-ca-primary]");
      onChange(next);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const create = (e: FormEvent) => {
    e.preventDefault();
    if (!useKeyring) {
      if (passphrase.length < MIN_PASSPHRASE) {
        setError(`The passphrase needs at least ${MIN_PASSPHRASE} characters.`);
        return;
      }
      if (passphrase !== confirm) {
        setError("The two passphrases differ.");
        return;
      }
    }
    void run(() => caCreate(useKeyring ? null : passphrase));
  };

  const cancelDelete = () => {
    focusNext("[data-ca-delete]");
    setDeleting(false);
    setDeleteText("");
  };

  const unlock = (e: FormEvent) => {
    e.preventDefault();
    void run(() => caUnlock(ca?.protection === "passphrase" ? passphrase : null));
  };

  return (
    <section ref={root} className="section" aria-labelledby="section-ca">
      <h2 id="section-ca">Interception certificate</h2>
      <Hint>
        Aegis signs a certificate for each HTTPS site with this certificate authority, so
        it can read the traffic. Only the browsers Aegis opens trust it; your system and
        your own browsers never do.
      </Hint>
      <ErrorNotice message={error} />
      {ca === null && <p className="muted">Reading the certificate…</p>}

      {ca?.state === "missing" && (
        <form className="form-panel" onSubmit={create} noValidate>
          <p>No certificate exists yet. HTTPS can be intercepted once one is created.</p>
          <fieldset className="form-fieldset">
            <legend className="form-label">Protect the private key with</legend>
            <label className="checkbox-label">
              <input
                type="radio"
                name="ca-protection"
                checked={useKeyring}
                onChange={() => setUseKeyring(true)}
              />
              The desktop keyring (unlocked when you sign in)
            </label>
            <label className="checkbox-label">
              <input
                type="radio"
                name="ca-protection"
                checked={!useKeyring}
                onChange={() => setUseKeyring(false)}
              />
              A passphrase (asked for each time Aegis starts)
            </label>
          </fieldset>
          {!useKeyring && (
            <div className="form-grid">
              <div className="form-field">
                <label className="form-label" htmlFor="ca-pass">
                  Passphrase
                </label>
                <input
                  id="ca-pass"
                  className="text-input"
                  type="password"
                  autoComplete="new-password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                />
                <span className="field-hint">At least {MIN_PASSPHRASE} characters.</span>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="ca-pass-confirm">
                  Repeat passphrase
                </label>
                <input
                  id="ca-pass-confirm"
                  className="text-input"
                  type="password"
                  autoComplete="new-password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                />
              </div>
            </div>
          )}
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" data-ca-primary="" disabled={busy}>
              {busy ? "Creating…" : "Create certificate"}
            </button>
          </div>
        </form>
      )}

      {ca?.state === "locked" && (
        <form className="form-panel" onSubmit={unlock} noValidate>
          <p>
            The certificate is locked, so HTTPS passes through without being read.
            {ca.protection === "passphrase"
              ? " Enter its passphrase to unlock it."
              : " Unlock it from the desktop keyring."}
          </p>
          {ca.protection === "passphrase" && (
            <div className="form-field">
              <label className="form-label" htmlFor="ca-unlock">
                Passphrase
              </label>
              <input
                id="ca-unlock"
                className="text-input"
                type="password"
                autoComplete="current-password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
              />
            </div>
          )}
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" data-ca-primary="" disabled={busy}>
              {busy ? "Unlocking…" : "Unlock"}
            </button>
          </div>
        </form>
      )}

      {ca?.state === "unlocked" && (
        <>
          <dl className="kv-list">
            <div className="kv-row">
              <dt>State</dt>
              <dd>
                <span className="badge badge-include">Unlocked</span>
              </dd>
            </div>
            <div className="kv-row">
              <dt>Name</dt>
              <dd>{ca.subject}</dd>
            </div>
            <div className="kv-row">
              <dt>SHA-256</dt>
              <dd className="mono">{ca.fingerprint}</dd>
            </div>
            <div className="kv-row">
              <dt>Valid</dt>
              <dd>
                {formatDate(ca.not_before)} to {formatDate(ca.not_after)}
              </dd>
            </div>
            <div className="kv-row">
              <dt>Key kept in</dt>
              <dd>{ca.protection === "passphrase" ? "Passphrase-sealed file" : "Desktop keyring"}</dd>
            </div>
          </dl>
          <div className="form-actions form-actions-start">
            <button type="button" className="btn" data-ca-primary="" disabled={busy} onClick={() => void run(caLock)}>
              Lock
            </button>
            <button
              type="button"
              className="btn"
              aria-expanded={showPem}
              onClick={() => setShowPem((v) => !v)}
            >
              {showPem ? "Hide certificate" : "Show certificate"}
            </button>
            <button
              type="button"
              className="btn btn-danger"
              data-ca-delete=""
              disabled={busy}
              onClick={() => {
                focusNext("#ca-delete-confirm");
                setDeleting(true);
              }}
            >
              Delete certificate
            </button>
          </div>
          {showPem && ca.root_pem !== null && (
            <pre className="code-block pem" aria-label="Certificate in PEM form" tabIndex={0}>
              <code>{ca.root_pem}</code>
            </pre>
          )}
          {deleting && (
            <div
              className="confirm-box"
              role="group"
              aria-label="Delete certificate"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  cancelDelete();
                }
              }}
            >
              <p>
                This deletes the certificate and its key, and the Aegis browsers stop
                trusting it. Sites stay readable only after a new certificate is created.
                Type <strong>delete</strong> to confirm.
              </p>
              <div className="inline-confirm">
                <label className="sr-only" htmlFor="ca-delete-confirm">
                  Type delete to confirm
                </label>
                <input
                  id="ca-delete-confirm"
                  className="text-input confirm-input"
                  value={deleteText}
                  onChange={(e) => setDeleteText(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && deleteText === "delete" && !busy) {
                      e.preventDefault();
                      void run(caDelete);
                    }
                  }}
                />
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={busy || deleteText !== "delete"}
                  onClick={() => void run(caDelete)}
                >
                  Delete
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={cancelDelete}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function ListenerSection(props: {
  projectId: ProjectId;
  status: ProxyStatus | null;
  onChange: (s: ProxyStatus) => void;
}) {
  const { projectId, status, onChange } = props;
  const [portText, setPortText] = useState(String(DEFAULT_PROXY_PORT));
  // Start becomes Stop and back; focus follows to the control that replaced it.
  const { root, focusNext } = useFocusNext<HTMLElement>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const start = async (e: FormEvent) => {
    e.preventDefault();
    const port = parsePort(portText);
    if (port === null) {
      setError("The port must be a number from 1 to 65535.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const next = await proxyStart(projectId, port);
      focusNext("[data-proxy-stop]");
      onChange(next);
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    setError(null);
    try {
      const next = await proxyStop(projectId);
      focusNext("#proxy-port");
      onChange(next);
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section ref={root} className="section" aria-labelledby="section-listener">
      <h2 id="section-listener">Proxy listener</h2>
      <Hint>
        The proxy listens on this computer only (127.0.0.1). In-scope traffic is
        decrypted, recorded and shown in this project. Traffic to hosts outside the
        scope still passes through, so browsing keeps working, but it is not recorded
        or shown, and HTTPS to those hosts is not decrypted.
      </Hint>
      <ErrorNotice message={error} />
      {status?.problem != null && (
        <div className="notice notice-error section-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{visibleText(status.problem)}</span>
        </div>
      )}
      {status?.running === true && status.ca_needed && (
        <div className="notice section-alert" role="status">
          HTTPS passes through unread until the interception certificate is created and
          unlocked.
        </div>
      )}
      {status?.running === true ? (
        <div className="form-panel notice-inline">
          <span>
            <span className="status-mark status-mark-listening" aria-hidden="true" /> Listening
            on <span className="mono">{status.address}</span>
          </span>
          <button type="button" className="btn" data-proxy-stop="" disabled={busy} onClick={() => void stop()}>
            Stop proxy
          </button>
        </div>
      ) : (
        <form className="form-panel notice-inline" onSubmit={(e) => void start(e)} noValidate>
          <div className="inline-confirm">
            <label className="form-label" htmlFor="proxy-port">
              Port on 127.0.0.1
            </label>
            <input
              id="proxy-port"
              className="text-input port-input"
              inputMode="numeric"
              value={portText}
              onChange={(e) => setPortText(e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy || status === null}>
            {busy ? "Starting…" : "Start proxy"}
          </button>
        </form>
      )}
    </section>
  );
}

function BrowsersSection(props: {
  projectId: ProjectId;
  proxyRunning: boolean;
  ca: CaStatus | null;
}) {
  const { projectId, proxyRunning, ca } = props;
  const [browsers, setBrowsers] = useState<BrowserStatus[] | null>(null);
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = () => {
      browserStatus().then(
        (list) => {
          if (!cancelled) setBrowsers(list);
        },
        (err: unknown) => {
          if (!cancelled) setError(formatError(err));
        },
      );
    };
    load();
    const timer = window.setInterval(load, STATUS_POLL_MS * 2);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [ca?.state, ca?.fingerprint]);

  const open = async (kind: BrowserKind) => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      setBrowsers(await browserOpen(projectId, kind, url.trim() === "" ? null : url.trim()));
      setDone(`${BROWSER_NAMES[kind]} started.`);
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const removeTrust = async () => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      setBrowsers(await browserRemoveTrust());
      setDone("The Aegis browser profiles no longer trust the certificate.");
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const anyTrusts = browsers?.some((b) => b.trusts_ca) ?? false;

  return (
    <section className="section" aria-labelledby="section-browsers">
      <h2 id="section-browsers">Browsers</h2>
      <Hint>
        Each browser opens with its own Aegis profile: the proxy is set, HTTP/3 is off,
        and the certificate is trusted in that profile only.
      </Hint>
      <ErrorNotice message={error} />
      {done !== null && (
        <div className="notice notice-ok section-alert" role="status">
          {done}
        </div>
      )}
      {!proxyRunning && <p className="muted">Start the proxy to open a browser.</p>}
      {proxyRunning && ca?.state !== "unlocked" && (
        <p className="muted">
          Without an unlocked certificate the browsers can load HTTPS sites, but Aegis
          cannot read them.
        </p>
      )}
      <div className="form-panel">
        <div className="form-field">
          <label className="form-label" htmlFor="browser-url">
            Start page (optional)
          </label>
          <input
            id="browser-url"
            className="text-input"
            type="url"
            placeholder="https://"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </div>
        {browsers === null ? (
          <p className="muted">Looking for browsers…</p>
        ) : (
          <table className="data-table browser-table">
            <thead>
              <tr>
                <th scope="col">Browser</th>
                <th scope="col">Program</th>
                <th scope="col">Certificate</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {browsers.map((b) => (
                <tr key={b.kind}>
                  <td>{BROWSER_NAMES[b.kind]}</td>
                  <td className="mono cell-clip">
                    {b.executable ?? (
                      <span className="muted">
                        Not installed. Install the {BROWSER_PACKAGES[b.kind]} package.
                      </span>
                    )}
                  </td>
                  <td>{b.trusts_ca ? "Trusted in its profile" : "Not trusted"}</td>
                  <td className="cell-actions">
                    {b.running ? (
                      <span className="badge">Running</span>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy || !proxyRunning || b.executable === null}
                        onClick={() => void open(b.kind)}
                      >
                        Open {BROWSER_NAMES[b.kind]}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="form-actions form-actions-start">
          <button
            type="button"
            className="btn"
            disabled={busy || !anyTrusts}
            onClick={() => void removeTrust()}
          >
            Remove certificate trust from the Aegis browsers
          </button>
        </div>
      </div>
    </section>
  );
}

export function ProxyView({ projectId }: { projectId: ProjectId }) {
  const [ca, setCa] = useState<CaStatus | null>(null);
  const [status, setStatus] = useState<ProxyStatus | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const refreshCa = useCallback(() => {
    caStatus().then(setCa, (err: unknown) => setLoadError(formatError(err)));
  }, []);

  useEffect(() => {
    refreshCa();
  }, [refreshCa]);

  useEffect(() => {
    let cancelled = false;
    const load = () => {
      proxyStatus(projectId).then(
        (s) => {
          if (!cancelled) setStatus(s);
        },
        (err: unknown) => {
          if (!cancelled) setLoadError(formatError(err));
        },
      );
    };
    load();
    const timer = window.setInterval(load, STATUS_POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [projectId]);

  return (
    <div className="view-container">
      <header className="view-header">
        <div>
          <h1>Proxy</h1>
          <p className="view-sub">Certificate, listener and browsers for this project.</p>
        </div>
      </header>
      <ErrorNotice message={loadError} />
      <CaSection ca={ca} onChange={setCa} />
      <ListenerSection projectId={projectId} status={status} onChange={setStatus} />
      <BrowsersSection projectId={projectId} proxyRunning={status?.running === true} ca={ca} />
    </div>
  );
}
