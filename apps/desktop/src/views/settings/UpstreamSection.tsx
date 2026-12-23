// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Upstream proxies and the rules that choose them (ADR-0044). The engine
// checks every value again; this form only collects them and says plainly
// what an upstream does and does not change.
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { formatError } from "../../App";
import {
  upstreamProxyDelete,
  upstreamProxySave,
  upstreamRulesSet,
  upstreamSettings,
} from "../../api";
import type { ProjectId } from "../../bindings/ProjectId";
import type { UpstreamCredentialChange } from "../../bindings/UpstreamCredentialChange";
import type { UpstreamHostMatch } from "../../bindings/UpstreamHostMatch";
import type { UpstreamKind } from "../../bindings/UpstreamKind";
import type { UpstreamProxy } from "../../bindings/UpstreamProxy";
import type { UpstreamRuleInput } from "../../bindings/UpstreamRuleInput";
import type { UpstreamSettings } from "../../bindings/UpstreamSettings";
import { visibleText, visibleName } from "../../tools/text";
import { UPSTREAM_KIND_LABELS, upstreamAddress } from "../../upstreams";

const MATCH_LABELS: Record<UpstreamHostMatch, string> = {
  any: "Every host",
  exact: "This host",
  domain: "This domain and below",
};

type CredentialMode = "keep" | "set" | "clear";

interface ProxyForm {
  id: number | null;
  name: string;
  kind: UpstreamKind;
  host: string;
  port: string;
  cleartext: boolean;
  hadCredentials: boolean;
  /** Where the saved upstream is, to tell when it moves. */
  saved: { kind: UpstreamKind; host: string; port: string } | null;
  mode: CredentialMode;
  user: string;
  password: string;
}

const EMPTY_FORM: ProxyForm = {
  id: null,
  name: "",
  kind: "socks5",
  host: "",
  port: "",
  cleartext: false,
  hadCredentials: false,
  saved: null,
  mode: "keep",
  user: "",
  password: "",
};

function formOf(proxy: UpstreamProxy): ProxyForm {
  return {
    id: proxy.id,
    name: proxy.proxy.name,
    kind: proxy.proxy.kind,
    host: proxy.proxy.host,
    port: String(proxy.proxy.port),
    cleartext: proxy.proxy.allow_cleartext_credentials,
    hadCredentials: proxy.has_credentials,
    saved: { kind: proxy.proxy.kind, host: proxy.proxy.host, port: String(proxy.proxy.port) },
    mode: "keep",
    user: "",
    password: "",
  };
}

/** A rule as edited: the port as typed. */
interface RuleRow {
  key: number;
  host_match: UpstreamHostMatch;
  host: string;
  port: string;
  upstream: number | null;
  enabled: boolean;
}

let nextKey = 1;
function rowOf(rule: UpstreamRuleInput): RuleRow {
  return {
    key: nextKey++,
    host_match: rule.host_match,
    host: rule.host,
    port: rule.port === null ? "" : String(rule.port),
    upstream: rule.upstream,
    enabled: rule.enabled,
  };
}

/**
 * A stored password belongs to the upstream it was entered for: once the
 * host, port or kind changes it cannot be kept (the engine refuses too).
 */
export function upstreamMoved(form: Pick<ProxyForm, "kind" | "host" | "port" | "saved">): boolean {
  if (form.saved === null) return false;
  return (
    form.saved.kind !== form.kind ||
    form.saved.host.trim().toLowerCase() !== form.host.trim().toLowerCase() ||
    Number(form.saved.port) !== Number(form.port.trim())
  );
}

function describeProxy(proxy: UpstreamProxy): string {
  const parts = [`${UPSTREAM_KIND_LABELS[proxy.proxy.kind]}, ${upstreamAddress(proxy.proxy)}`];
  if (proxy.has_credentials) parts.push("user name and password in the keyring");
  if (proxy.proxy.allow_cleartext_credentials) parts.push("password may be sent unencrypted");
  return visibleText(parts.join("; "));
}

export function UpstreamSection({ projectId }: { projectId: ProjectId }) {
  const [settings, setSettings] = useState<UpstreamSettings | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [form, setForm] = useState<ProxyForm | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [rules, setRules] = useState<RuleRow[]>([]);
  const [rulesError, setRulesError] = useState<string | null>(null);
  const [rulesSaved, setRulesSaved] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const current = useRef(projectId);
  // Rules changed here and not saved yet: reading the proxies again must not
  // put the saved rules over them.
  const rulesEdited = useRef(false);

  const load = useCallback(() => {
    const asked = projectId;
    upstreamSettings(asked).then(
      (loaded) => {
        if (current.current !== asked) return;
        setSettings(loaded);
        if (!rulesEdited.current) setRules(loaded.rules.map(rowOf));
        setLoadError(null);
      },
      (err: unknown) => {
        if (current.current !== asked) return;
        setLoadError(formatError(err));
      },
    );
  }, [projectId]);

  // The parent keys this section by project, so a new project starts fresh.
  useEffect(() => {
    current.current = projectId;
    load();
  }, [projectId, load]);

  const proxies = settings?.proxies ?? [];
  /** An unsaved rule whose proxy has been deleted since. */
  const gone = (row: RuleRow): boolean =>
    row.upstream !== null && !proxies.some((p) => p.id === row.upstream);

  const submitProxy = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (form === null) return;
    setFormError(null);
    const port = Number(form.port.trim());
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setFormError("Enter a port from 1 to 65535.");
      return;
    }
    const mode = form.hadCredentials && upstreamMoved(form) && form.mode === "keep" ? "set" : form.mode;
    let credentials: UpstreamCredentialChange = { action: "keep" };
    if (mode === "set") {
      if (form.user === "" || form.password === "") {
        setFormError("Enter both the user name and the password, or choose not to use one.");
        return;
      }
      credentials = { action: "set", user: form.user, password: form.password };
    } else if (mode === "clear") {
      credentials = { action: "clear" };
    }
    setSaving(true);
    const asked = projectId;
    try {
      await upstreamProxySave(
        asked,
        form.id,
        {
          name: form.name,
          kind: form.kind,
          host: form.host,
          port,
          allow_cleartext_credentials: form.kind !== "https" && form.cleartext,
        },
        credentials,
      );
      if (current.current !== asked) return;
      setForm(null);
      setNotice("Upstream proxy saved. Connections made before the change were closed.");
      load();
    } catch (err: unknown) {
      if (current.current !== asked) return;
      setFormError(formatError(err));
      // A password the keyring refused still leaves the proxy saved.
      load();
    } finally {
      if (current.current === asked) setSaving(false);
    }
  };

  const deleteProxy = async (proxy: UpstreamProxy) => {
    const asked = projectId;
    setNotice(null);
    try {
      await upstreamProxyDelete(asked, proxy.id);
      if (current.current !== asked) return;
      setNotice(`Deleted ${visibleName(proxy.proxy.name)}.`);
      load();
    } catch (err: unknown) {
      if (current.current !== asked) return;
      setNotice(formatError(err));
    }
  };

  const saveRules = async () => {
    setRulesError(null);
    setRulesSaved(false);
    const out: UpstreamRuleInput[] = [];
    for (const [i, row] of rules.entries()) {
      let port: number | null = null;
      if (row.port.trim() !== "") {
        port = Number(row.port.trim());
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          setRulesError(`Rule ${i + 1}: enter a port from 1 to 65535, or leave it empty for any port.`);
          return;
        }
      }
      // Never turned into "Directly" on its own: that would send traffic
      // around the proxy the operator chose.
      if (gone(row)) {
        setRulesError(`Rule ${i + 1}: its proxy was deleted. Choose where the rule goes.`);
        return;
      }
      out.push({
        host_match: row.host_match,
        host: row.host_match === "any" ? "" : row.host,
        port,
        upstream: row.upstream,
        enabled: row.enabled,
      });
    }
    const asked = projectId;
    try {
      const saved = await upstreamRulesSet(asked, out);
      if (current.current !== asked) return;
      rulesEdited.current = false;
      setRules(saved.map(rowOf));
      setSettings((prev) => (prev === null ? prev : { ...prev, rules: saved }));
      setRulesSaved(true);
    } catch (err: unknown) {
      if (current.current !== asked) return;
      setRulesError(formatError(err));
    }
  };

  const updateRule = (key: number, change: Partial<RuleRow>) => {
    rulesEdited.current = true;
    setRulesSaved(false);
    setRules((prev) => prev.map((r) => (r.key === key ? { ...r, ...change } : r)));
  };

  const moveRule = (index: number, by: -1 | 1) => {
    rulesEdited.current = true;
    setRulesSaved(false);
    setRules((prev) => {
      const next = [...prev];
      const [row] = next.splice(index, 1);
      if (row !== undefined) next.splice(index + by, 0, row);
      return next;
    });
  };

  return (
    <div className="settings-stack">
      <p className="muted">
        An upstream proxy carries this project&apos;s traffic to its targets: the proxy,
        Repeater, Intruder, the scanner, Crawl, Sequencer, WebSocket replay and session macros,
        and out-of-scope browser traffic too. Rules choose which hosts use which upstream; they
        never change what scope allows.
      </p>
      <ul className="muted upstream-facts">
        <li>
          Aegis still looks up every target name on this computer and checks its address against
          scope. The upstream is asked for that exact address and never resolves names, so this
          computer&apos;s resolver and network see every name, even through a SOCKS jump host. A
          target that only the upstream&apos;s network can resolve does not work.
        </li>
        <li>TLS to each target is still verified end to end against the target&apos;s name.</li>
        <li>
          Requests that Aelo or an agent proposes and you approve use these proxies too. Each
          approval card shows the route. If a change here would send a waiting card another way,
          that card ends and nothing is sent.
        </li>
        <li>
          Aelo&apos;s model calls and the Collaborator poll do not use an upstream proxy; they keep
          their own settings.
        </li>
        <li>
          User names and passwords are kept in the desktop keyring only, never in the project or
          in an export or archive.
        </li>
      </ul>

      {loadError !== null && (
        <div className="notice notice-error section-alert" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{loadError}</span>
        </div>
      )}
      {notice !== null && (
        <p className="muted" role="status">
          {notice}
        </p>
      )}

      <div>
        <h3 className="settings-subsection-title">Upstream proxies</h3>
        {settings !== null && proxies.length === 0 && (
          <p className="muted">No upstream proxy. Every connection goes directly to its target.</p>
        )}
        {proxies.length > 0 && (
          <ul className="upstream-list">
            {proxies.map((proxy) => (
              <li key={proxy.id} className="settings-row">
                <div className="settings-row-text">
                  <strong>{visibleName(proxy.proxy.name)}</strong>
                  <div className="muted">{describeProxy(proxy)}</div>
                </div>
                <div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Edit ${visibleName(proxy.proxy.name)}`}
                    onClick={() => {
                      setFormError(null);
                      setForm(formOf(proxy));
                    }}
                  >
                    Edit
                  </button>{" "}
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    aria-label={`Delete ${visibleName(proxy.proxy.name)}`}
                    onClick={() => void deleteProxy(proxy)}
                  >
                    Delete
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
        {form === null && settings !== null && (
          <button
            type="button"
            className="btn"
            onClick={() => {
              setFormError(null);
              setForm({ ...EMPTY_FORM, mode: "keep" });
            }}
          >
            Add upstream proxy
          </button>
        )}
      </div>

      {form !== null && (
        <form className="form-panel" onSubmit={(e) => void submitProxy(e)} noValidate>
          <h3 className="settings-subsection-title">
            {form.id === null ? "New upstream proxy" : `Edit ${visibleName(form.name)}`}
          </h3>
          {formError !== null && (
            <div className="notice notice-error section-alert" role="alert">
              <span className="status-mark status-mark-error" aria-hidden="true" />
              <span>{formError}</span>
            </div>
          )}
          <div className="form-grid">
            <div className="form-field">
              <label className="form-label" htmlFor="upstream-name">
                Name
              </label>
              <input
                id="upstream-name"
                className="text-input"
                value={form.name}
                maxLength={64}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="upstream-kind">
                Kind
              </label>
              <select
                id="upstream-kind"
                className="text-input"
                value={form.kind}
                onChange={(e) => setForm({ ...form, kind: e.target.value as UpstreamKind })}
              >
                {(Object.keys(UPSTREAM_KIND_LABELS) as UpstreamKind[]).map((kind) => (
                  <option key={kind} value={kind}>
                    {UPSTREAM_KIND_LABELS[kind]}
                  </option>
                ))}
              </select>
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="upstream-host">
                Host <span className="field-hint">(name or IP address, no port)</span>
              </label>
              <input
                id="upstream-host"
                className="text-input mono"
                value={form.host}
                onChange={(e) => setForm({ ...form, host: e.target.value })}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="upstream-port">
                Port
              </label>
              <input
                id="upstream-port"
                type="number"
                min="1"
                max="65535"
                className="text-input mono"
                value={form.port}
                onChange={(e) => setForm({ ...form, port: e.target.value })}
              />
            </div>
          </div>

          <fieldset className="form-fieldset">
            <legend className="settings-subsection-title">User name and password</legend>
            {form.hadCredentials ? (
              <>
                {upstreamMoved(form) ? (
                  <p className="muted" role="status">
                    The host, port or kind changed, so the stored user name and password are not
                    kept for the new upstream. Enter them again, or remove them.
                  </p>
                ) : (
                  <label className="checkbox-label">
                    <input
                      type="radio"
                      name="upstream-credentials"
                      checked={form.mode === "keep"}
                      onChange={() => setForm({ ...form, mode: "keep" })}
                    />
                    <span>Keep the ones in the keyring</span>
                  </label>
                )}
                <label className="checkbox-label">
                  <input
                    type="radio"
                    name="upstream-credentials"
                    checked={form.mode === "set" || (form.mode === "keep" && upstreamMoved(form))}
                    onChange={() => setForm({ ...form, mode: "set" })}
                  />
                  <span>Replace them</span>
                </label>
                <label className="checkbox-label">
                  <input
                    type="radio"
                    name="upstream-credentials"
                    checked={form.mode === "clear"}
                    onChange={() => setForm({ ...form, mode: "clear" })}
                  />
                  <span>Remove them from the keyring</span>
                </label>
              </>
            ) : (
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={form.mode === "set"}
                  onChange={(e) => setForm({ ...form, mode: e.target.checked ? "set" : "keep" })}
                />
                <span>This upstream asks for a user name and password</span>
              </label>
            )}
            {(form.mode === "set" || (form.mode === "keep" && form.hadCredentials && upstreamMoved(form))) && (
              <div className="form-grid">
                <div className="form-field">
                  <label className="form-label" htmlFor="upstream-user">
                    User name
                  </label>
                  <input
                    id="upstream-user"
                    className="text-input"
                    autoComplete="off"
                    value={form.user}
                    onChange={(e) => setForm({ ...form, user: e.target.value })}
                  />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="upstream-password">
                    Password
                  </label>
                  <input
                    id="upstream-password"
                    type="password"
                    className="text-input"
                    autoComplete="new-password"
                    value={form.password}
                    onChange={(e) => setForm({ ...form, password: e.target.value })}
                  />
                </div>
              </div>
            )}
            {form.kind !== "https" && (
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={form.cleartext}
                  aria-describedby="upstream-cleartext-warning"
                  onChange={(e) => setForm({ ...form, cleartext: e.target.checked })}
                />
                <span>
                  Send the user name and password unencrypted to an upstream on another computer{" "}
                  <span id="upstream-cleartext-warning" className="muted">
                    {form.kind === "http" ? "An HTTP" : "A SOCKS5"} proxy receives them in clear
                    text, so anyone on the network between this computer and the proxy can read
                    them. Without this box, Aegis sends them only to a proxy on this computer, and
                    an HTTPS proxy always carries them inside TLS.
                  </span>
                </span>
              </label>
            )}
          </fieldset>

          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? "Saving…" : "Save upstream proxy"}
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => setForm(null)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div>
        <h3 className="settings-subsection-title">Rules</h3>
        <p className="muted">
          Tried in order; the first that matches a target decides. A rule that is off is skipped, and a
          target no rule matches is connected directly.
        </p>
        {rulesError !== null && (
          <div className="notice notice-error section-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>{rulesError}</span>
          </div>
        )}
        {rules.length > 0 && (
          <ol className="upstream-rules">
            {rules.map((row, index) => (
              <li key={row.key} className="settings-row">
                <input
                  type="checkbox"
                  aria-label={`Rule ${index + 1} on`}
                  checked={row.enabled}
                  onChange={(e) => updateRule(row.key, { enabled: e.target.checked })}
                />
                <select
                  className="text-input"
                  aria-label={`Rule ${index + 1} matches`}
                  value={row.host_match}
                  onChange={(e) =>
                    updateRule(row.key, { host_match: e.target.value as UpstreamHostMatch })
                  }
                >
                  {(Object.keys(MATCH_LABELS) as UpstreamHostMatch[]).map((m) => (
                    <option key={m} value={m}>
                      {MATCH_LABELS[m]}
                    </option>
                  ))}
                </select>
                {row.host_match !== "any" && (
                  <input
                    className="text-input mono"
                    aria-label={`Rule ${index + 1} host`}
                    value={row.host}
                    onChange={(e) => updateRule(row.key, { host: e.target.value })}
                  />
                )}
                <input
                  className="text-input mono"
                  aria-label={`Rule ${index + 1} port, empty for any`}
                  inputMode="numeric"
                  value={row.port}
                  onChange={(e) => updateRule(row.key, { port: e.target.value })}
                />
                <select
                  className="text-input"
                  aria-label={`Rule ${index + 1} goes`}
                  value={row.upstream === null ? "" : String(row.upstream)}
                  onChange={(e) =>
                    updateRule(row.key, {
                      upstream: e.target.value === "" ? null : Number(e.target.value),
                    })
                  }
                >
                  {gone(row) && row.upstream !== null && (
                    <option value={String(row.upstream)} disabled>
                      Deleted proxy
                    </option>
                  )}
                  <option value="">Directly</option>
                  {proxies.map((p) => (
                    <option key={p.id} value={String(p.id)}>
                      Through {visibleName(p.proxy.name)}
                    </option>
                  ))}
                </select>
                <span>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    aria-label={`Move rule ${index + 1} up`}
                    disabled={index === 0}
                    onClick={() => moveRule(index, -1)}
                  >
                    Up
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    aria-label={`Move rule ${index + 1} down`}
                    disabled={index === rules.length - 1}
                    onClick={() => moveRule(index, 1)}
                  >
                    Down
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    aria-label={`Remove rule ${index + 1}`}
                    onClick={() => {
                      rulesEdited.current = true;
                      setRulesSaved(false);
                      setRules((prev) => prev.filter((r) => r.key !== row.key));
                    }}
                  >
                    Remove
                  </button>
                </span>
              </li>
            ))}
          </ol>
        )}
        <div className="form-actions">
          <button
            type="button"
            className="btn"
            disabled={settings === null}
            onClick={() => {
              rulesEdited.current = true;
              setRulesSaved(false);
              setRules((prev) => [
                ...prev,
                rowOf({
                  host_match: "any",
                  host: "",
                  port: null,
                  upstream: proxies[0]?.id ?? null,
                  enabled: true,
                }),
              ]);
            }}
          >
            Add rule
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={settings === null}
            onClick={() => void saveRules()}
          >
            Save rules
          </button>
          {rulesSaved && (
            <span className="status-listening" role="status">
              Rules saved. Connections made before the change were closed.
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
