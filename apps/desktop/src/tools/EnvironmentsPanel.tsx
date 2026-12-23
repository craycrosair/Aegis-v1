// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useState, type FormEvent } from "react";
import { formatError } from "../App";
import { envDelete, envSave } from "../api";
import type { EnvVariable } from "../bindings/EnvVariable";
import type { EnvironmentView } from "../bindings/EnvironmentView";
import type { Environments } from "../bindings/Environments";
import type { ProjectId } from "../bindings/ProjectId";
import { Icon } from "../ui/Icon";
import { visibleText, visibleName } from "./text";

/** The same rule the engine uses; anything else between braces is sent as written. */
export const VARIABLE_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const MAX_VARIABLES = 200;

/** Why an environment cannot be saved, or null. */
export function environmentProblem(env: EnvironmentView): string | null {
  if (env.name.trim() === "") return "An environment needs a name.";
  if ([...env.name.trim()].length > 64) return "An environment name can be at most 64 characters.";
  if (env.variables.length > MAX_VARIABLES) return `An environment can hold at most ${MAX_VARIABLES} variables.`;
  const seen = new Set<string>();
  for (const v of env.variables) {
    if (!VARIABLE_NAME.test(v.name)) {
      return `"${visibleText(v.name)}" is not a variable name: start with a letter or _, then use letters, digits, _, - or . (at most 64).`;
    }
    if (seen.has(v.name)) return `Two variables are called "${v.name}".`;
    seen.add(v.name);
    if (new TextEncoder().encode(v.value).length > 64 * 1024) return `The value of "${v.name}" is over 64 KiB.`;
  }
  return null;
}

const blank = (): EnvironmentView => ({ id: 0, name: "", variables: [{ name: "", value: "", secret: false }] });

/** Edits the project's environments. Which one is active is picked in Repeater's toolbar. */
export function EnvironmentsPanel(props: {
  projectId: ProjectId;
  environments: Environments;
  onChanged: (next: Environments) => void;
  onClose: () => void;
}) {
  const { environments } = props;
  const first = environments.environments[0];
  const [editing, setEditing] = useState<EnvironmentView>(first ?? blank());
  const [revealed, setRevealed] = useState<Set<number>>(new Set());
  const [problem, setProblem] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [saved, setSaved] = useState(false);

  const pick = (env: EnvironmentView) => {
    setEditing(env);
    setRevealed(new Set());
    setProblem(null);
    setConfirmDelete(false);
    setSaved(false);
  };

  const setVar = (i: number, change: Partial<EnvVariable>) => {
    setSaved(false);
    setEditing((e) => ({ ...e, variables: e.variables.map((v, j) => (j === i ? { ...v, ...change } : v)) }));
  };

  const save = async (e: FormEvent) => {
    e.preventDefault();
    // Rows left completely empty are dropped rather than refused.
    const env = { ...editing, variables: editing.variables.filter((v) => v.name !== "" || v.value !== "") };
    const why = environmentProblem(env);
    if (why !== null) {
      setProblem(why);
      return;
    }
    setProblem(null);
    setSaving(true);
    try {
      const next = await envSave(props.projectId, env);
      props.onChanged(next);
      const name = env.name.trim();
      const stored = next.environments.find((x) => (env.id !== 0 ? x.id === env.id : x.name === name));
      if (stored !== undefined) setEditing(stored);
      setSaved(true);
    } catch (err: unknown) {
      setProblem(formatError(err));
    } finally {
      setSaving(false);
    }
  };

  const remove = async () => {
    if (editing.id === 0) return;
    try {
      const next = await envDelete(props.projectId, editing.id);
      props.onChanged(next);
      pick(next.environments[0] ?? blank());
    } catch (err: unknown) {
      setProblem(formatError(err));
    }
  };

  return (
    <section className="env-panel ws-alert" aria-labelledby="env-panel-title">
      <div className="env-panel-head">
        <h2 id="env-panel-title">Environments</h2>
        <p className="field-hint">
          Write <code>{"{{name}}"}</code> in the host or the request, and Repeater puts the active environment&apos;s
          value there as it sends. The tab keeps the marker; history keeps what was sent.
        </p>
        <span className="grow" />
        <button type="button" className="btn btn-sm" onClick={props.onClose}>
          Close
        </button>
      </div>
      <div className="env-panel-body">
        <nav aria-label="Environments" className="env-list">
          <ul>
            {environments.environments.map((env) => (
              <li key={env.id}>
                <button
                  type="button"
                  className="tab"
                  aria-pressed={editing.id === env.id}
                  onClick={() => pick(env)}
                >
                  {visibleName(env.name)}
                  {environments.active === env.id ? " (active)" : ""}
                </button>
              </li>
            ))}
          </ul>
          <button type="button" className="btn btn-sm" onClick={() => pick(blank())}>
            <Icon name="plus" size={13} /> New environment
          </button>
        </nav>
        <form className="env-editor" onSubmit={(e) => void save(e)} noValidate>
          <label className="form-field">
            <span className="form-label">Name</span>
            <input
              className="text-input"
              value={editing.name}
              onChange={(e) => {
                setSaved(false);
                setEditing((x) => ({ ...x, name: e.target.value }));
              }}
            />
          </label>
          <table className="data-table env-vars">
            <caption className="sr-only">Variables</caption>
            <thead>
              <tr>
                <th scope="col">Variable</th>
                <th scope="col">Value</th>
                <th scope="col">Secret</th>
                <th scope="col">
                  <span className="sr-only">Remove</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {editing.variables.map((v, i) => {
                const hidden = v.secret && !revealed.has(i);
                const label = v.name === "" ? `variable ${i + 1}` : visibleText(v.name);
                return (
                  <tr key={i}>
                    <td>
                      <input
                        className="text-input mono"
                        aria-label={`Name of variable ${i + 1}`}
                        spellCheck={false}
                        value={v.name}
                        onChange={(e) => setVar(i, { name: e.target.value })}
                      />
                    </td>
                    <td className="env-value">
                      <input
                        className="text-input mono"
                        aria-label={`Value of ${label}`}
                        type={hidden ? "password" : "text"}
                        autoComplete="off"
                        spellCheck={false}
                        value={v.value}
                        onChange={(e) => setVar(i, { value: e.target.value })}
                      />
                      {v.secret && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          aria-pressed={!hidden}
                          onClick={() =>
                            setRevealed((r) => {
                              const n = new Set(r);
                              if (n.has(i)) n.delete(i);
                              else n.add(i);
                              return n;
                            })
                          }
                        >
                          {hidden ? "Show" : "Hide"}
                          <span className="sr-only">{` ${label}`}</span>
                        </button>
                      )}
                    </td>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`${label} is secret`}
                        checked={v.secret}
                        onChange={(e) => setVar(i, { secret: e.target.checked })}
                      />
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm btn-icon"
                        aria-label={`Remove ${label}`}
                        onClick={() => {
                          setSaved(false);
                          setRevealed(new Set());
                          setEditing((x) => ({ ...x, variables: x.variables.filter((_, j) => j !== i) }));
                        }}
                      >
                        <Icon name="close" size={12} />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <div className="form-actions">
            <button
              type="button"
              className="btn btn-sm"
              disabled={editing.variables.length >= MAX_VARIABLES}
              onClick={() =>
                setEditing((x) => ({ ...x, variables: [...x.variables, { name: "", value: "", secret: false }] }))
              }
            >
              <Icon name="plus" size={13} /> Add variable
            </button>
            <span className="grow" />
            {editing.id !== 0 &&
              (confirmDelete ? (
                <>
                  <button type="button" className="btn btn-sm btn-danger" onClick={() => void remove()}>
                    Delete {visibleName(editing.name)}
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => setConfirmDelete(false)}>
                    Keep it
                  </button>
                </>
              ) : (
                <button type="button" className="btn btn-sm" onClick={() => setConfirmDelete(true)}>
                  Delete environment
                </button>
              ))}
            <button type="submit" className="btn btn-sm btn-primary" disabled={saving}>
              {saving ? "Saving…" : "Save environment"}
            </button>
          </div>
          <p role="status" className="muted">
            {saved ? "Saved." : ""}
          </p>
          {problem !== null && (
            <div className="notice notice-error" role="alert">
              {problem}
            </div>
          )}
        </form>
      </div>
    </section>
  );
}
