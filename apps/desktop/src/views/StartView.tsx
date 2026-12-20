// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useState, type FormEvent } from "react";
import { formatError, formatTimestamp, type LoadState } from "../App";
import type { Project } from "../bindings/Project";
import type { ProjectId } from "../bindings/ProjectId";
import type { ScopeRuleInput } from "../bindings/ScopeRuleInput";
import { KiroMascot } from "../kiro/KiroMascot";
import { Icon } from "../ui/Icon";
import { parseTarget } from "../ui/target";

/** Where the workspace opens after the start screen. */
export type Landing = "traffic" | "scope" | "setup";

interface StartViewProps {
  projectsState: LoadState<Project[]>;
  /** The project used last time, if it still exists. */
  lastOpened: ProjectId | null;
  openingProjectId: ProjectId | null;
  /** Opens a project; resolves once it is open. */
  onOpen: (id: ProjectId) => Promise<void>;
  onCreate: (name: string) => Promise<ProjectId>;
  onAddRule: (projectId: ProjectId, rule: ScopeRuleInput) => Promise<void>;
  /**
   * Leaves the start screen once a project is open. A new project with a target
   * lands on its live traffic; one without lands on its scope. An opened project
   * passes nothing and goes where it was left.
   */
  onStarted: (landing?: Landing) => void;
  /** Leaves the start screen with no project open, for the tools that need none. */
  onSkip: () => void;
  /** The running version, once known. */
  version: string | null;
}

/**
 * The start-up screen: pick a project, or make one in a single form (a name and
 * the first target), and the workspace opens. Nothing is contacted from here;
 * opening a project only reads its files.
 */
export function StartView({
  projectsState,
  lastOpened,
  openingProjectId,
  onOpen,
  onCreate,
  onAddRule,
  onStarted,
  onSkip,
  version,
}: StartViewProps) {
  const projects = projectsState.status === "ready" ? projectsState.data.filter((p) => !p.archived) : [];
  const noProjects = projectsState.status === "ready" && projects.length === 0;
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);

  const last = projects.find((p) => p.id === lastOpened) ?? null;
  const recent = [...projects].sort((a, b) => b.created_at - a.created_at);

  const open = async (id: ProjectId) => {
    setError(null);
    try {
      await onOpen(id);
      onStarted();
    } catch (err: unknown) {
      setError(formatError(err));
    }
  };

  const showForm = creating || noProjects;

  const create = async (e: FormEvent, setup = false) => {
    e.preventDefault();
    if (name.trim() === "" || busy) return;
    const parsed = target.trim() === "" ? null : parseTarget(target);
    if (parsed !== null && "error" in parsed) {
      setError(parsed.error);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const id = await onCreate(name.trim());
      if (parsed !== null) await onAddRule(id, parsed.rule);
      onStarted(setup ? "setup" : parsed !== null ? "traffic" : "scope");
    } catch (err: unknown) {
      setError(formatError(err));
      setBusy(false);
    }
  };

  return (
    <main className="start-screen">
      <div className="start-card">
        <div className="start-hero">
          <KiroMascot mood={showForm ? "curious" : "content"} size={88} />
          <div>
            <h1 className="start-title">Aegis</h1>
            <p className="muted">Web security testing, with Kiro beside you.</p>
          </div>
        </div>

        <ul className="start-promises" aria-label="What Aegis holds to">
          <li>
            <Icon name="scope" size={16} />
            <span>
              <strong>Only your targets.</strong> Aegis's tools never send a request to a host outside the
              project's scope.
            </span>
          </li>
          <li>
            <Icon name="agent" size={16} />
            <span>
              <strong>Nothing without your yes.</strong> A request Kiro or a connected agent proposes waits
              until you approve that exact request.
            </span>
          </li>
          <li>
            <Icon name="lock" size={16} />
            <span>
              <strong>Your keys stay here.</strong> Cloud models stay off until you allow them for a project,
              and their keys live in the desktop keyring.
            </span>
          </li>
        </ul>

        {error !== null && (
          <div className="notice notice-error section-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {projectsState.status === "loading" && <p className="muted">Loading projects…</p>}
        {projectsState.status === "error" && (
          <div className="notice notice-error" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>Projects could not be listed: {projectsState.message}</span>
          </div>
        )}

        {showForm ? (
          <form className="start-create" onSubmit={(e) => void create(e)} aria-labelledby="start-create-title">
            <h2 id="start-create-title">{noProjects ? "Start your first engagement" : "New engagement"}</h2>
            <div className="form-field">
              <label className="form-label" htmlFor="start-name">
                Project name
              </label>
              <input
                id="start-name"
                className="text-input"
                value={name}
                maxLength={120}
                autoFocus
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="start-target">
                Target you are authorised to test
              </label>
              <input
                id="start-target"
                className="text-input mono"
                value={target}
                spellCheck={false}
                autoCapitalize="off"
                aria-describedby="start-target-hint"
                onChange={(e) => setTarget(e.target.value)}
              />
              <span id="start-target-hint" className="field-hint">
                A host, an address or a URL; start it with *. to include subdomains. Leave it blank to set
                scope later. Aegis contacts nothing until a target is in scope.
              </span>
            </div>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={busy || name.trim() === ""}>
                {busy ? "Starting…" : "Start"} <Icon name="chevron" size={14} />
              </button>
              <button
                type="button"
                className="btn"
                disabled={busy || name.trim() === ""}
                onClick={(e) => void create(e, true)}
              >
                Set up step by step
              </button>
              {!noProjects && (
                <button type="button" className="btn btn-ghost" onClick={() => setCreating(false)}>
                  Back
                </button>
              )}
            </div>
          </form>
        ) : (
          projectsState.status === "ready" && (
            <div className="start-body">
              {last !== null && (
                <button
                  type="button"
                  className="btn btn-primary start-continue"
                  disabled={openingProjectId !== null}
                  onClick={() => void open(last.id)}
                >
                  <Icon name="play" size={14} />
                  {openingProjectId === last.id ? "Opening…" : `Continue with ${last.name}`}
                </button>
              )}
              <section aria-labelledby="start-recent">
                <div className="start-section-head">
                  <h2 id="start-recent">Projects</h2>
                  <button type="button" className="btn btn-sm" onClick={() => setCreating(true)}>
                    <Icon name="plus" size={13} /> New project
                  </button>
                </div>
                <ul className="start-list">
                  {recent.map((p) => (
                    <li key={p.id}>
                      <span className="start-list-name">{p.name}</span>
                      <span className="muted start-list-date">Created {formatTimestamp(p.created_at)}</span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={openingProjectId !== null}
                        aria-label={`Open ${p.name}`}
                        onClick={() => void open(p.id)}
                      >
                        {openingProjectId === p.id ? "Opening…" : "Open"}
                      </button>
                    </li>
                  ))}
                </ul>
              </section>
            </div>
          )
        )}

        <div className="start-foot">
          <button type="button" className="btn btn-ghost btn-sm" onClick={onSkip}>
            Continue without a project
          </button>
          <span className="field-hint">Decoder, Comparer and Agents work without one.</span>
          {version !== null && <span className="muted mono start-version">v{version}</span>}
        </div>
      </div>
    </main>
  );
}
