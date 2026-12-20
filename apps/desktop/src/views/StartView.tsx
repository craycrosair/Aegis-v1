// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useRef, useState } from "react";
import { formatError, formatTimestamp, type LoadState } from "../App";
import type { Project } from "../bindings/Project";
import type { ProjectId } from "../bindings/ProjectId";
import type { ScopeRuleInput } from "../bindings/ScopeRuleInput";
import { KiroMascot } from "../kiro/KiroMascot";
import { Icon } from "../ui/Icon";
import { OnboardingView } from "./OnboardingView";

interface StartViewProps {
  projectsState: LoadState<Project[]>;
  /** The project used last time, if it still exists. */
  lastOpened: ProjectId | null;
  openingProjectId: ProjectId | null;
  /** Opens a project; resolves once it is open. */
  onOpen: (id: ProjectId) => Promise<void>;
  onCreate: (name: string) => Promise<ProjectId>;
  onAddRule: (projectId: ProjectId, rule: ScopeRuleInput) => Promise<void>;
  /** Leaves the start screen; called once a project is open. */
  onStarted: () => void;
  /** Leaves the start screen with no project open, for the tools that need none. */
  onSkip: () => void;
  /** The running version, once known. */
  version: string | null;
}

/**
 * The start-up screen: pick a project, or make one, then Aegis opens on Target.
 * Nothing is contacted from here; opening a project only reads its files.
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
  const createdRef = useRef(false);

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
          <OnboardingView
              title={noProjects ? "Create your first project" : "New project"}
              finishLabel="Start"
              skipLabel={noProjects ? null : "Back"}
              onCreate={async (name) => {
                const id = await onCreate(name);
                createdRef.current = true;
                return id;
              }}
              onAddRule={onAddRule}
              onFinish={() => {
                if (createdRef.current) {
                  onStarted();
                } else {
                  setCreating(false);
                }
              }}
            />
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
