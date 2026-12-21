// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { Fragment, useEffect, useRef, useState, type FormEvent } from "react";
import { formatError, formatTimestamp, type LoadState } from "../App";
import type { Project } from "../bindings/Project";
import type { ProjectId } from "../bindings/ProjectId";
import { useFocusNext } from "../ui/useFocusNext";
import { ProjectArchive } from "./ProjectArchive";

interface ProjectsViewProps {
  projectsState: LoadState<Project[]>;
  currentProjectId: ProjectId | null;
  openingProjectId: ProjectId | null;
  onCreate: (name: string) => Promise<void>;
  onOpen: (id: ProjectId) => Promise<void>;
  onRestore: (id: ProjectId) => Promise<void>;
  onDelete: (id: ProjectId, confirmName: string) => Promise<void>;
  onImported: (project: Project) => void;
}

export function ProjectsView({
  projectsState,
  currentProjectId,
  openingProjectId,
  onCreate,
  onOpen,
  onRestore,
  onDelete,
  onImported,
}: ProjectsViewProps) {
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const [newName, setNewName] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const [actionError, setActionError] = useState<string | null>(null);
  const [restoringId, setRestoringId] = useState<ProjectId | null>(null);

  const [deleteTargetId, setDeleteTargetId] = useState<ProjectId | null>(null);
  const [deleteTypedName, setDeleteTypedName] = useState("");
  const [deleting, setDeleting] = useState(false);
  const { root: viewRef, focusNext } = useFocusNext<HTMLDivElement>();

  const handleCreateSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setCreateError(null);
    setCreating(true);
    try {
      await onCreate(newName);
      if (!mountedRef.current) return;
      setNewName("");
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setCreateError(formatError(err));
    } finally {
      if (mountedRef.current) {
        setCreating(false);
      }
    }
  };

  const handleOpen = async (id: ProjectId) => {
    setActionError(null);
    try {
      await onOpen(id);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setActionError(formatError(err));
    }
  };

  const handleRestore = async (id: ProjectId) => {
    setActionError(null);
    setRestoringId(id);
    try {
      await onRestore(id);
      if (!mountedRef.current) return;
      if (deleteTargetId === id) {
        setDeleteTargetId(null);
        setDeleteTypedName("");
      }
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setActionError(formatError(err));
    } finally {
      if (mountedRef.current) {
        setRestoringId(null);
      }
    }
  };

  const cancelDelete = (id: ProjectId) => {
    focusNext(`[data-delete-project="${id}"]`);
    setDeleteTargetId(null);
    setDeleteTypedName("");
  };

  const handleConfirmDelete = async (id: ProjectId) => {
    setActionError(null);
    setDeleting(true);
    try {
      await onDelete(id, deleteTypedName);
      if (!mountedRef.current) return;
      // The row is gone; the list's heading keeps the keyboard's place.
      focusNext("#section-all-projects");
      setDeleteTargetId(null);
      setDeleteTypedName("");
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setActionError(formatError(err));
    } finally {
      if (mountedRef.current) {
        setDeleting(false);
      }
    }
  };

  return (
    <div className="view-container view-container-wide" ref={viewRef}>
      <header className="view-header">
        <h1>Projects</h1>
      </header>

      <section className="section" aria-labelledby="section-create-project">
        <h2 id="section-create-project">Create project</h2>
        <form
          className="form-panel"
          onSubmit={(e) => void handleCreateSubmit(e)}
          noValidate
        >
          {createError !== null && (
            <div className="notice notice-error section-alert" role="alert">
              <span className="status-mark status-mark-error" aria-hidden="true" />
              <span>{createError}</span>
            </div>
          )}
          <div className="form-row">
            <div className="form-field form-field-grow">
              <label className="form-label" htmlFor="create-project-name">
                Project name
              </label>
              <input
                id="create-project-name"
                type="text"
                className="text-input"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
              />
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={creating}
            >
              {creating ? "Creating…" : "Create"}
            </button>
          </div>
        </form>
      </section>

      <section className="section" aria-labelledby="section-all-projects">
        <h2 id="section-all-projects" tabIndex={-1}>
          All projects
        </h2>
        {actionError !== null && (
          <div className="notice notice-error section-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>{actionError}</span>
          </div>
        )}
        {projectsState.status === "loading" && (
          <p className="muted">Loading projects…</p>
        )}
        {projectsState.status === "error" && (
          <div className="notice notice-error" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>Failed to load projects: {projectsState.message}</span>
          </div>
        )}
        {projectsState.status === "ready" &&
          (projectsState.data.length === 0 ? (
            <p className="notice">No projects yet. Create one above.</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Name</th>
                    <th scope="col">Created</th>
                    <th scope="col">Status</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {projectsState.data.map((project) => {
                    const isCurrent = project.id === currentProjectId;
                    const isDeleteOpen = deleteTargetId === project.id;
                    const busy =
                      openingProjectId === project.id ||
                      restoringId === project.id ||
                      (isDeleteOpen && deleting);

                    return (
                      <Fragment key={project.id}>
                        <tr>
                          <td>
                            <span>{project.name}</span>
                            {isCurrent && (
                              <span className="badge badge-current">
                                Current
                              </span>
                            )}
                          </td>
                          <td className="mono">
                            {formatTimestamp(project.created_at)}
                          </td>
                          <td className={project.archived ? "muted" : undefined}>
                            {project.archived ? "Archived" : "Active"}
                          </td>
                          <td className="cell-actions">
                            <span className="action-group">
                              {!project.archived ? (
                                <button
                                  type="button"
                                  // A filled button on every row competes with Create; rows stay quiet.
                                  className="btn btn-sm"
                                  aria-label={`Open ${project.name}`}
                                  disabled={isCurrent || busy}
                                  onClick={() => void handleOpen(project.id)}
                                >
                                  {openingProjectId === project.id
                                    ? "Opening…"
                                    : "Open"}
                                </button>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    className="btn"
                                    aria-label={`Restore ${project.name}`}
                                    disabled={busy}
                                    onClick={() =>
                                      void handleRestore(project.id)
                                    }
                                  >
                                    {restoringId === project.id
                                      ? "Restoring…"
                                      : "Restore"}
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-danger"
                                    aria-label={`Delete ${project.name}`}
                                    data-delete-project={project.id}
                                    disabled={busy}
                                    onClick={() => {
                                      setActionError(null);
                                      focusNext(`#delete-confirm-${project.id}`);
                                      setDeleteTargetId(project.id);
                                      setDeleteTypedName("");
                                    }}
                                  >
                                    Delete
                                  </button>
                                </>
                              )}
                            </span>
                          </td>
                        </tr>
                        {project.archived && isDeleteOpen && (
                          <tr>
                            <td colSpan={4}>
                              <div
                                className="confirm-box"
                                role="group"
                                aria-label={`Delete ${project.name} permanently`}
                                onKeyDown={(e) => {
                                  if (e.key === "Escape" && !deleting) {
                                    e.preventDefault();
                                    cancelDelete(project.id);
                                  }
                                }}
                              >
                                <p>
                                  Permanent deletion: deleting &ldquo;
                                  {project.name}&rdquo; cannot be undone and
                                  removes its scope rules and history.
                                </p>
                                <div className="form-row">
                                  <div className="form-field form-field-grow">
                                    <label
                                      className="form-label"
                                      htmlFor={`delete-confirm-${project.id}`}
                                    >
                                      Type &ldquo;{project.name}&rdquo; to
                                      confirm
                                    </label>
                                    <input
                                      id={`delete-confirm-${project.id}`}
                                      type="text"
                                      className="text-input"
                                      value={deleteTypedName}
                                      onChange={(e) =>
                                        setDeleteTypedName(e.target.value)
                                      }
                                      onKeyDown={(e) => {
                                        if (
                                          e.key === "Enter" &&
                                          deleteTypedName === project.name &&
                                          !deleting
                                        ) {
                                          e.preventDefault();
                                          void handleConfirmDelete(project.id);
                                        }
                                      }}
                                    />
                                  </div>
                                  <button
                                    type="button"
                                    className="btn btn-danger"
                                    disabled={
                                      deleteTypedName !== project.name ||
                                      deleting
                                    }
                                    onClick={() =>
                                      void handleConfirmDelete(project.id)
                                    }
                                  >
                                    {deleting
                                      ? "Deleting…"
                                      : "Delete permanently"}
                                  </button>
                                  <button
                                    type="button"
                                    className="btn"
                                    disabled={deleting}
                                    onClick={() => cancelDelete(project.id)}
                                  >
                                    Cancel
                                  </button>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ))}
      </section>

      {projectsState.status === "ready" && (
        <ProjectArchive
          projects={projectsState.data}
          currentProjectId={currentProjectId}
          onImported={onImported}
        />
      )}
    </div>
  );
}
