// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useRef, useState, type FormEvent } from "react";
import { formatError, formatTimestamp, type LoadState } from "../App";
import type { ImportedProject } from "../bindings/ImportedProject";
import type { Project } from "../bindings/Project";
import type { ProjectId } from "../bindings/ProjectId";
import type { ScopeRuleInput } from "../bindings/ScopeRuleInput";
import { AeloMascot } from "../aelo/AeloMascot";
import { Icon } from "../ui/Icon";
import { parseTarget } from "../ui/target";
import { notify } from "../ui/toast";
import { useFocusNext } from "../ui/useFocusNext";
import { ImportSummary } from "./ImportSummary";
import { visibleName } from "../tools/text";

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
  onRename: (id: ProjectId, name: string) => Promise<void>;
  onAddRule: (projectId: ProjectId, rule: ScopeRuleInput) => Promise<void>;
  /**
   * Asks for an archive file in the system dialog and adds the project in it
   * (ADR-0041). Resolves to the new project and what the archive brought, or
   * null when the dialog is cancelled.
   */
  onImportArchive: (passphrase: string) => Promise<ImportedProject | null>;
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
  onRename,
  onAddRule,
  onImportArchive,
  onStarted,
  onSkip,
  version,
}: StartViewProps) {
  const projects = projectsState.status === "ready" ? projectsState.data.filter((p) => !p.archived) : [];
  const noProjects = projectsState.status === "ready" && projects.length === 0;
  const [creating, setCreating] = useState(false);
  // Made by this form with a target that was then refused: pressing Start again
  // goes on with it instead of making a second one.
  const [made, setMade] = useState<{ id: ProjectId; name: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [importing, setImporting] = useState(false);
  const [archivePass, setArchivePass] = useState("");
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [archiveProblem, setArchiveProblem] = useState<string | null>(null);
  // An imported project waits here, with what its archive brought, until the
  // operator has read it and opens it (ADR-0041 rule 6).
  const [brought, setBrought] = useState<ImportedProject | null>(null);
  const archivePassRef = useRef<HTMLInputElement>(null);
  // Back returns the keyboard to the button that opened the form.
  const { root: cardRef, focusNext } = useFocusNext<HTMLDivElement>();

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

  const showForm = !importing && (creating || noProjects || made !== null);

  const startImport = () => {
    setError(null);
    setArchiveProblem(null);
    setImporting(true);
  };

  const leaveImport = () => {
    focusNext("[data-start-import]", "#start-name");
    setImporting(false);
    setArchivePass("");
    setArchiveProblem(null);
    setBrought(null);
  };

  const importArchive = async (e: FormEvent) => {
    e.preventDefault();
    if (archiveBusy) return;
    if (archivePass === "") {
      setArchiveProblem("Enter the passphrase the archive was saved with, then choose the file.");
      archivePassRef.current?.focus();
      return;
    }
    setArchiveBusy(true);
    setArchiveProblem(null);
    let imported: ImportedProject | null;
    try {
      imported = await onImportArchive(archivePass);
    } catch (err: unknown) {
      setArchiveProblem(`Nothing was imported: ${formatError(err)}`);
      setArchiveBusy(false);
      archivePassRef.current?.focus();
      archivePassRef.current?.select();
      return;
    }
    setArchiveBusy(false);
    if (imported === null) {
      // The file dialog was closed: nothing to report.
      return;
    }
    setArchivePass("");
    setBrought(imported);
  };

  const openImported = async (project: Project) => {
    setArchiveBusy(true);
    notify(
      "info",
      `Imported ${project.name}. Secrets kept in the keyring, such as model keys and a callback server secret, are not in archives; enter them again in this project.`,
    );
    try {
      await onOpen(project.id);
      onStarted("traffic");
    } catch (err: unknown) {
      // The project is added; it is listed and can be opened from the list.
      setImporting(false);
      setBrought(null);
      setArchiveBusy(false);
      setError(`Imported ${visibleName(project.name)}, but it could not be opened: ${formatError(err)}`);
    }
  };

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
    let project = made;
    try {
      const wanted = name.trim();
      if (project === null) {
        project = { id: await onCreate(wanted), name: wanted };
      } else if (project.name !== wanted) {
        await onRename(project.id, wanted);
        project = { id: project.id, name: wanted };
      }
      if (parsed !== null) await onAddRule(project.id, parsed.rule);
      onStarted(setup ? "setup" : parsed !== null ? "traffic" : "scope");
    } catch (err: unknown) {
      setMade(project);
      setError(
        project === null
          ? formatError(err)
          : `The project ${visibleName(project.name)} is made, but not started: ${formatError(err)}. Correct it and press Start again.`,
      );
      setBusy(false);
    }
  };

  return (
    <main className="start-screen">
      <div className="start-card" ref={cardRef}>
        <div className="start-hero">
          <AeloMascot mood={showForm ? "curious" : "content"} size={88} />
          <div>
            <h1 className="start-title">Aegis</h1>
            <p className="muted">Web security testing, with Aelo beside you.</p>
          </div>
        </div>

        <ul className="start-promises" aria-label="What Aegis holds to">
          <li>
            <Icon name="scope" size={16} />
            <span>
              <strong>Scope decides what Aegis touches.</strong> Aegis&apos;s tools, Aelo and connected agents
              send requests to in-scope hosts only. Your browser&apos;s traffic to other hosts still passes through
              the proxy, but it is not recorded or shown, and HTTPS to those hosts is not decrypted.
            </span>
          </li>
          <li>
            <Icon name="agent" size={16} />
            <span>
              <strong>Nothing without your yes.</strong> A request Aelo or a connected agent proposes waits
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

        {importing && brought !== null ? (
          <div className="start-create" role="group" aria-labelledby="start-imported-title">
            <h2 id="start-imported-title">Imported {visibleName(brought.project.name)}</h2>
            <ImportSummary imported={brought} />
            <div className="form-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={archiveBusy}
                onClick={() => void openImported(brought.project)}
              >
                {archiveBusy ? "Opening…" : "Open project"}
              </button>
              <button type="button" className="btn btn-ghost" disabled={archiveBusy} onClick={leaveImport}>
                Back
              </button>
            </div>
          </div>
        ) : importing ? (
          <form className="start-create" onSubmit={(e) => void importArchive(e)} aria-labelledby="start-import-title" noValidate>
            <h2 id="start-import-title">Import project archive</h2>
            <p className="muted start-import-lead">
              An archive is one encrypted file holding a whole project: scope, history, findings and notes. It is
              added here as a new project, and the file is left as it is.
            </p>
            {archiveProblem !== null && (
              <div className="notice notice-error" role="alert">
                <span className="status-mark status-mark-error" aria-hidden="true" />
                <span>{archiveProblem}</span>
              </div>
            )}
            <div className="form-field">
              <label className="form-label" htmlFor="start-archive-pass">
                Archive passphrase
              </label>
              <input
                id="start-archive-pass"
                ref={archivePassRef}
                className="text-input"
                type="password"
                autoComplete="off"
                autoFocus
                value={archivePass}
                aria-describedby="start-archive-hint"
                onChange={(e) => setArchivePass(e.target.value)}
              />
              <span id="start-archive-hint" className="field-hint">
                The passphrase it was saved with. Secrets kept in the keyring are not in archives, so model keys
                and a callback server secret are entered again after the import.
              </span>
            </div>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={archiveBusy}>
                {archiveBusy ? "Importing…" : "Choose archive…"}
              </button>
              <button type="button" className="btn btn-ghost" disabled={archiveBusy} onClick={leaveImport}>
                Back
              </button>
            </div>
          </form>
        ) : showForm ? (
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
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => {
                    focusNext("[data-start-new]");
                    setCreating(false);
                    setMade(null);
                  }}
                >
                  Back
                </button>
              )}
            </div>
            {noProjects && (
              <p className="field-hint start-import-offer">
                Have a project from another machine?{" "}
                <button type="button" className="btn-link" onClick={startImport}>
                  Import a project archive
                </button>
              </p>
            )}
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
                  {openingProjectId === last.id ? "Opening…" : `Continue with ${visibleName(last.name)}`}
                </button>
              )}
              <section aria-labelledby="start-recent">
                <div className="start-section-head">
                  <h2 id="start-recent">Projects</h2>
                  <div className="start-section-actions">
                    <button type="button" className="btn btn-sm" data-start-import="" onClick={startImport}>
                      Import archive
                    </button>
                    <button type="button" className="btn btn-sm" data-start-new="" onClick={() => setCreating(true)}>
                      <Icon name="plus" size={13} /> New project
                    </button>
                  </div>
                </div>
                <ul className="start-list">
                  {recent.map((p) => (
                    <li key={p.id}>
                      <span className="start-list-name">{visibleName(p.name)}</span>
                      <span className="muted start-list-date">Created {formatTimestamp(p.created_at)}</span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={openingProjectId !== null}
                        aria-label={`Open ${visibleName(p.name)}`}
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
