// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState, type FormEvent } from "react";
import { formatError } from "../App";
import { projectExportArchive, projectImportArchive } from "../api";
import type { ImportedProject } from "../bindings/ImportedProject";
import type { Project } from "../bindings/Project";
import type { ProjectId } from "../bindings/ProjectId";
import { ImportSummary } from "./ImportSummary";
import { visibleText } from "../tools/text";

/** The shortest archive passphrase the engine accepts. */
export const MIN_ARCHIVE_PASSPHRASE = 12;

/**
 * Saving a project as an encrypted archive and adding one back (ADR-0041).
 * The passphrase is typed here; the file is chosen in the system dialog.
 */
export function ProjectArchive(props: {
  projects: Project[];
  currentProjectId: ProjectId | null;
  onImported: (project: Project) => void;
}) {
  const { projects, currentProjectId, onImported } = props;
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const active = projects.filter((p) => !p.archived);
  const [exportId, setExportId] = useState<ProjectId | "">("");
  const chosen = exportId !== "" && active.some((p) => p.id === exportId) ? exportId : (currentProjectId ?? active[0]?.id ?? "");
  const [exportPass, setExportPass] = useState("");
  const [exportAgain, setExportAgain] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exportDone, setExportDone] = useState<string | null>(null);
  const [exportProblem, setExportProblem] = useState<string | null>(null);

  const [importPass, setImportPass] = useState("");
  const [importing, setImporting] = useState(false);
  const [importDone, setImportDone] = useState<ImportedProject | null>(null);
  const [importProblem, setImportProblem] = useState<string | null>(null);

  const exportReason =
    chosen === ""
      ? "There is no active project to save."
      : exportPass.length < MIN_ARCHIVE_PASSPHRASE
        ? `The passphrase needs at least ${MIN_ARCHIVE_PASSPHRASE} characters.`
        : exportPass !== exportAgain
          ? "The two passphrases differ."
          : null;

  const doExport = async (e: FormEvent) => {
    e.preventDefault();
    setExportDone(null);
    setExportProblem(null);
    if (exportReason !== null || chosen === "") {
      setExportProblem(exportReason);
      return;
    }
    setExporting(true);
    try {
      const path = await projectExportArchive(chosen, exportPass);
      if (!mounted.current) return;
      if (path !== null) {
        setExportDone(`Saved to ${path}. Keep the passphrase: without it the archive cannot be opened.`);
        setExportPass("");
        setExportAgain("");
      }
    } catch (err: unknown) {
      if (mounted.current) setExportProblem(formatError(err));
    } finally {
      if (mounted.current) setExporting(false);
    }
  };

  const doImport = async (e: FormEvent) => {
    e.preventDefault();
    setImportDone(null);
    setImportProblem(null);
    if (importPass === "") {
      setImportProblem("Enter the passphrase the archive was saved with.");
      return;
    }
    setImporting(true);
    try {
      const imported = await projectImportArchive(importPass);
      if (!mounted.current) return;
      if (imported !== null) {
        onImported(imported.project);
        setImportDone(imported);
        setImportPass("");
      }
    } catch (err: unknown) {
      if (mounted.current) setImportProblem(formatError(err));
    } finally {
      if (mounted.current) setImporting(false);
    }
  };

  return (
    <section className="section" aria-labelledby="section-project-archives">
      <h2 id="section-project-archives">Archives</h2>
      <p className="muted">
        An archive is one encrypted file holding a whole project: scope, history, findings and notes. Use it to
        move a project to another machine or keep a copy.
      </p>
      <div className="form-panel">
        <form onSubmit={(e) => void doExport(e)} noValidate aria-label="Save a project as an archive">
          <h3>Save as archive</h3>
          <div className="form-row">
            <label className="form-field form-field-grow">
              <span className="form-label">Project</span>
              <select
                className="text-input"
                value={chosen}
                disabled={active.length === 0}
                onChange={(e) => setExportId(e.target.value)}
              >
                {active.map((p) => (
                  <option key={p.id} value={p.id}>
                    {visibleText(p.name)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="form-row">
            <label className="form-field form-field-grow">
              <span className="form-label">Passphrase (at least {MIN_ARCHIVE_PASSPHRASE} characters)</span>
              <input
                className="text-input"
                type="password"
                autoComplete="new-password"
                value={exportPass}
                onChange={(e) => setExportPass(e.target.value)}
              />
            </label>
            <label className="form-field form-field-grow">
              <span className="form-label">Passphrase again</span>
              <input
                className="text-input"
                type="password"
                autoComplete="new-password"
                value={exportAgain}
                onChange={(e) => setExportAgain(e.target.value)}
              />
            </label>
            <button type="submit" className="btn btn-primary" disabled={exporting || active.length === 0}>
              {exporting ? "Saving…" : "Save archive…"}
            </button>
          </div>
          {exportDone !== null && (
            <p className="notice notice-ok" role="status">
              {exportDone}
            </p>
          )}
          {exportProblem !== null && (
            <div className="notice notice-error" role="alert">
              {exportProblem}
            </div>
          )}
        </form>

        <form onSubmit={(e) => void doImport(e)} noValidate aria-label="Add a project from an archive">
          <h3>Add from archive</h3>
          <div className="form-row">
            <label className="form-field form-field-grow">
              <span className="form-label">Archive passphrase</span>
              <input
                className="text-input"
                type="password"
                autoComplete="off"
                value={importPass}
                onChange={(e) => setImportPass(e.target.value)}
              />
            </label>
            <button type="submit" className="btn" disabled={importing}>
              {importing ? "Opening…" : "Choose archive…"}
            </button>
          </div>
          {importDone !== null && (
            <>
              <p className="notice notice-ok" role="status">
                Added “{visibleText(importDone.project.name)}”. Secrets kept in the keyring, such as a callback server secret, are
                not in archives; enter them again in that project.
              </p>
              <ImportSummary imported={importDone} />
            </>
          )}
          {importProblem !== null && (
            <div className="notice notice-error" role="alert">
              {importProblem}
            </div>
          )}
        </form>
      </div>
    </section>
  );
}
