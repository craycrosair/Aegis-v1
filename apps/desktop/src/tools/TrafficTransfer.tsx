// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useState } from "react";
import { formatError } from "../App";
import { historyExportSave, historyImportPick, type TrafficFormat } from "../api";
import type { HistoryImportReport } from "../bindings/HistoryImportReport";
import type { ProjectId } from "../bindings/ProjectId";


/** One line on what an import recorded. */
export function importSummary(r: HistoryImportReport): string {
  if (r.imported === 0) {
    return `Nothing was imported from the ${r.format} file${r.skipped > 0 ? ` (${r.skipped} left out)` : ""}.`;
  }
  const noun = r.imported === 1 ? "exchange" : "exchanges";
  let line = `Imported ${r.imported} ${noun} from ${r.format}, ${r.in_scope} in scope.`;
  if (r.skipped > 0) line += ` ${r.skipped} left out.`;
  return line;
}

/**
 * Imports traffic from a HAR or Burp saved-items file into history, and
 * exports the rows on screen in either format. Importing sends nothing.
 */
export function TrafficTransfer(props: {
  projectId: ProjectId;
  /** The exchanges an export writes: the rows the list shows. */
  shownIds: number[];
  onImported: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);

  // The engine opens the file chooser, reads the file and records it, so the
  // import does not depend on the web view's file input (F-02).
  const importFile = async () => {
    setMessage(null);
    setProblem(null);
    setWarnings([]);
    setBusy(true);
    try {
      const report = await historyImportPick(props.projectId);
      if (report === null) return;
      setMessage(importSummary(report));
      setWarnings(report.warnings);
      if (report.imported > 0) props.onImported();
    } catch (err: unknown) {
      setProblem(`Nothing was imported: ${formatError(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const exportAs = async (format: TrafficFormat) => {
    setMessage(null);
    setProblem(null);
    setWarnings([]);
    if (props.shownIds.length === 0) {
      setProblem("There is nothing in the list to export.");
      return;
    }
    setBusy(true);
    try {
      const path = await historyExportSave(props.projectId, format, props.shownIds);
      if (path !== null) {
        const noun = props.shownIds.length === 1 ? "exchange" : "exchanges";
        setMessage(`Saved ${props.shownIds.length} ${noun} as ${format === "har" ? "HAR" : "Burp XML"} to ${path}`);
      }
    } catch (err: unknown) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="traffic-transfer" role="group" aria-label="Import and export traffic">
      <button
        type="button"
        className="btn btn-sm"
        disabled={busy}
        title="Record a HAR or Burp saved-items file in history. Nothing is sent."
        onClick={() => void importFile()}
      >
        Import traffic
      </button>
      <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void exportAs("har")}>
        Export HAR
      </button>
      <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void exportAs("burp-xml")}>
        Export Burp XML
      </button>
      {(message !== null || problem !== null) && (
        <div className={problem !== null ? "notice notice-error" : "notice"} role="status">
          {problem ?? message}
          {warnings.length > 0 && (
            <ul className="traffic-warnings">
              {warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
