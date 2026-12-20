// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useRef, useState } from "react";
import { formatError } from "../App";
import { historyExport, historyImport, type TrafficFormat } from "../api";
import type { HistoryImportReport } from "../bindings/HistoryImportReport";
import type { ProjectId } from "../bindings/ProjectId";

/** Largest traffic file read, the same as the engine's limit. */
export const MAX_TRAFFIC_BYTES = 256 * 1024 * 1024;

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

/** The file an export is saved as. */
export function exportFileName(format: TrafficFormat, count: number): string {
  const ext = format === "har" ? "har" : "xml";
  return `aegis-traffic-${count}.${ext}`;
}

function download(text: string, name: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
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
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);

  const readFile = async (file: File | undefined) => {
    setMessage(null);
    setProblem(null);
    setWarnings([]);
    if (file === undefined) return;
    if (file.size > MAX_TRAFFIC_BYTES) {
      setProblem("The file is larger than 256 MB.");
      return;
    }
    setBusy(true);
    try {
      const report = await historyImport(props.projectId, await file.text());
      setMessage(importSummary(report));
      setWarnings(report.warnings);
      if (report.imported > 0) props.onImported();
    } catch (err: unknown) {
      setProblem(`${file.name} was not imported: ${formatError(err)}`);
    } finally {
      setBusy(false);
      if (input.current !== null) input.current.value = "";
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
      const text = await historyExport(props.projectId, format, props.shownIds);
      const type = format === "har" ? "application/json" : "application/xml";
      download(text, exportFileName(format, props.shownIds.length), type);
      const noun = props.shownIds.length === 1 ? "exchange" : "exchanges";
      setMessage(`Exported ${props.shownIds.length} ${noun} as ${format === "har" ? "HAR" : "Burp XML"}.`);
    } catch (err: unknown) {
      setProblem(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="traffic-transfer" role="group" aria-label="Import and export traffic">
      <input
        ref={input}
        type="file"
        className="sr-only"
        id={`traffic-file-${props.projectId}`}
        accept=".har,.json,.xml,application/json,application/xml,text/xml"
        aria-label="Import a HAR or Burp XML file"
        onChange={(e) => void readFile(e.target.files?.[0])}
      />
      <button
        type="button"
        className="btn btn-sm"
        disabled={busy}
        title="Record a HAR or Burp saved-items file in history. Nothing is sent."
        onClick={() => input.current?.click()}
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
