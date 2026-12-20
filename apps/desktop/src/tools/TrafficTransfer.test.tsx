// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { importSummary, TrafficTransfer } from "./TrafficTransfer";

const historyImport = vi.fn();
const historyExportSave = vi.fn();
vi.mock("../api", () => ({
  historyImport: (...a: unknown[]) => historyImport(...a),
  historyExportSave: (...a: unknown[]) => historyExportSave(...a),
}));

const report = (over: Partial<Parameters<typeof importSummary>[0]> = {}) => ({
  format: "HAR",
  imported: 2,
  in_scope: 1,
  skipped: 0,
  warnings: [],
  ...over,
});

describe("importSummary", () => {
  it("counts what was recorded and what is in scope", () => {
    expect(importSummary(report())).toBe("Imported 2 exchanges from HAR, 1 in scope.");
    expect(importSummary(report({ imported: 1, skipped: 3 }))).toBe(
      "Imported 1 exchange from HAR, 1 in scope. 3 left out.",
    );
  });
  it("says plainly when nothing came in", () => {
    expect(importSummary(report({ imported: 0, in_scope: 0, skipped: 4 }))).toBe(
      "Nothing was imported from the HAR file (4 left out).",
    );
  });
});

describe("TrafficTransfer", () => {
  afterEach(cleanup);
  beforeEach(() => {
    historyImport.mockReset();
    historyExportSave.mockReset();
  });

  it("imports a chosen file and reports the result and warnings", async () => {
    historyImport.mockResolvedValue(report({ skipped: 1, warnings: ["Entry 3 is not http."] }));
    const onImported = vi.fn();
    render(<TrafficTransfer projectId="p1" shownIds={[]} onImported={onImported} />);
    const file = new File(['{"log":{"entries":[]}}'], "t.har", { type: "application/json" });
    fireEvent.change(screen.getByLabelText("Import a HAR or Burp XML file"), { target: { files: [file] } });
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("Imported 2 exchanges"));
    expect(historyImport).toHaveBeenCalledWith("p1", '{"log":{"entries":[]}}');
    expect(screen.getByText("Entry 3 is not http.")).toBeTruthy();
    expect(onImported).toHaveBeenCalledTimes(1);
  });

  it("shows an import the engine refused", async () => {
    historyImport.mockRejectedValue({ code: "invalid_input", message: "not a HAR file" });
    render(<TrafficTransfer projectId="p1" shownIds={[]} onImported={vi.fn()} />);
    const file = new File(["x"], "bad.har");
    fireEvent.change(screen.getByLabelText("Import a HAR or Burp XML file"), { target: { files: [file] } });
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("bad.har was not imported"));
  });

  it("saves the rows shown where the operator chooses, and says where", async () => {
    historyExportSave.mockResolvedValue("/home/tester/out.xml");
    const { rerender } = render(<TrafficTransfer projectId="p1" shownIds={[]} onImported={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "Export HAR" }));
    expect(screen.getByRole("status").textContent).toContain("nothing in the list");
    expect(historyExportSave).not.toHaveBeenCalled();
    rerender(<TrafficTransfer projectId="p1" shownIds={[4, 9]} onImported={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "Export Burp XML" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain(
        "Saved 2 exchanges as Burp XML to /home/tester/out.xml",
      ),
    );
    expect(historyExportSave).toHaveBeenCalledWith("p1", "burp-xml", [4, 9]);
  });

  it("says nothing when the save dialog is cancelled", async () => {
    historyExportSave.mockResolvedValue(null);
    render(<TrafficTransfer projectId="p1" shownIds={[1]} onImported={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "Export HAR" }));
    await waitFor(() => expect(historyExportSave).toHaveBeenCalled());
    expect(screen.queryByRole("status")).toBeNull();
  });
});
