// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { scanActive, scanFindings, scanPassive, scanReportSave } from "../api";
import type { ActiveScanReport } from "../bindings/ActiveScanReport";
import type { HistoryRow } from "../bindings/HistoryRow";
import { ScannerView, activeSummary } from "./ScannerView";

vi.mock("../api", () => ({
  scanActive: vi.fn(),
  scanCancel: vi.fn(() => Promise.resolve()),
  scanClear: vi.fn(() => Promise.resolve()),
  scanFindings: vi.fn(() => Promise.resolve([])),
  scanPassive: vi.fn(() => Promise.resolve([])),
  scanReportSave: vi.fn(),
}));

const row: HistoryRow = {
  id: 42,
  source: "proxy",
  started_at: 0,
  duration_ms: 12,
  hold_ms: null,
  scheme: "https",
  host: "lab.test",
  port: 443,
  remote_ip: null,
  http_version: "HTTP/1.1",
  method: "POST",
  path: "/login",
  status: 200,
  mime: "html",
  request_size: 10,
  response_size: 10,
  in_scope: true,
  error: null,
  note: null,
  edited: false,
  comment: null,
  highlight: null,
  tags: [],
};

function report(over: Partial<ActiveScanReport>): ActiveScanReport {
  return {
    exchanges: 1,
    answered: 0,
    refused: 0,
    failed: 0,
    truncated: false,
    cancelled: false,
    errors: [],
    findings: [],
    oob_planted: 0,
    ...over,
  };
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("activeSummary", () => {
  it("counts answered, refused and failed probes", () => {
    expect(activeSummary(report({ answered: 5, refused: 2, failed: 1 }))).toBe(
      "Active scan of 1 request: 5 answered, 2 refused by scope, 1 failed.",
    );
  });
  it("says when nothing was probed", () => {
    expect(activeSummary(report({ exchanges: 0 }))).toBe(
      "Active scan found no recorded request to probe.",
    );
  });
  it("says when the scan stopped early", () => {
    expect(activeSummary(report({ exchanges: 3, answered: 9, truncated: true }))).toBe(
      "Active scan of 3 requests: 9 answered. Stopped at the probe limit.",
    );
  });
  it("says Collaborator payloads were planted and where their findings come from", () => {
    expect(activeSummary(report({ answered: 4, oob_planted: 2 }))).toBe(
      "Active scan of 1 request: 4 answered. 2 Collaborator payloads planted. Callbacks to them become findings while the Collaborator tab is open and polling.",
    );
  });
});

describe("ScannerView", () => {
  it("probes a request sent from history at its own exchange id and shows failures", async () => {
    vi.mocked(scanActive).mockResolvedValue(
      report({ answered: 3, refused: 4, errors: [{ reason: "refused by scope: lab.test", count: 4 }] }),
    );
    render(<ScannerView projectId="p1" seed={{ row, nonce: 1 }} />);
    expect(screen.getByRole("region", { name: "Request to scan" }).textContent).toContain(
      "POST https://lab.test/login",
    );
    fireEvent.click(screen.getByRole("button", { name: "Active scan this request" }));
    await waitFor(() => expect(scanActive).toHaveBeenCalledWith("p1", [42]));
    await screen.findByText("Active scan of 1 request: 3 answered, 4 refused by scope.");
    expect(screen.getByText("refused by scope: lab.test")).toBeTruthy();
  });

  it("runs a passive check on the queued request only", async () => {
    render(<ScannerView projectId="p1" seed={{ row, nonce: 2 }} />);
    fireEvent.click(screen.getByRole("button", { name: "Passive check" }));
    await waitFor(() => expect(scanPassive).toHaveBeenCalledWith("p1", [42]));
    expect(scanActive).not.toHaveBeenCalled();
  });

  it("shows an error when the active scan is refused outright", async () => {
    vi.mocked(scanActive).mockRejectedValue({ code: "network", message: "no egress" });
    render(<ScannerView projectId="p1" />);
    await waitFor(() => expect(scanFindings).toHaveBeenCalled());
    fireEvent.click(screen.getByRole("button", { name: "Active scan GET history" }));
    await waitFor(() => expect(scanActive).toHaveBeenCalledWith("p1", undefined));
    await waitFor(() => expect(screen.getAllByRole("status").length).toBeGreaterThan(0));
  });

  it("saves a report where the operator chooses and says where it went", async () => {
    vi.mocked(scanFindings).mockResolvedValue([
      {
        id: 1,
        kind: "reflected-input",
        severity: "high",
        confidence: "firm",
        title: "Input reflected",
        detail: "d",
        remediation: "r",
        host: "lab.test",
        path: "/s",
        exchange_id: 42,
        evidence: null,
        created_at: 0,
      },
    ]);
    vi.mocked(scanReportSave).mockResolvedValue("/home/tester/aegis-report-lab.html");
    render(<ScannerView projectId="p1" projectName="Lab" />);
    fireEvent.click(await screen.findByRole("button", { name: "Export HTML" }));
    await waitFor(() => expect(scanReportSave).toHaveBeenCalledWith("p1", "Lab", "html"));
    expect(
      (await screen.findByText("Saved the report to /home/tester/aegis-report-lab.html")).textContent,
    ).toBeTruthy();
  });

  it("shows hidden characters in a finding's evidence as escapes", async () => {
    vi.mocked(scanFindings).mockResolvedValue([
      {
        id: 3,
        kind: "ssrf-oob",
        severity: "high",
        confidence: "certain",
        title: "Out-of-band interaction",
        detail: "d",
        remediation: "r",
        host: "lab.test",
        path: "/fetch",
        exchange_id: null,
        evidence: "GET /\u202egnp.exe HTTP/1.1",
        created_at: 0,
      },
    ]);
    render(<ScannerView projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Findings" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    expect(await screen.findByText("GET /\\u{202E}gnp.exe HTTP/1.1")).toBeTruthy();
  });
});
