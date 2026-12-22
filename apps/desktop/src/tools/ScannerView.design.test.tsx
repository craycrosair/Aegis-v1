// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The Scanner screen's design contracts (D1 in the design plan): findings in a
// keyboard table ordered by severity, the finding's own exchange shown beside
// it, and a confirmation before clearing.
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { historyExchange, scanClear, scanFindings } from "../api";
import type { ExchangeView } from "../bindings/ExchangeView";
import type { ScanIssue } from "../bindings/ScanIssue";
import { keyboardProblems } from "../test/keyboardAudit";
import { ScannerView } from "./ScannerView";

vi.mock("../api", () => ({
  historyExchange: vi.fn(),
  scanActive: vi.fn(),
  scanCancel: vi.fn(() => Promise.resolve()),
  scanClear: vi.fn(() => Promise.resolve()),
  scanFindings: vi.fn(() => Promise.resolve([])),
  scanIssueDismiss: vi.fn(() => Promise.resolve()),
  scanIssueMarkFixed: vi.fn(() => Promise.resolve()),
  scanIssueTypes: vi.fn(() => Promise.resolve([])),
  scanOobState: vi.fn(() => Promise.resolve({ on: false, payload_domain: null, reason: "off" })),
  scanProgress: vi.fn(() => Promise.resolve(null)),
  scanOccurrences: vi.fn(() => Promise.resolve([])),
  scanPassive: vi.fn(() => Promise.resolve([])),
  scanReportSave: vi.fn(),
}));

function issue(over: Partial<ScanIssue>): ScanIssue {
  return {
    id: 1,
    kind: "missing-header",
    severity: "low",
    confidence: "certain",
    title: "Missing header",
    detail: "The response has no Content-Security-Policy header.",
    remediation: "Send a policy.",
    scheme: "https",
    host: "lab.test",
    port: 443,
    path: "/",
    point: null,
    exchange_id: null,
    evidence: null,
    occurrences: 1,
    occurrences_dropped: 0,
    created_at: 0,
    last_seen_at: 0,
    retest_clean_at: null,
    retest_note: null,
    retest_unproven: false,
    fixed_at: null,
    dismissed_at: null,
    evidence_exchange_id: null,
    evidence_deleted: false,
    ...over,
  };
}

const VIEW: ExchangeView = {
  row: {
    id: 7,
    source: "proxy",
    started_at: 0,
    duration_ms: 1,
    hold_ms: null,
    scheme: "https",
    host: "lab.test",
    port: 443,
    remote_ip: null,
    upstream: null,
    http_version: "HTTP/1.1",
    method: "GET",
    path: "/search",
    status: 200,
    mime: "html",
    request_size: 1,
    response_size: 1,
    in_scope: true,
    error: null,
    note: null,
    edited: false,
    comment: null,
    highlight: null,
    tags: [],
  },
  request: { head: "GET /search?q=probe HTTP/1.1\r\nHost: lab.test\r\n\r\n", body: null },
  response: null,
  original_request: null,
  original_response: null,
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Scanner screen", () => {
  it("orders findings by severity, selects by keyboard and shows the finding's exchange", async () => {
    vi.mocked(scanFindings).mockResolvedValue([
      issue({ id: 1, severity: "low", title: "Low thing" }),
      issue({ id: 2, severity: "high", title: "Reflected input", exchange_id: 7 }),
    ]);
    vi.mocked(historyExchange).mockResolvedValue(VIEW);
    render(<ScannerView projectId="p1" />);
    expect(await screen.findByRole("heading", { level: 1, name: "Scanner" })).toBeTruthy();
    const table = screen.getByRole("region", { name: "Findings" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows[0]?.textContent).toContain("Reflected input");
    expect(rows[0]?.textContent).toContain("High");

    // Down from no selection picks the first, highest-severity finding.
    fireEvent.keyDown(table, { key: "ArrowDown" });
    expect(await screen.findByRole("heading", { level: 2, name: "Reflected input" })).toBeTruthy();
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 7));
    const request = await screen.findByLabelText("Request of exchange #7");
    expect(request.textContent).toContain("GET /search?q=probe HTTP/1.1");
    // With findings, a selection and the evidence open, every control is named and reachable.
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("asks before clearing and clears only on the second press", async () => {
    vi.mocked(scanFindings).mockResolvedValue([issue({ id: 1 })]);
    render(<ScannerView projectId="p1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Clear findings" }));
    const confirm = screen.getByRole("group", { name: "Confirm clearing findings" });
    fireEvent.click(within(confirm).getByRole("button", { name: "Keep them" }));
    expect(scanClear).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Clear findings" }));
    fireEvent.click(screen.getByRole("button", { name: "Clear 1" }));
    await waitFor(() => expect(scanClear).toHaveBeenCalledWith("p1"));
  });
});
