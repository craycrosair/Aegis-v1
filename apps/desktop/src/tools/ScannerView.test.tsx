// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  crawlCancel,
  crawlProgress,
  crawlRun,
  historyExchange,
  scanActive,
  scanFindings,
  scanIssueDismiss,
  scanIssueMarkFixed,
  scanIssueTypes,
  scanOccurrences,
  scanOobState,
  scanCancel,
  scanPassive,
  scanPause,
  scanProgress,
  scanReportSave,
} from "../api";
import type { ActiveScanReport } from "../bindings/ActiveScanReport";
import type { CrawlReport } from "../bindings/CrawlReport";
import type { ExchangeView } from "../bindings/ExchangeView";
import { findMark } from "../ui/HttpView";
import type { HistoryRow } from "../bindings/HistoryRow";
import type { ScanIssue } from "../bindings/ScanIssue";
import type { ScanOccurrence } from "../bindings/ScanOccurrence";
import {
  DEFAULT_POINTS,
  ScannerView,
  activeSummary,
  crawlLine,
  crawlSummary,
  hostRoot,
  evidenceMark,
  issueOrigin,
  issuePlace,
  oobLine,
  progressLine,
  seenText,
} from "./ScannerView";
import { isOpen, issueState } from "./issueState";

vi.mock("../api", () => ({
  crawlCancel: vi.fn(() => Promise.resolve()),
  crawlProgress: vi.fn(() => Promise.resolve(null)),
  crawlRun: vi.fn(),
  historyExchange: vi.fn(() => new Promise(() => {})),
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
  scanPause: vi.fn(() => Promise.resolve(true)),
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
  upstream: null,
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

function issue(over: Partial<ScanIssue>): ScanIssue {
  return {
    id: 1,
    kind: "reflected-input",
    severity: "high",
    confidence: "firm",
    title: "Input reflected",
    detail: "d",
    remediation: "r",
    scheme: "http",
    host: "127.0.0.1",
    port: 8080,
    path: "/s",
    point: { kind: "param", name: "q" },
    exchange_id: 42,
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

function occurrence(over: Partial<ScanOccurrence>): ScanOccurrence {
  return {
    id: 1,
    issue_id: 1,
    exchange_id: 42,
    target: "/s?q=1",
    severity: "high",
    confidence: "firm",
    detail: "d",
    evidence: null,
    first_seen_at: 0,
    last_seen_at: 0,
    evidence_exchange_id: null,
    evidence_deleted: false,
    ...over,
  };
}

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
      "Active scan of 1 request: 5 probes answered, 2 refused by scope, 1 failed.",
    );
  });
  it("says when nothing was probed", () => {
    expect(activeSummary(report({ exchanges: 0 }))).toBe(
      "Active scan found no recorded request to probe.",
    );
  });
  it("says when the scan stopped early", () => {
    expect(activeSummary(report({ exchanges: 3, answered: 9, truncated: true }))).toBe(
      "Active scan of 3 requests: 9 probes answered. Stopped at the probe limit.",
    );
  });
  it("says Collaborator payloads were planted and where their findings come from", () => {
    expect(activeSummary(report({ answered: 4, oob_planted: 2 }))).toBe(
      "Active scan of 1 request: 4 probes answered. 2 Collaborator payloads planted. Callbacks to them become findings when Collaborator polls, every 10 seconds while the project is open.",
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
    await waitFor(() => expect(scanActive).toHaveBeenCalledWith("p1", [42], DEFAULT_POINTS, "normal"));
    await screen.findByText("Active scan of 1 request: 3 probes answered, 4 refused by scope.");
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
    await waitFor(() => expect(scanActive).toHaveBeenCalledWith("p1", undefined, DEFAULT_POINTS, "normal"));
    await waitFor(() => expect(screen.getAllByRole("status").length).toBeGreaterThan(0));
  });

  it("saves a report where the operator chooses and says where it went", async () => {
    vi.mocked(scanFindings).mockResolvedValue([issue({})]);
    vi.mocked(scanReportSave).mockResolvedValue("/home/tester/aegis-report-lab.html");
    render(<ScannerView projectId="p1" projectName="Lab" />);
    fireEvent.click(await screen.findByRole("button", { name: "Export HTML" }));
    await waitFor(() => expect(scanReportSave).toHaveBeenCalledWith("p1", "Lab", "html", false));
    expect(
      (await screen.findByText("Saved the report to /home/tester/aegis-report-lab.html")).textContent,
    ).toBeTruthy();
  });

  it("shows hidden characters in a finding's evidence as escapes", async () => {
    vi.mocked(scanFindings).mockResolvedValue([
      issue({
        id: 3,
        kind: "ssrf-oob",
        confidence: "certain",
        title: "Out-of-band interaction",
        path: "/fetch",
        exchange_id: null,
        evidence: "GET /\u202egnp.exe HTTP/1.1",
      }),
    ]);
    render(<ScannerView projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Findings" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    expect(await screen.findByText("GET /\\u{202E}gnp.exe HTTP/1.1")).toBeTruthy();
  });

  it("shows one issue with every occurrence and opens the exchange of the one picked", async () => {
    vi.mocked(scanFindings).mockResolvedValue([issue({ occurrences: 2 })]);
    vi.mocked(scanOccurrences).mockResolvedValue([
      occurrence({ id: 1, exchange_id: 42, target: "/s?q=1", evidence: "a\u202eb" }),
      occurrence({ id: 2, exchange_id: 43, target: "/s?q=2" }),
    ]);
    render(<ScannerView projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Findings" });
    expect(table.textContent).toContain("http://127.0.0.1:8080");
    expect(table.textContent).toContain("/s · parameter q");
    expect(table.textContent).toContain("2 times");
    fireEvent.keyDown(table, { key: "ArrowDown" });
    const list = await screen.findByRole("list", { name: "Occurrences of Input reflected" });
    await waitFor(() => expect(scanOccurrences).toHaveBeenCalledWith("p1", 1));
    expect(list.textContent).toContain("/s?q=1");
    expect(list.textContent).toContain("/s?q=2");
    // Hidden characters in an occurrence's evidence are shown as escapes.
    expect(list.textContent).toContain("a\\u{202E}b");
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 42));
    fireEvent.click(screen.getByRole("button", { name: "#43" }));
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 43));
  });
});

describe("ScannerView insertion points", () => {
  it("sends the places chosen and holds the scan when none is", async () => {
    vi.mocked(scanActive).mockResolvedValue(report({ answered: 1 }));
    render(<ScannerView projectId="p1" seed={{ row, nonce: 3 }} />);
    const group = screen.getByRole("group", { name: "Where active scans place payloads" });
    fireEvent.click(within(group).getByRole("checkbox", { name: "Cookies" }));
    fireEvent.click(within(group).getByRole("checkbox", { name: "Path segments" }));
    fireEvent.click(screen.getByRole("button", { name: "Active scan this request" }));
    await waitFor(() =>
      expect(scanActive).toHaveBeenCalledWith(
        "p1",
        [42],
        {
          ...DEFAULT_POINTS,
          cookies: true,
          path_segments: true,
        },
        "normal",
      ),
    );
    for (const name of ["Parameters", "JSON values", "XML values", "Cookies", "Path segments"]) {
      fireEvent.click(within(group).getByRole("checkbox", { name }));
    }
    expect(screen.getByText("Choose at least one place for payloads.")).toBeTruthy();
    const button = screen.getByRole("button", { name: "Active scan this request" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
  });
});

describe("ScannerView depth", () => {
  it("sends the depth chosen and says what it sends", async () => {
    vi.mocked(scanActive).mockResolvedValue(report({ answered: 1 }));
    render(<ScannerView projectId="p1" seed={{ row, nonce: 4 }} />);
    const depth = screen.getByRole("combobox", { name: /Active scan depth/ }) as HTMLSelectElement;
    expect(depth.value).toBe("normal");
    fireEvent.change(depth, { target: { value: "thorough" } });
    expect(screen.getByText(/a Windows traversal path/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Active scan this request" }));
    await waitFor(() => expect(scanActive).toHaveBeenCalledWith("p1", [42], DEFAULT_POINTS, "thorough"));
  });
});

describe("ScannerView pause", () => {
  it("pauses, resumes and stops a running active scan", async () => {
    let finish: (r: ActiveScanReport) => void = () => {};
    vi.mocked(scanActive).mockReturnValue(new Promise((resolve) => (finish = resolve)));
    render(<ScannerView projectId="p1" />);
    fireEvent.click(screen.getByRole("button", { name: "Active scan GET history" }));
    const pause = await screen.findByRole("button", { name: "Pause" });
    fireEvent.click(pause);
    await waitFor(() => expect(scanPause).toHaveBeenCalledWith("p1", true));
    const resume = await screen.findByRole("button", { name: "Resume" });
    expect(resume.getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByText("Active scan paused")).toBeTruthy();
    fireEvent.click(resume);
    await waitFor(() => expect(scanPause).toHaveBeenCalledWith("p1", false));
    await screen.findByRole("button", { name: "Pause" });
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    await waitFor(() => expect(scanCancel).toHaveBeenCalledWith("p1"));
    // Until the engine answers, the screen says it is stopping, not scanning.
    expect(await screen.findByText("Stopping…")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("Nothing new is sent");
    expect((screen.getByRole("button", { name: "Stop" }) as HTMLButtonElement).disabled).toBe(true);
    finish(report({ cancelled: true, answered: 2 }));
    expect(await screen.findByText(/Stopped before it finished/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Pause" })).toBeNull();
  });
});

describe("ScannerView states", () => {
  it("says the findings could not be loaded, never that it is still loading, and retries", async () => {
    vi.mocked(scanFindings)
      .mockRejectedValueOnce({ code: "internal", message: "database is locked" })
      .mockResolvedValueOnce([]);
    render(<ScannerView projectId="p1" />);
    expect(await screen.findByText("The findings could not be loaded")).toBeTruthy();
    expect(screen.getByText(/database is locked/)).toBeTruthy();
    expect(screen.queryByText("Loading…")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("No findings yet")).toBeTruthy();
  });

  it("says a finished scan found nothing rather than that none has run", async () => {
    vi.mocked(scanFindings).mockResolvedValue([]);
    vi.mocked(scanPassive).mockResolvedValue([]);
    render(<ScannerView projectId="p1" />);
    expect(await screen.findByText("No findings yet")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Scan history" }));
    expect(await screen.findByText("That scan found nothing")).toBeTruthy();
    expect(screen.getByText(/passive checks found no issue/)).toBeTruthy();
  });

  it("says when a refresh fails and keeps the list it has", async () => {
    vi.mocked(scanFindings)
      .mockResolvedValueOnce([issue({ id: 9, title: "Kept issue" })])
      .mockRejectedValueOnce({ code: "internal", message: "disk full" });
    render(<ScannerView projectId="p1" />);
    expect(await screen.findByText("Kept issue")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/could not be refreshed/)).toBeTruthy();
    expect(screen.getByText("Kept issue")).toBeTruthy();
  });
});

describe("ScannerView issue state", () => {
  it("names the state, never as fixed, and lets the tester dismiss and reopen", async () => {
    const notFound = issue({ id: 5, title: "Input reflected", retest_clean_at: 1_700_000_000_000 });
    vi.mocked(scanFindings)
      .mockResolvedValueOnce([notFound, issue({ id: 6, title: "Other", severity: "low" })])
      .mockResolvedValueOnce([{ ...notFound, retest_clean_at: null }, issue({ id: 6, title: "Other", severity: "low" })]);
    render(<ScannerView projectId="p1" />);
    expect(await screen.findByText("Not found in last scan")).toBeTruthy();
    expect(screen.queryByText(/fixed/i)).toBeNull();
    fireEvent.click(screen.getByText("Input reflected"));
    const state = screen.getByRole("group", { name: "What became of this issue" });
    expect(state.textContent).toContain("its answers showed it is gone");
    fireEvent.click(within(state).getByRole("button", { name: "Reopen" }));
    await waitFor(() => expect(scanIssueDismiss).toHaveBeenCalledWith("p1", 5, false));
    await waitFor(() => expect(screen.queryByText("Not found in last scan")).toBeNull());
    fireEvent.click(within(screen.getByRole("group", { name: "What became of this issue" })).getByRole("button", { name: "Dismiss" }));
    await waitFor(() => expect(scanIssueDismiss).toHaveBeenCalledWith("p1", 5, true));
  });

  it("says on an open issue why the last scan did not re-test it", async () => {
    vi.mocked(scanFindings).mockResolvedValueOnce([
      issue({ id: 5, title: "Input reflected", retest_note: "the value did not come back" }),
    ]);
    render(<ScannerView projectId="p1" />);
    fireEvent.click(await screen.findByText("Input reflected"));
    const state = screen.getByRole("group", { name: "What became of this issue" });
    expect(state.textContent).toContain(
      "Open Found and not set aside. The last scan did not re-test it: the value did not come back. " +
        "Check it by hand, then mark it as fixed if it is gone.",
    );
    expect(within(state).getByRole("button", { name: "Dismiss" })).toBeTruthy();
  });

  it("says when no scan can show that an issue is gone", async () => {
    vi.mocked(scanFindings).mockResolvedValueOnce([
      issue({ id: 5, title: "Database error in response", retest_unproven: true }),
    ]);
    render(<ScannerView projectId="p1" />);
    fireEvent.click(await screen.findByText("Database error in response"));
    const state = screen.getByRole("group", { name: "What became of this issue" });
    expect(state.textContent).toContain(
      "The last scan can't show whether this is gone. Check it by hand, then mark it as fixed.",
    );
    expect(state.textContent).not.toContain("did not re-test");
  });

  it("lets the tester mark an open issue as fixed, as their own word, and reopen it", async () => {
    const open = issue({ id: 5, title: "Database error in response", retest_unproven: true });
    const fixed = { ...open, retest_unproven: false, fixed_at: 1_700_000_000_000 };
    const other = issue({ id: 6, title: "Other", severity: "low" });
    vi.mocked(scanFindings)
      .mockResolvedValueOnce([open, other])
      .mockResolvedValueOnce([fixed, other])
      .mockResolvedValueOnce([{ ...open, retest_unproven: false }, other]);
    render(<ScannerView projectId="p1" />);
    fireEvent.click(await screen.findByText("Database error in response"));
    const state = () => screen.getByRole("group", { name: "What became of this issue" });
    expect(within(state()).queryByRole("button", { name: "Reopen" })).toBeNull();
    fireEvent.click(within(state()).getByRole("button", { name: "Mark as fixed" }));
    await waitFor(() => expect(scanIssueMarkFixed).toHaveBeenCalledWith("p1", 5));
    await waitFor(() => expect(state().textContent).toContain("Marked as fixed"));
    expect(state().textContent).toContain("Your word, not a scan's result. A scan that finds it again opens it.");
    expect(within(state()).queryByRole("button", { name: "Mark as fixed" })).toBeNull();
    expect(document.activeElement).toBe(state());
    // Not counted as open, and below what is.
    const counts = screen.getByRole("group", { name: "Findings by severity" });
    expect(counts.textContent).toContain("High 0");
    expect(counts.textContent).toContain("Low 1");
    expect(counts.textContent).toContain("Marked as fixed 1");
    const rows = within(screen.getByRole("region", { name: "Findings" })).getAllByRole("row");
    expect(rows[1]?.textContent).toContain("Other");
    expect(rows[2]?.textContent).toContain("Marked as fixed");
    // Taken back by the tester: open, and nothing was found again.
    fireEvent.click(within(state()).getByRole("button", { name: "Reopen" }));
    await waitFor(() => expect(scanIssueDismiss).toHaveBeenLastCalledWith("p1", 5, false));
    await waitFor(() => expect(counts.textContent).toContain("High 1"));
    expect(screen.queryByText(/found again|Open again/)).toBeNull();
  });

  it("says when a scan finds an issue again that was marked as fixed", async () => {
    const fixed = issue({ id: 5, title: "Input reflected", fixed_at: 1_700_000_000_000 });
    vi.mocked(scanFindings).mockResolvedValueOnce([fixed]);
    vi.mocked(scanPassive).mockResolvedValueOnce([{ ...fixed, fixed_at: null, last_seen_at: 1_700_000_600_000 }]);
    render(<ScannerView projectId="p1" />);
    fireEvent.click(await screen.findByText("Input reflected"));
    expect(screen.queryByText(/found again/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Scan history" }));
    expect(await screen.findByText("1 issue you marked as fixed was found again, so it is open.")).toBeTruthy();
    const state = screen.getByRole("group", { name: "What became of this issue" });
    expect(state.textContent).toMatch(/Open again You marked it as fixed .*, and it was found again /);
    expect(within(screen.getByRole("region", { name: "Findings" })).getByText("Open again")).toBeTruthy();
    expect(screen.getByRole("group", { name: "Findings by severity" }).textContent).toContain("High 1");
  });

  it("does not let a late read bring back a mark that was taken back", async () => {
    const fixed = issue({ id: 5, title: "Input reflected", fixed_at: 1_700_000_000_000 });
    let late: (f: ScanIssue[]) => void = () => undefined;
    vi.mocked(scanFindings)
      .mockResolvedValueOnce([fixed])
      .mockImplementationOnce(() => new Promise((done) => (late = done)))
      .mockResolvedValue([{ ...fixed, fixed_at: null }]);
    render(<ScannerView projectId="p1" />);
    fireEvent.click(await screen.findByText("Input reflected"));
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    fireEvent.click(screen.getByRole("button", { name: "Reopen" }));
    await screen.findByRole("button", { name: "Mark as fixed" });
    await act(async () => late([fixed]));
    expect(screen.queryByText(/found again|Marked as fixed/)).toBeNull();
  });

  it("counts dismissed issues apart and lists them last", () => {
    expect(issueState(issue({ dismissed_at: 1, retest_clean_at: 1 }))).toBe("Dismissed");
    expect(issueState(issue({ retest_clean_at: 1 }))).toBe("Not found in last scan");
    expect(issueState(issue({ fixed_at: 1, retest_clean_at: 1 }))).toBe("Marked as fixed");
    expect(issueState(issue({}))).toBeNull();
    // Open means none of the three.
    expect([{}, { fixed_at: 1 }, { retest_clean_at: 1 }, { dismissed_at: 1 }].map((o) => isOpen(issue(o)))).toEqual([
      true,
      false,
      false,
      false,
    ]);
  });

  it("keeps a dismissed issue out of the severity counts", async () => {
    vi.mocked(scanFindings).mockResolvedValue([
      issue({ id: 1, title: "Gone", dismissed_at: 5 }),
      issue({ id: 2, title: "Live", severity: "medium" }),
    ]);
    render(<ScannerView projectId="p1" />);
    const counts = await screen.findByRole("group", { name: "Findings by severity" });
    await waitFor(() => expect(counts.textContent).toContain("Dismissed 1"));
    expect(counts.textContent).toMatch(/High 0/);
  });
});

describe("ScannerView Burp export", () => {
  it("leaves dismissed issues out of the Burp export unless asked", async () => {
    vi.mocked(scanFindings).mockResolvedValue([
      issue({ id: 1, title: "Gone", dismissed_at: 5 }),
      issue({ id: 2, title: "Live" }),
    ]);
    vi.mocked(scanReportSave).mockResolvedValue("/tmp/x.xml");
    render(<ScannerView projectId="p1" projectName="lab" />);
    const burp = await screen.findByRole("button", { name: "Export Burp issues" });
    fireEvent.click(burp);
    await waitFor(() => expect(scanReportSave).toHaveBeenCalledWith("p1", "lab", "burp-issues", false));
    await waitFor(() => expect((burp as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole("checkbox", { name: "Include dismissed issues" }));
    fireEvent.click(burp);
    await waitFor(() => expect(scanReportSave).toHaveBeenLastCalledWith("p1", "lab", "burp-issues", true));
    // The HTML report never drops them.
    fireEvent.click(screen.getByRole("button", { name: "Export HTML" }));
    await waitFor(() => expect(scanReportSave).toHaveBeenLastCalledWith("p1", "lab", "html", false));
  });

  it("offers the choice only when an issue is dismissed", async () => {
    vi.mocked(scanFindings).mockResolvedValue([issue({ id: 2, title: "Live" })]);
    render(<ScannerView projectId="p1" />);
    await screen.findByRole("button", { name: "Export Burp issues" });
    expect(screen.queryByRole("checkbox", { name: "Include dismissed issues" })).toBeNull();
  });
});

describe("ScannerView progress", () => {
  const counts = {
    requests: 3,
    request: 2,
    target: "GET http://lab.test/s?q=1\u202e",
    sent: 41,
    answered: 38,
    refused: 0,
    failed: 3,
    hits: 1,
    paused: false,
  };

  it("words the engine's counts and nothing else", () => {
    expect(progressLine(counts)).toBe("Request 2 of 3 · 41 probes sent: 38 answered, 3 failed · 1 finding so far");
    expect(progressLine({ ...counts, request: 0, sent: 0, answered: 0, failed: 0, hits: 0 })).toBe(
      "3 requests to probe · 0 probes sent: 0 answered · 0 findings so far",
    );
  });

  it("asks for progress while a scan runs and stops asking when it ends", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let finish: (r: ActiveScanReport) => void = () => {};
      vi.mocked(scanActive).mockReturnValue(new Promise((resolve) => (finish = resolve)));
      vi.mocked(scanProgress).mockResolvedValue(counts);
      render(<ScannerView projectId="p1" />);
      fireEvent.click(screen.getByRole("button", { name: "Active scan GET history" }));
      await vi.advanceTimersByTimeAsync(600);
      expect(await screen.findByText("Request 2 of 3")).toBeTruthy();
      // The bar counts requests finished; its text is the whole line of counts.
      const bar = screen.getByRole("progressbar", { name: "Requests probed" });
      expect(bar.getAttribute("aria-valuenow")).toBe("1");
      expect(bar.getAttribute("aria-valuetext")).toBe(progressLine(counts));
      expect(within(screen.getByRole("region", { name: "Active scan" })).getByText("41")).toBeTruthy();
      // Only the state sentence is live: counts that change twice a second would flood a screen reader.
      expect(screen.getByRole("status").textContent).toContain("Active scan running");
      // Target text is shown as text: a hidden character comes out escaped.
      expect(screen.getByText(/GET http:\/\/lab\.test\/s\?q=1\\u\{202E\}/)).toBeTruthy();
      const asked = vi.mocked(scanProgress).mock.calls.length;
      // Paced: about two asks a second, however fast the scan runs.
      await vi.advanceTimersByTimeAsync(2000);
      const more = vi.mocked(scanProgress).mock.calls.length - asked;
      expect(more).toBeGreaterThanOrEqual(3);
      expect(more).toBeLessThanOrEqual(5);
      finish(report({ answered: 41 }));
      await waitFor(() => expect(screen.queryByRole("progressbar")).toBeNull());
      const done = vi.mocked(scanProgress).mock.calls.length;
      await vi.advanceTimersByTimeAsync(2000);
      expect(vi.mocked(scanProgress).mock.calls.length).toBe(done);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("issue wording", () => {
  it("names an origin-wide issue as every page and leaves out a default port", () => {
    const f = issue({ scheme: "https", port: 443, host: "lab.test", path: "", point: null });
    expect(issueOrigin(f)).toBe("https://lab.test");
    expect(issuePlace(f)).toBe("every page");
  });
  it("shows only the host when the origin is not known", () => {
    expect(issueOrigin(issue({ scheme: null, port: null }))).toBe("127.0.0.1");
  });
  it("counts sightings past the cap", () => {
    expect(seenText(issue({ occurrences: 1 }))).toBe("once");
    expect(seenText(issue({ occurrences: 1000, occurrences_dropped: 5 }))).toBe(
      "1005 times (1000 kept)",
    );
  });
});

function view(id: number, request: string, responseBody: string | null): ExchangeView {
  return {
    row: { ...row, id },
    request: { head: request, body: null },
    response:
      responseBody === null
        ? null
        : {
            head: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
            body: {
              size: responseBody.length,
              truncated: false,
              stored: true,
              raw: responseBody,
              raw_shortened: false,
              decoded: null,
              decoded_shortened: false,
              decode_problem: null,
              binary: false,
            },
          },
    original_request: null,
    original_response: null,
  };
}

describe("ScannerView probe evidence", () => {
  it("marks the first line of the evidence, or the name it quotes", () => {
    expect(evidenceMark(null)).toBeUndefined();
    expect(evidenceMark("ab")).toBeUndefined();
    expect(evidenceMark("\n  <b>x</b> came back  \nmore")).toBe("<b>x</b> came back");
    expect(evidenceMark("query parameter `token` in the URL")).toBe("token");
    expect(evidenceMark("x".repeat(300))).toHaveLength(200);
  });

  it("finds the mark without case and ignores needles under three characters", () => {
    expect(findMark("Server: APACHE", "apache")).toEqual([8, 14]);
    expect(findMark("abc", "ab")).toBeNull();
    expect(findMark("abc", "xyz")).toBeNull();
  });

  it("shows the probe that showed the finding, response first, with the evidence marked", async () => {
    vi.mocked(scanFindings).mockResolvedValue([
      issue({ evidence_exchange_id: 77, evidence: "\"'<>" }),
    ]);
    vi.mocked(historyExchange).mockImplementation((_p, id) =>
      Promise.resolve(
        id === 77
          ? view(77, "GET /s?q=%22%27%3C%3E HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "<p>\"'<></p>")
          : view(42, "GET /s?q=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "<p>1</p>"),
      ),
    );
    render(<ScannerView projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Findings" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    expect(await screen.findByText("Probe that showed it")).toBeTruthy();
    expect(screen.getByText("Recorded request")).toBeTruthy();
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 77));
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 42));
    const probe = await screen.findByLabelText("Response of exchange #77");
    const marks = probe.querySelectorAll("mark.http-mark");
    expect(marks).toHaveLength(1);
    expect(marks[0]?.textContent).toBe("\"'<>");
    // The recorded request is not marked when a probe is shown.
    const recorded = await screen.findByLabelText("Request of exchange #42");
    expect(recorded.querySelectorAll("mark")).toHaveLength(0);
  });

  it("says the probe's exchange was deleted and still shows the recorded request", async () => {
    vi.mocked(scanFindings).mockResolvedValue([issue({ evidence_deleted: true })]);
    vi.mocked(historyExchange).mockResolvedValue(
      view(42, "GET /s?q=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", null),
    );
    render(<ScannerView projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Findings" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    expect(
      await screen.findByText(
        "The probe's exchange was deleted from history. Scan again to see a new one.",
      ),
    ).toBeTruthy();
    expect(screen.getByText("Recorded request")).toBeTruthy();
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 42));
    expect(historyExchange).toHaveBeenCalledTimes(1);
  });

  it("calls the exchange plainly Exchange when there is no probe", async () => {
    vi.mocked(scanFindings).mockResolvedValue([issue({ evidence: "Server: Apache/2.4" })]);
    vi.mocked(historyExchange).mockResolvedValue(
      view(42, "GET /s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "Server: Apache/2.4 here"),
    );
    render(<ScannerView projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Findings" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    expect(await screen.findByText("Exchange")).toBeTruthy();
    expect(screen.queryByText("Probe that showed it")).toBeNull();
  });
});

describe("ScannerView issue catalogue", () => {
  it("says what this kind of issue is, with its usual fix and CWE as text", async () => {
    vi.mocked(scanIssueTypes).mockResolvedValue([
      {
        kind: "reflected-input",
        name: "Input returned in response (reflected)",
        background: "Input sent in the request came back unescaped.",
        remediation: "Encode output for the place it is written.",
        cwe: 79,
        cwe_url: "https://cwe.mitre.org/data/definitions/79.html",
      },
    ]);
    vi.mocked(scanFindings).mockResolvedValue([issue({})]);
    render(<ScannerView projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Findings" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    expect(await screen.findByText("About this kind of issue")).toBeTruthy();
    expect(screen.getByText("Input returned in response (reflected)")).toBeTruthy();
    expect(screen.getByText("Input sent in the request came back unescaped.")).toBeTruthy();
    expect(screen.getByText("Usual fix: Encode output for the place it is written.")).toBeTruthy();
    expect(screen.getByText("· CWE-79")).toBeTruthy();
    // The CWE is text, never a link out of the app.
    expect(screen.queryByRole("link", { name: /CWE/ })).toBeNull();
    expect(scanIssueTypes).toHaveBeenCalledTimes(1);
  });

  it("leaves the section out for a kind the catalogue lacks and says when it could not be read", async () => {
    vi.mocked(scanFindings).mockResolvedValue([issue({})]);
    vi.mocked(scanIssueTypes).mockResolvedValue([]);
    const first = render(<ScannerView projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Findings" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    await screen.findByText("What to do");
    expect(screen.queryByText("About this kind of issue")).toBeNull();
    first.unmount();

    vi.mocked(scanIssueTypes).mockRejectedValue({ code: "internal", message: "x" });
    render(<ScannerView projectId="p1" />);
    const again = await screen.findByRole("region", { name: "Findings" });
    fireEvent.keyDown(again, { key: "ArrowDown" });
    expect(
      await screen.findByText("The description of this kind of issue could not be read."),
    ).toBeTruthy();
  });
});

describe("ScannerView out-of-band checks", () => {
  it("words the engine's state and reason", () => {
    expect(oobLine({ on: true, payload_domain: "cb.example.org", reason: null })).toContain(
      "Out-of-band checks are on: each place chosen also gets a blind SSRF URL and a blind command injection lookup under cb.example.org.",
    );
    expect(
      oobLine({
        on: false,
        payload_domain: null,
        reason: "the out-of-band client is off for this project; turn it on in Collaborator settings",
      }),
    ).toBe(
      "Out-of-band checks are off: the out-of-band client is off for this project; turn it on in Collaborator settings. Active scans place no Collaborator payloads.",
    );
    expect(oobLine("error")).toBe("Whether out-of-band checks are on could not be read.");
  });

  it("says in the scan setup whether payloads will be planted and reads it again", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      vi.mocked(scanOobState).mockResolvedValue({
        on: false,
        payload_domain: null,
        reason: "the out-of-band client is off for this project; turn it on in Collaborator settings",
      });
      render(<ScannerView projectId="p1" />);
      expect(await screen.findByText(/Out-of-band checks are off: the out-of-band client is off/)).toBeTruthy();
      vi.mocked(scanOobState).mockResolvedValue({ on: true, payload_domain: "cb.example.org", reason: null });
      await vi.advanceTimersByTimeAsync(5_000);
      expect(await screen.findByText(/Out-of-band checks are on: .* under cb\.example\.org\./)).toBeTruthy();
      expect(scanOobState).toHaveBeenCalledWith("p1");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("ScannerView Collaborator refresh", () => {
  it("reads the findings again when a Collaborator poll brings callbacks", async () => {
    vi.mocked(scanFindings).mockResolvedValue([]);
    const { rerender } = render(<ScannerView projectId="p1" oobFindingsSeq={0} />);
    await waitFor(() => expect(scanFindings).toHaveBeenCalledTimes(1));
    vi.mocked(scanFindings).mockResolvedValue([issue({ kind: "ssrf-oob", title: "Blind SSRF" })]);
    rerender(<ScannerView projectId="p1" oobFindingsSeq={1} />);
    await waitFor(() => expect(scanFindings).toHaveBeenCalledTimes(2));
    expect(await screen.findByText("Blind SSRF")).toBeTruthy();
    // The same count again reads nothing more.
    rerender(<ScannerView projectId="p1" oobFindingsSeq={1} />);
    expect(scanFindings).toHaveBeenCalledTimes(2);
  });
});

describe("ScannerView scan this host", () => {
  const crawled = (over: Partial<CrawlReport>): CrawlReport => ({
    pages_fetched: 2,
    links_found: 1,
    truncated: false,
    findings: [],
    exchange_ids: [51, 52],
    ...over,
  });
  const host = { scheme: "http" as const, host: "lab.test", port: 8080, start: "/" };

  it("starts the crawl at the host's start path", () => {
    expect(hostRoot(host)).toBe("http://lab.test:8080/");
    expect(hostRoot({ scheme: "https", host: "a.test", port: 443, start: "/" })).toBe("https://a.test/");
    expect(hostRoot({ scheme: "http", host: "::1", port: 80, start: "/" })).toBe("http://[::1]/");
    expect(hostRoot({ scheme: "https", host: "a.test", port: 443, start: "/app/home" })).toBe(
      "https://a.test/app/home",
    );
  });

  it("starts a host whose scope admits only a folder at the in-scope page nearest the root", async () => {
    vi.mocked(crawlRun).mockResolvedValue(crawled({ exchange_ids: [] }));
    render(<ScannerView projectId="p1" seed={{ host: { ...host, start: "/app/" }, nonce: 1 }} />);
    const panel = await screen.findByRole("region", { name: "Host to scan" });
    expect(panel.textContent).toContain("the in-scope page nearest the root");
    fireEvent.click(within(panel).getByRole("button", { name: "Crawl and scan" }));
    await waitFor(() => expect(crawlRun).toHaveBeenCalledWith("p1", ["http://lab.test:8080/app/"], 100, 3));
  });

  it("says what the crawl did and whether the active scan follows", () => {
    expect(crawlSummary("http://a.test/", crawled({}), false)).toBe(
      "Crawl of http://a.test/: 2 pages fetched and recorded, 1 new link found. The passive checks read each page. The active scan audits exactly these 2 requests.",
    );
    expect(crawlSummary("http://a.test/", crawled({ truncated: true }), true)).toContain(
      "It stopped at the page limit with links left to fetch. Stopped before the active scan; nothing more was sent.",
    );
    expect(
      crawlSummary("http://a.test/", crawled({ pages_fetched: 0, links_found: 0, exchange_ids: [] }), false),
    ).toContain("so no active scan ran.");
  });

  it("crawls the host, then actively scans exactly what the crawl recorded", async () => {
    vi.mocked(crawlRun).mockResolvedValue(crawled({}));
    vi.mocked(scanActive).mockResolvedValue(report({ exchanges: 2, answered: 8 }));
    render(<ScannerView projectId="p1" seed={{ host, nonce: 1 }} />);
    const panel = await screen.findByRole("region", { name: "Host to scan" });
    expect(panel.textContent).toContain("http://lab.test:8080/");
    fireEvent.change(within(panel).getByLabelText("Pages at most"), { target: { value: "40" } });
    fireEvent.change(within(panel).getByLabelText("Link depth"), { target: { value: "2" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Crawl and scan" }));
    await waitFor(() => expect(crawlRun).toHaveBeenCalledWith("p1", ["http://lab.test:8080/"], 40, 2));
    await waitFor(() => expect(scanActive).toHaveBeenCalledWith("p1", [51, 52], DEFAULT_POINTS, "normal"));
    expect(await screen.findByText(/The active scan audits exactly these 2 requests/)).toBeTruthy();
    expect(await screen.findByText(/Active scan of 2 requests/)).toBeTruthy();
  });

  it("stops at the crawl when asked and sends no active scan", async () => {
    let finish: (r: CrawlReport) => void = () => {};
    vi.mocked(crawlRun).mockReturnValue(new Promise((resolve) => (finish = resolve)));
    render(<ScannerView projectId="p1" seed={{ host, nonce: 1 }} />);
    const panel = await screen.findByRole("region", { name: "Host to scan" });
    fireEvent.click(within(panel).getByRole("button", { name: "Crawl and scan" }));
    fireEvent.click(await screen.findByRole("button", { name: "Stop crawl" }));
    expect(crawlCancel).toHaveBeenCalledWith("p1");
    finish(crawled({ pages_fetched: 1, exchange_ids: [51] }));
    expect(await screen.findByText(/Stopped before the active scan; nothing more was sent/)).toBeTruthy();
    expect(scanActive).not.toHaveBeenCalled();
  });

  it("holds the crawl until its limits are whole numbers in range", async () => {
    render(<ScannerView projectId="p1" seed={{ host, nonce: 1 }} />);
    const panel = await screen.findByRole("region", { name: "Host to scan" });
    const start = within(panel).getByRole("button", { name: "Crawl and scan" }) as HTMLButtonElement;
    expect(start.disabled).toBe(false);
    fireEvent.change(within(panel).getByLabelText("Pages at most"), { target: { value: "0" } });
    expect(start.disabled).toBe(true);
    expect(within(panel).getByText("Pages at most: Give a whole number from 1 to 300.")).toBeTruthy();
    fireEvent.change(within(panel).getByLabelText("Pages at most"), { target: { value: "10" } });
    fireEvent.change(within(panel).getByLabelText("Link depth"), { target: { value: "11" } });
    expect(start.disabled).toBe(true);
    expect(within(panel).getByText("Link depth: Give a whole number from 0 to 10.")).toBeTruthy();
    expect(crawlRun).not.toHaveBeenCalled();
  });
});

describe("ScannerView crawl progress", () => {
  const host = { scheme: "http" as const, host: "lab.test", port: 8080, start: "/" };

  it("words the engine's crawl counts and nothing else", () => {
    expect(crawlLine("http://a.test/", null)).toBe(
      "Crawling http://a.test/. Pages are recorded in history as they are fetched. The active scan starts when the crawl ends.",
    );
    expect(
      crawlLine("http://a.test/", {
        pages_fetched: 3,
        max_pages: 100,
        failed: 1,
        links_found: 9,
        queued: 6,
        current: "http://a.test:80/about",
      }),
    ).toBe(
      "Crawling http://a.test/: 3 of at most 100 pages fetched, 6 links waiting, 1 failed or refused by scope. Now fetching http://a.test:80/about. The active scan starts when the crawl ends.",
    );
  });

  it("asks for the crawl's progress while it runs, shows it, and stops asking when it ends", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let finish: (r: CrawlReport) => void = () => {};
      vi.mocked(crawlRun).mockReturnValue(new Promise((resolve) => (finish = resolve)));
      vi.mocked(crawlProgress).mockResolvedValue({
        pages_fetched: 2,
        max_pages: 100,
        failed: 0,
        links_found: 4,
        queued: 3,
        current: "http://lab.test:8080/b",
      });
      render(<ScannerView projectId="p1" seed={{ host, nonce: 1 }} />);
      const panel = await screen.findByRole("region", { name: "Host to scan" });
      fireEvent.click(within(panel).getByRole("button", { name: "Crawl and scan" }));
      await vi.advanceTimersByTimeAsync(600);
      expect(
        await screen.findByText(/2 of at most 100 pages fetched, 3 links waiting\. Now fetching http:\/\/lab\.test:8080\/b\./),
      ).toBeTruthy();
      expect(crawlProgress).toHaveBeenCalledWith("p1");
      finish({ pages_fetched: 2, links_found: 4, truncated: false, findings: [], exchange_ids: [] });
      await waitFor(() => expect(screen.queryByText(/Now fetching/)).toBeNull());
      const asked = vi.mocked(crawlProgress).mock.calls.length;
      await vi.advanceTimersByTimeAsync(3_000);
      expect(vi.mocked(crawlProgress).mock.calls.length).toBe(asked);
    } finally {
      vi.useRealTimers();
    }
  });
});
