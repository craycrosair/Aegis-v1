// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// A run belongs to its project: sending another request to the tool, or
// opening another project and coming back, must leave its Stop and its result.
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  crawlCancel,
  crawlRun,
  intruderCancel,
  intruderRun,
  scanActive,
  scanCancel,
  scanFindings,
  scanIssueTypes,
  scanOobState,
  scanPassive,
  scanProgress,
  sequencerCancel,
  sequencerRun,
} from "../api";
import type { ActiveScanReport } from "../bindings/ActiveScanReport";
import type { CrawlReport } from "../bindings/CrawlReport";
import type { HistoryRow } from "../bindings/HistoryRow";
import type { IntruderReport } from "../bindings/IntruderReport";
import type { SequencerReport } from "../bindings/SequencerReport";
import { CrawlView } from "./CrawlView";
import { IntruderView, MARKER, type IntruderSeed } from "./IntruderView";
import { KeptProvider } from "./kept";
import { ScannerView } from "./ScannerView";
import { SequencerView } from "./SequencerView";

vi.mock("../api", () => ({
  crawlCancel: vi.fn(() => Promise.resolve()),
  crawlRun: vi.fn(),
  historyExchange: vi.fn(() => new Promise(() => undefined)),
  intruderCancel: vi.fn(() => Promise.resolve()),
  intruderPreview: vi.fn(),
  intruderRun: vi.fn(),
  scanActive: vi.fn(),
  scanCancel: vi.fn(() => Promise.resolve()),
  scanClear: vi.fn(),
  scanFindings: vi.fn(),
  scanIssueDismiss: vi.fn(),
  scanIssueMarkFixed: vi.fn(),
  scanIssueTypes: vi.fn(),
  scanOccurrences: vi.fn(),
  scanOobState: vi.fn(),
  scanPassive: vi.fn(),
  scanPause: vi.fn(),
  scanProgress: vi.fn(),
  scanReportSave: vi.fn(),
  sequencerCancel: vi.fn(() => Promise.resolve()),
  sequencerRun: vi.fn(),
}));

function later<T>() {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

/** Shows `view`, or nothing, as when another project is open. */
function host(view: ReactElement | null) {
  return <KeptProvider>{view}</KeptProvider>;
}

function seed(over: Partial<IntruderSeed> = {}): IntruderSeed {
  return {
    scheme: "http",
    host: "lab.test",
    port: 80,
    template: `GET /first?q=${MARKER}1${MARKER} HTTP/1.1\r\nHost: lab.test\r\n\r\n`,
    ...over,
  };
}

const scanRow = (id: number, path: string) =>
  ({ id, scheme: "http", method: "GET", host: "lab.test", port: 80, path, source: "proxy" }) as HistoryRow;

beforeEach(() => {
  vi.mocked(scanFindings).mockResolvedValue([]);
  vi.mocked(scanPassive).mockResolvedValue([]);
  vi.mocked(scanProgress).mockResolvedValue(null);
  vi.mocked(scanIssueTypes).mockResolvedValue([]);
  vi.mocked(scanOobState).mockResolvedValue({ on: false, payload_domain: null, reason: "off" });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("a run outlives what is shown", () => {
  it("keeps Intruder's Cancel and results when another request arrives", async () => {
    const run = later<IntruderReport>();
    vi.mocked(intruderRun).mockReturnValue(run.promise);
    const view = render(host(<IntruderView projectId="p1" seed={seed()} />));
    fireEvent.change(screen.getByLabelText(/^Items/), { target: { value: "a" } });
    fireEvent.click(screen.getByRole("button", { name: "Start attack" }));
    await screen.findByRole("button", { name: "Cancel" });

    view.rerender(host(<IntruderView projectId="p1" seed={seed({ template: "GET /second HTTP/1.1\r\n\r\n" })} />));
    expect((screen.getByLabelText("Request template") as HTMLTextAreaElement).value).toContain("/second");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(intruderCancel).toHaveBeenCalledWith("p1");

    await act(async () => {
      run.resolve({
        total: 1,
        positions: 1,
        match_terms: [],
        extract_terms: [],
        truncated: false,
        rows: [
          { index: 1, payloads: ["a"], position: 1, exchange_id: 5, status: 200, body_size: 3, duration_ms: 4, matches: [], extracts: [], reflected: false, error: null },
        ],
      });
      await run.promise;
    });
    // The results name the attack they are of, not the request now shown.
    expect(await screen.findByText(/GET \/first.*on lab\.test:80/)).toBeTruthy();
  });

  it("finds Intruder's attack again after another project was open", async () => {
    vi.mocked(intruderRun).mockReturnValue(new Promise(() => undefined));
    const view = render(host(<IntruderView projectId="p1" seed={seed()} />));
    fireEvent.change(screen.getByLabelText(/^Items/), { target: { value: "a" } });
    fireEvent.click(screen.getByRole("button", { name: "Start attack" }));
    await screen.findByRole("button", { name: "Cancel" });
    view.rerender(host(<IntruderView key="p2" projectId="p2" seed={null} />));
    expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();
    view.rerender(host(<IntruderView key="p1" projectId="p1" seed={null} />));
    expect(screen.getByRole("button", { name: "Cancel" })).toBeTruthy();
  });

  it("keeps an active scan's Stop when another request is sent to Scanner", async () => {
    vi.mocked(scanActive).mockReturnValue(new Promise(() => undefined));
    const view = render(host(<ScannerView projectId="p1" seed={{ row: scanRow(1, "/one"), nonce: 1 }} />));
    fireEvent.click(await screen.findByRole("button", { name: "Active scan this request" }));
    await screen.findByRole("button", { name: "Stop" });
    view.rerender(host(<ScannerView projectId="p1" seed={{ row: scanRow(2, "/two"), nonce: 2 }} />));
    expect(screen.getByLabelText("Request to scan").textContent).toContain("/two");
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    expect(scanCancel).toHaveBeenCalledWith("p1");
    // No second scan can start over the first.
    expect((screen.getByRole("button", { name: "Active scan this request" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows a scan's result and progress after another project was open", async () => {
    const run = later<ActiveScanReport>();
    vi.mocked(scanActive).mockReturnValue(run.promise);
    const view = render(host(<ScannerView projectId="p1" seed={null} />));
    fireEvent.click(await screen.findByRole("button", { name: "Active scan GET history" }));
    await screen.findByRole("button", { name: "Stop" });
    view.rerender(host(null));
    view.rerender(host(<ScannerView projectId="p1" seed={null} />));
    expect(screen.getByRole("button", { name: "Stop" })).toBeTruthy();
    view.rerender(host(null));
    await act(async () => {
      run.resolve({ exchanges: 2, answered: 7, refused: 0, failed: 0, truncated: false, cancelled: false, errors: [], findings: [], oob_planted: 0 });
      await run.promise;
    });
    view.rerender(host(<ScannerView projectId="p1" seed={null} />));
    expect(await screen.findByText(/7 probes answered/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Stop" })).toBeNull();
  });

  it("does not go on to the active scan when a host's crawl was stopped from the view shown later", async () => {
    const crawl = later<CrawlReport>();
    vi.mocked(crawlRun).mockReturnValue(crawl.promise);
    const target = { scheme: "http" as const, host: "lab.test", port: 80, start: "/" };
    const view = render(host(<ScannerView projectId="p1" seed={{ host: target, nonce: 1 }} />));
    fireEvent.click(await screen.findByRole("button", { name: "Crawl and scan" }));
    await waitFor(() => expect(crawlRun).toHaveBeenCalled());
    view.rerender(host(null));
    view.rerender(host(<ScannerView projectId="p1" seed={null} />));
    fireEvent.click(screen.getByRole("button", { name: /^Stop/ }));
    expect(crawlCancel).toHaveBeenCalledWith("p1");
    await act(async () => {
      crawl.resolve({ pages_fetched: 1, links_found: 0, truncated: false, exchange_ids: [4], findings: [] } as unknown as CrawlReport);
      await crawl.promise;
    });
    expect(scanActive).not.toHaveBeenCalled();
  });

  it("keeps Sequencer's and Crawl's Stop", async () => {
    vi.mocked(sequencerRun).mockReturnValue(new Promise<SequencerReport>(() => undefined));
    vi.mocked(crawlRun).mockReturnValue(new Promise(() => undefined));
    const request = "GET /token HTTP/1.1\r\n\r\n";
    const both = (r: string) => (
      <>
        <SequencerView projectId="p1" seed={{ scheme: "http", host: "lab.test", port: 80, request: r }} />
        <CrawlView projectId="p1" />
      </>
    );
    const view = render(host(both(request)));
    fireEvent.change(screen.getByLabelText("Cookie name"), { target: { value: "sid" } });
    fireEvent.click(screen.getByRole("button", { name: "Start collection" }));
    fireEvent.click(screen.getByRole("button", { name: "Start crawl" }));
    await waitFor(() => expect(screen.getAllByRole("button", { name: "Stop" })).toHaveLength(2));
    view.rerender(host(both("GET /other HTTP/1.1\r\n\r\n")));
    expect((screen.getByLabelText("Base request") as HTMLTextAreaElement).value).toContain("/other");
    view.rerender(host(null));
    view.rerender(host(both(request)));
    const [first, second] = screen.getAllByRole("button", { name: "Stop" });
    if (first === undefined || second === undefined) throw new Error("a Stop is missing");
    fireEvent.click(first);
    fireEvent.click(second);
    expect(sequencerCancel).toHaveBeenCalledWith("p1");
    expect(crawlCancel).toHaveBeenCalledWith("p1");
  });
});

describe("Intruder's positions", () => {
  const upload = "POST /up HTTP/1.1\r\nHost: lab.test\r\n\r\n--b\r\nline1\r\nline2\r\nMARKME\r\n--b--\r\n";

  it("marks the text that is selected in a body with CRLF line ends", async () => {
    vi.mocked(intruderRun).mockReturnValue(new Promise(() => undefined));
    render(host(<IntruderView projectId="p1" seed={seed({ template: upload })} />));
    const editor = screen.getByLabelText("Request template") as HTMLTextAreaElement;
    const at = editor.value.indexOf("MARKME");
    editor.setSelectionRange(at, at + 6);
    fireEvent.click(screen.getByRole("button", { name: "Mark selection" }));
    fireEvent.change(screen.getByLabelText(/^Items/), { target: { value: "a" } });
    fireEvent.click(screen.getByRole("button", { name: "Start attack" }));
    await waitFor(() => expect(intruderRun).toHaveBeenCalled());
    expect(vi.mocked(intruderRun).mock.calls[0]?.[1].template).toBe(
      upload.replace("MARKME", `${MARKER}MARKME${MARKER}`),
    );
  });

  it("keeps the CRLF line ends of a body that is edited", async () => {
    vi.mocked(intruderRun).mockReturnValue(new Promise(() => undefined));
    render(host(<IntruderView projectId="p1" seed={seed({ template: upload })} />));
    const editor = screen.getByLabelText("Request template") as HTMLTextAreaElement;
    fireEvent.change(editor, { target: { value: editor.value.replace("MARKME", `${MARKER}x${MARKER}`) } });
    fireEvent.change(screen.getByLabelText(/^Items/), { target: { value: "a" } });
    fireEvent.click(screen.getByRole("button", { name: "Start attack" }));
    await waitFor(() => expect(intruderRun).toHaveBeenCalled());
    expect(vi.mocked(intruderRun).mock.calls[0]?.[1].template).toContain(`line1\r\nline2\r\n${MARKER}x${MARKER}\r\n--b--\r\n`);
  });
});
