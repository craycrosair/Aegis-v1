// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  accessRoleSave,
  accessRoles,
  accessRun,
  caCreate,
  caDelete,
  caLock,
  caStatus,
  browserStatus,
  envList,
  envSave,
  envSetActive,
  historyAnnotate,
  historyExchange,
  historyQuery,
  historyTags,
  importParse,
  interceptDecide,
  interceptGet,
  interceptList,
  interceptSetWebsockets,
  proxyStart,
  proxyStop,
  proxyStatus,
  repeaterFromExchange,
  repeaterSave,
  repeaterFollow,
  repeaterSend,
  repeaterSettings,
  repeaterSettingsSet,
  repeaterTabs,
  aiReferencesDescribe,
  siteMap,
  matchRules,
  matchRulesSet,
  matchRulesTest,
} from "../api";
import type { ExchangeView } from "../bindings/ExchangeView";
import type { HeldItem } from "../bindings/HeldItem";
import type { HistoryRow } from "../bindings/HistoryRow";
import type { ProxyStatus } from "../bindings/ProxyStatus";
import { KeptProvider } from "./kept";
import { ExchangeDetail, HistoryView, notAsText, parseTags, toQuery } from "./HistoryView";
import { fitColumns } from "./columnLayout";
import { INTERCEPT_COLUMNS, InterceptView } from "./InterceptView";
import { ProxyView } from "./ProxyView";
import { RepeaterView, syncHost } from "./RepeaterView";
import { formatError } from "../App";
import { formatBytes, headerLines, hostPort, parsePort, restoreLineEndings, visibleText } from "./text";
import { VirtualTable } from "./VirtualTable";
import { environmentProblem } from "./EnvironmentsPanel";
import { ImportPanel, scopeLabel, tabFor } from "./ImportPanel";
import type { ImportPreview } from "../bindings/ImportPreview";
import { AccessView, MAX_ACCESS_REQUESTS, accessItem, addToQueue, roleProblem, type AccessItem } from "./AccessView";
import type { AccessReport } from "../bindings/AccessReport";
import { SiteMapView, buildTree, crawlStart, endpointsUnder, matchesFilter, origin } from "./SiteMapView";
import type { SiteMapEntry } from "../bindings/SiteMapEntry";
import { MatchReplaceView, blankRule, moveRule, ruleProblem } from "./MatchReplaceView";

import { keyboardProblems } from "../test/keyboardAudit";
vi.mock("../api", () => ({
  DEFAULT_PROXY_PORT: 8080,
  aiReferencesDescribe: vi.fn(),
  siteMap: vi.fn(),
  matchRules: vi.fn(),
  matchRulesSet: vi.fn(),
  matchRulesTest: vi.fn(),
  accessRoles: vi.fn(),
  accessRoleSave: vi.fn(),
  accessRoleDelete: vi.fn(),
  accessRun: vi.fn(),
  caStatus: vi.fn(),
  caCreate: vi.fn(),
  caUnlock: vi.fn(),
  caLock: vi.fn(),
  caDelete: vi.fn(),
  proxyStatus: vi.fn(),
  proxyStart: vi.fn(),
  proxyStop: vi.fn(),
  interceptSet: vi.fn(),
  interceptSetWebsockets: vi.fn(),
  interceptList: vi.fn(),
  interceptGet: vi.fn(),
  interceptDecide: vi.fn(),
  historyQuery: vi.fn(),
  historyExchange: vi.fn(),
  historyAnnotate: vi.fn(),
  envList: vi.fn(),
  envSave: vi.fn(),
  envDelete: vi.fn(),
  envSetActive: vi.fn(),
  importParse: vi.fn(),
  historyTags: vi.fn(),
  repeaterTabs: vi.fn(),
  repeaterSave: vi.fn(),
  repeaterDelete: vi.fn(),
  repeaterFromExchange: vi.fn(),
  repeaterSend: vi.fn(),
  repeaterFollow: vi.fn(),
  repeaterSettings: vi.fn(),
  repeaterSettingsSet: vi.fn(),
  browserStatus: vi.fn(),
  browserOpen: vi.fn(),
  browserRemoveTrust: vi.fn(),
}));

const RUNNING: ProxyStatus = {
  running: true,
  address: "127.0.0.1:8080",
  problem: null,
  intercept_requests: true,
  intercept_responses: false,
  intercept_websockets: false,
  held: 1,
  ca_needed: false,
};

function row(id: number, over: Partial<HistoryRow> = {}): HistoryRow {
  return {
    id,
    source: "proxy",
    started_at: 1_700_000_000_000 + id,
    duration_ms: 12,
    hold_ms: null,
    scheme: "https",
    host: "shop.example.test",
    port: 443,
    remote_ip: null,
    upstream: null,
    http_version: "HTTP/1.1",
    method: "GET",
    path: `/item/${id}`,
    status: 200,
    mime: "text/html",
    request_size: 100,
    response_size: 2048,
    in_scope: true,
    error: null,
    note: null,
    edited: false,
    comment: null,
    highlight: null,
    tags: [],
    ...over,
  };
}

beforeEach(() => {
  vi.mocked(proxyStatus).mockResolvedValue(RUNNING);
  vi.mocked(historyTags).mockResolvedValue([]);
  vi.mocked(envList).mockResolvedValue({ active: null, environments: [] });
  vi.mocked(repeaterSettings).mockResolvedValue({ follow: "never", cookies: false });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  window.localStorage.clear();
});

describe("text helpers", () => {
  it("shows controls, bidi overrides and zero-width characters as escapes", () => {
    expect(visibleText("a\tb\r\nc")).toBe("a\tb\r\nc");
    expect(visibleText("pay\u202Eemaxe")).toBe("pay\\u{202E}emaxe");
    expect(visibleText("\u0000\u001b[31m\u007f\u0085\u200b\u2066\ufeff")).toBe(
      "\\u{0000}\\u{001B}[31m\\u{007F}\\u{0085}\\u{200B}\\u{2066}\\u{FEFF}",
    );
    expect(visibleText("héllo ✓")).toBe("héllo ✓");
    expect(visibleText("a\u00adb\u3164c\ufe0fd\u115fe\u034ff")).toBe(
      "a\\u{00AD}b\\u{3164}c\\u{FE0F}d\\u{115F}e\\u{034F}f",
    );
    expect(visibleText("a\u2028b\u180e\ufff9\u{e0041}")).toBe("a\\u{2028}b\\u{180E}\\u{FFF9}\\u{E0041}");
  });

  it("restores CRLF in a body that had it and leaves other bodies alone", () => {
    const original = "POST / HTTP/1.1\r\nHost: a\r\n\r\n--b\r\nx\r\n--b--\r\n";
    expect(restoreLineEndings("POST / HTTP/1.1\nHost: a\nX: 1\n\n--b\nx\n--b--\n", original)).toBe(
      "POST / HTTP/1.1\nHost: a\nX: 1\n\n--b\r\nx\r\n--b--\r\n",
    );
    expect(restoreLineEndings("GET / HTTP/1.1\n\nabc\n", "GET / HTTP/1.1\r\n\r\nabc\n")).toBe(
      "GET / HTTP/1.1\n\nabc\n",
    );
  });

  it("reads headers in order with duplicates", () => {
    expect(headerLines("HTTP/1.1 200 OK\r\nA: 1\r\nContent-Length: 2\r\nContent-Length:  3\r\n")).toEqual([
      { name: "A", value: "1" },
      { name: "Content-Length", value: "2" },
      { name: "Content-Length", value: "3" },
    ]);
  });

  it("formats sizes and checks ports", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(parsePort("8080")).toBe(8080);
    expect(parsePort("0")).toBeNull();
    expect(parsePort("70000")).toBeNull();
    expect(parsePort("80a")).toBeNull();
  });
});

describe("history filters", () => {
  const empty = {
    text: "",
    host: "",
    method: "",
    status: "",
    mime: "",
    scope: "" as const,
    from: "",
    to: "",
    url: "",
    tag: "",
    highlight: "" as const,
    annotated: "" as const,
    source: "" as const,
  };

  it("maps the tool filter", () => {
    expect(toQuery(empty)).toMatchObject({ source: null });
    expect(toQuery({ ...empty, source: "intruder" })).toMatchObject({ source: "intruder" });
  });

  it("maps the form to a query", () => {
    expect(toQuery({ ...empty, status: "4xx", host: " Shop.Example.Test ", scope: "in" })).toMatchObject({
      status: null,
      status_class: 4,
      host: "Shop.Example.Test",
      in_scope: true,
      text: null,
    });
    expect(toQuery({ ...empty, status: "404" })).toMatchObject({ status: 404, status_class: null });
  });

  it("maps the notes filters", () => {
    expect(toQuery(empty)).toMatchObject({ tag: null, highlight: null, annotated: null });
    expect(toQuery({ ...empty, tag: " IDOR ", highlight: "red", annotated: "no" })).toMatchObject({
      tag: "idor",
      highlight: "red",
      annotated: false,
    });
  });

  it("reads tags as the engine stores them and explains a bad list", () => {
    expect(parseTags(" Auth, idor ,auth,, ")).toEqual(["auth", "idor"]);
    expect(parseTags("")).toEqual([]);
    expect(parseTags("x".repeat(41))).toBe("A tag can be at most 40 characters.");
    expect(parseTags(Array.from({ length: 21 }, (_, i) => `t${i}`).join(","))).toBe(
      "An exchange can carry at most 20 tags.",
    );
  });

  it("explains a search that is too short and a bad status", () => {
    expect(toQuery({ ...empty, text: "ab" })).toBe("A search needs at least three characters.");
    expect(typeof toQuery({ ...empty, status: "4x" })).toBe("string");
  });
});

describe("Repeater host line", () => {
  it("follows the target while it still names the old one", () => {
    expect(syncHost("GET / HTTP/1.1\nHost: \n\n", "", "a.test")).toBe("GET / HTTP/1.1\nHost: a.test\n\n");
    expect(syncHost("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n", "a.test", "a.test:8443")).toBe(
      "GET / HTTP/1.1\r\nHost: a.test:8443\r\n\r\n",
    );
    expect(syncHost("GET / HTTP/1.1\nHost: other\n\n", "a.test", "b.test")).toBe("GET / HTTP/1.1\nHost: other\n\n");
  });
});

describe("VirtualTable", () => {
  it("renders only the rows in view of 10 000 and asks for more near the end", () => {
    const rows = Array.from({ length: 10_000 }, (_, i) => row(i + 1));
    const onNearEnd = vi.fn();
    render(
      <VirtualTable
        label="Rows"
        columns={[{ key: "id", header: "#", render: (r: HistoryRow) => r.id }]}
        rows={rows}
        rowId={(r) => String(r.id)}
        selectedId={null}
        onSelect={vi.fn()}
        onNearEnd={onNearEnd}
      />,
    );
    const region = screen.getByRole("region", { name: "Rows" });
    expect(region.querySelectorAll("tr[data-row]").length).toBeLessThan(80);
    expect(onNearEnd).not.toHaveBeenCalled();
    act(() => {
      region.scrollTop = 26 * 9_990;
      fireEvent.scroll(region);
    });
    expect(region.querySelector('[data-row-id="10000"]')).not.toBeNull();
    expect(onNearEnd).toHaveBeenCalled();
  });
});

describe("VirtualTable after an empty result (U-6)", () => {
  it("starts at the top and keeps measuring when the list comes back", () => {
    const observed = new Set<Element>();
    const before = globalThis.ResizeObserver;
    globalThis.ResizeObserver = class {
      private readonly mine = new Set<Element>();
      observe(el: Element) {
        this.mine.add(el);
        observed.add(el);
      }
      unobserve() {}
      disconnect() {
        for (const el of this.mine) observed.delete(el);
      }
    } as unknown as typeof ResizeObserver;
    try {
      const all = Array.from({ length: 800 }, (_, i) => row(i + 1));
      const table = (rows: HistoryRow[]) => (
        <VirtualTable
          label="Rows"
          columns={[{ key: "id", header: "#", render: (r: HistoryRow) => r.id }]}
          rows={rows}
          rowId={(r) => String(r.id)}
          selectedId={null}
          onSelect={vi.fn()}
          empty={<p>Nothing</p>}
        />
      );
      const view = render(table(all));
      const first = screen.getByRole("region", { name: "Rows" });
      act(() => {
        first.scrollTop = 26 * 600;
        fireEvent.scroll(first);
      });
      view.rerender(table([]));
      expect(screen.getByText("Nothing")).toBeTruthy();
      view.rerender(table(all));
      const again = screen.getByRole("region", { name: "Rows" });
      expect(again.querySelector('[data-row-id="1"]')).not.toBeNull();
      expect(observed.has(again)).toBe(true);
    } finally {
      globalThis.ResizeObserver = before;
    }
  });
});

describe("hosts and errors in words (U-29)", () => {
  it("names a port unless it is the usual one", () => {
    expect(hostPort("a.test", 443, "https")).toBe("a.test");
    expect(hostPort("a.test", 80, "https")).toBe("a.test:80");
    expect(hostPort("127.0.0.1", 9009, "http")).toBe("127.0.0.1:9009");
    expect(hostPort("::1", 8080, "http")).toBe("[::1]:8080");
    expect(hostPort("a.test", null, "https")).toBe("a.test");
  });

  it("leaves the code out of an error", () => {
    expect(formatError({ code: "invalid_input", message: "the port is not valid" })).toBe("the port is not valid");
  });
});

describe("InterceptView", () => {
  const ITEM: HeldItem = {
    id: 7,
    direction: "request",
    exchange_id: null,
    method: "POST",
    url: "https://shop.example.test/login",
    status: null,
    http_version: "HTTP/1.1",
    held_at: 1_700_000_000_000,
    binary_body: false,
  };
  const TEXT = 'POST /login HTTP/1.1\r\nHost: shop.example.test\r\nContent-Length: 15\r\n\r\n{"user":"anna"}';

  function setup(item: HeldItem = ITEM) {
    vi.mocked(interceptList).mockResolvedValue([item]);
    vi.mocked(interceptGet).mockResolvedValue({ item, text: TEXT });
    vi.mocked(interceptDecide).mockResolvedValue();
    render(
        <InterceptView projectId="p1" onOpenProxy={vi.fn()} />,
    );
  }

  it("forwards an untouched message as it was", async () => {
    setup();
    const editor = await screen.findByRole("textbox", { name: "Held message" });
    // A textarea reports CRLF as LF, as browsers do.
    expect((editor as HTMLTextAreaElement).value).toBe(TEXT.replace(/\r\n/g, "\n"));
    fireEvent.click(screen.getByRole("button", { name: "Forward" }));
    await waitFor(() => expect(interceptDecide).toHaveBeenCalledWith("p1", 7, ITEM.held_at, { kind: "forward" }));
  });

  it("forwards with Ctrl+Enter from the editor", async () => {
    setup();
    const editor = await screen.findByRole("textbox", { name: "Held message" });
    fireEvent.keyDown(editor, { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(interceptDecide).toHaveBeenCalledWith("p1", 7, ITEM.held_at, { kind: "forward" }));
  });

  it("sends an edited message with the length updated", async () => {
    setup();
    const editor = await screen.findByRole("textbox", { name: "Held message" });
    const edited = 'POST /login HTTP/1.1\nHost: shop.example.test\nX-Test: 1\nContent-Length: 15\n\n{"user":"root"}';
    fireEvent.change(editor, { target: { value: edited } });
    fireEvent.click(screen.getByRole("button", { name: "Forward edited" }));
    await waitFor(() =>
      expect(interceptDecide).toHaveBeenCalledWith("p1", 7, ITEM.held_at, { kind: "edit", text: edited, update_length: true }),
    );
  });

  it("drops a message", async () => {
    setup();
    await screen.findByRole("textbox", { name: "Held message" });
    fireEvent.click(screen.getByRole("button", { name: "Drop" }));
    await waitFor(() => expect(interceptDecide).toHaveBeenCalledWith("p1", 7, ITEM.held_at, { kind: "drop" }));
  });

  it("gives the URL its room and drops the other columns first in a narrow list", () => {
    // The list is 398 px wide in a 1100 px window.
    expect(fitColumns(INTERCEPT_COLUMNS, undefined, 398).shown.map((c) => c.key)).toEqual(["dir", "method", "url"]);
  });

  it("keeps an edit of a held message while other tools are open (U-10)", async () => {
    vi.mocked(interceptList).mockResolvedValue([ITEM, { ...ITEM, id: 8, url: "https://shop.example.test/other" }]);
    vi.mocked(interceptGet).mockImplementation((_p, id) => Promise.resolve({ item: { ...ITEM, id }, text: TEXT }));
    vi.mocked(interceptDecide).mockResolvedValue();
    const page = (open: boolean) => (
      <KeptProvider>{open && <InterceptView projectId="p1" onOpenProxy={vi.fn()} />}</KeptProvider>
    );
    const view = render(page(true));
    const edited = "GET /changed HTTP/1.1\nHost: shop.example.test\n\n";
    fireEvent.change(await screen.findByRole("textbox", { name: "Held message" }), { target: { value: edited } });
    view.rerender(page(false));
    view.rerender(page(true));
    const back = (await screen.findByRole("textbox", { name: "Held message" })) as HTMLTextAreaElement;
    expect(back.value).toBe(edited);
    // The edit belongs to that message only.
    const held = screen.getByRole("region", { name: "Held messages" });
    fireEvent.click(within(held).getByText("shop.example.test/other"));
    await waitFor(() =>
      expect((screen.getByRole("textbox", { name: "Held message" }) as HTMLTextAreaElement).value).toContain("POST /login"),
    );
    fireEvent.click(within(held).getByTitle("https://shop.example.test/login"));
    fireEvent.click(await screen.findByRole("button", { name: "Forward edited" }));
    await waitFor(() =>
      expect(interceptDecide).toHaveBeenCalledWith("p1", 7, ITEM.held_at, expect.objectContaining({ kind: "edit", text: edited })),
    );
  });

  it("never puts an edit on another message with the same number (IN-1)", async () => {
    // Each proxy start numbers held messages from 1 again.
    const list = (item: HeldItem, text: string) => {
      vi.mocked(interceptList).mockResolvedValue([item]);
      vi.mocked(interceptGet).mockResolvedValue({ item, text });
    };
    vi.mocked(interceptDecide).mockResolvedValue();
    const page = (open: boolean) => (
      <KeptProvider>{open && <InterceptView projectId="p1" onOpenProxy={vi.fn()} />}</KeptProvider>
    );
    const later = { ...ITEM, held_at: ITEM.held_at + 60_000, url: "https://shop.example.test/new-one" };
    const other = "GET /new-one HTTP/1.1\r\nHost: shop.example.test\r\n\r\n";

    list(ITEM, TEXT);
    const view = render(page(true));
    const editor = () => screen.findByRole("textbox", { name: "Held message" }) as Promise<HTMLTextAreaElement>;
    fireEvent.change(await editor(), { target: { value: "GET /old HTTP/1.1\nCookie: s=old\n\n" } });
    view.rerender(page(false));
    list(later, other);
    view.rerender(page(true));
    expect((await editor()).value).toBe(other.replace(/\r\n/g, "\n"));
    expect(screen.queryByRole("button", { name: "Forward edited" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Forward" }));
    await waitFor(() => expect(interceptDecide).toHaveBeenCalledWith("p1", 7, later.held_at, { kind: "forward" }));

    // Its message is gone, so the edit is gone too, even if the first one came back.
    view.rerender(page(false));
    list(ITEM, TEXT);
    view.rerender(page(true));
    expect((await editor()).value).toBe(TEXT.replace(/\r\n/g, "\n"));
  });

  it("sends nothing when the number has come to mean another message while one was open", async () => {
    setup();
    fireEvent.change(await screen.findByRole("textbox", { name: "Held message" }), { target: { value: "GET /old HTTP/1.1\n\n" } });
    vi.mocked(interceptGet).mockResolvedValue({ item: { ...ITEM, held_at: ITEM.held_at + 1 }, text: "GET /new HTTP/1.1\r\n\r\n" });
    vi.mocked(interceptDecide).mockClear();
    fireEvent.click(screen.getByRole("button", { name: "Forward edited" }));
    expect((await screen.findByRole("alert")).textContent).toContain("no longer held");
    expect(interceptDecide).not.toHaveBeenCalled();
  });

  it("does not offer to edit a binary body", async () => {
    setup({ ...ITEM, binary_body: true });
    const editor = await screen.findByRole("textbox", { name: "Held message" });
    expect(editor.hasAttribute("readonly")).toBe(true);
    expect(screen.getByText(/can be forwarded or dropped but not\s+edited/)).toBeTruthy();
  });

  it("holds a WebSocket message and edits it without a Content-Length", async () => {
    const message: HeldItem = {
      ...ITEM,
      id: 9,
      direction: "ws_to_server",
      exchange_id: 4,
      method: "WS",
      url: "https://chat.example.test/socket",
      http_version: "WebSocket",
    };
    vi.mocked(interceptList).mockResolvedValue([message]);
    vi.mocked(interceptGet).mockResolvedValue({ item: message, text: '{"op":"say","text":"hi"}' });
    vi.mocked(interceptDecide).mockResolvedValue();
    render(<InterceptView projectId="p1" onOpenProxy={vi.fn()} />);
    const editor = await screen.findByRole("textbox", { name: "Held message" });
    expect(screen.getByText("WS to server")).toBeTruthy();
    expect(screen.getByText(/WebSocket message to/)).toBeTruthy();
    expect(screen.queryByRole("checkbox", { name: "Update Content-Length" })).toBeNull();
    fireEvent.change(editor, { target: { value: '{"op":"say","text":"bye"}' } });
    fireEvent.click(screen.getByRole("button", { name: "Forward edited" }));
    await waitFor(() =>
      expect(interceptDecide).toHaveBeenCalledWith("p1", 9, ITEM.held_at, {
        kind: "edit",
        text: '{"op":"say","text":"bye"}',
        update_length: true,
      }),
    );
  });

  it("switches holding of WebSocket messages on its own", async () => {
    vi.mocked(interceptList).mockResolvedValue([]);
    vi.mocked(interceptSetWebsockets).mockResolvedValue({ ...RUNNING, intercept_websockets: true });
    render(<InterceptView projectId="p1" onOpenProxy={vi.fn()} />);
    const hold = await screen.findByRole("group", { name: "Hold" });
    const toggle = within(hold).getByRole("button", { name: "WebSocket" });
    expect(toggle.getAttribute("aria-pressed")).toBe("false");
    await waitFor(() => expect((toggle as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(toggle);
    await waitFor(() => expect(interceptSetWebsockets).toHaveBeenCalledWith("p1", true));
    await waitFor(() => expect(toggle.getAttribute("aria-pressed")).toBe("true"));
    expect(screen.getByText(/A connection opened while this is on is offered no compression/)).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("points to Proxy settings while the proxy is stopped", async () => {
    vi.mocked(proxyStatus).mockResolvedValue({ ...RUNNING, running: false, address: null });
    const onOpenProxy = vi.fn();
    render(
        <InterceptView projectId="p1" onOpenProxy={onOpenProxy} />,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Proxy settings" }));
    expect(onOpenProxy).toHaveBeenCalled();
  });

  it("starts the proxy from its own empty state", async () => {
    vi.mocked(proxyStatus).mockResolvedValue({ ...RUNNING, running: false, address: null });
    vi.mocked(proxyStart).mockResolvedValue(RUNNING);
    vi.mocked(interceptList).mockResolvedValue([]);
    render(<InterceptView projectId="p1" onOpenProxy={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Start proxy" }));
    await waitFor(() => expect(proxyStart).toHaveBeenCalledWith("p1", 8080));
    expect(await screen.findByText("0 messages held")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Start proxy" })).toBeNull();
  });

  it("says why the proxy did not start and where to change the port", async () => {
    vi.mocked(proxyStatus).mockResolvedValue({ ...RUNNING, running: false, address: null });
    vi.mocked(proxyStart).mockRejectedValue({ code: "conflict", message: "the port is in use" });
    render(<InterceptView projectId="p1" onOpenProxy={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Start proxy" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("127.0.0.1:8080");
    expect(alert.textContent).toContain("Proxy settings");
  });
});

describe("HistoryView", () => {
  const VIEW: ExchangeView = {
    row: row(3),
    request: { head: "GET /item/3 HTTP/1.1\r\nHost: shop.example.test\r\n\r\n", body: null },
    response: {
      head: "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
      body: {
        size: 30,
        truncated: false,
        stored: true,
        raw: "\\x1f\\x8b",
        raw_shortened: false,
        decoded: "<script>alert(1)</script>",
        decoded_shortened: false,
        decode_problem: null,
        binary: false,
      },
    },
    original_request: null,
    original_response: null,
  };

  function setup() {
    vi.mocked(historyQuery).mockResolvedValue({ rows: [row(3), row(2), row(1)], next: null, total: null });
    vi.mocked(historyExchange).mockResolvedValue(VIEW);
    const onSend = vi.fn();
    render(
        <HistoryView projectId="p1" onSendToRepeater={onSend} />,
    );
    return { onSend };
  }

  it("shows hidden characters in the headers a target sent", () => {
    const head = "HTTP/1.1 200 OK\r\nX-\u200bName: a\u202eb\r\n\r\n";
    render(
      <ExchangeDetail
        projectId="p1"
        view={{ ...VIEW, response: { head, body: null } }}
        onSendToRepeater={vi.fn()}
        onAnnotated={vi.fn()}
        sending={false}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: "Response" }));
    const views = screen.getAllByRole("tab", { name: "Headers" });
    fireEvent.click(views[views.length - 1] as HTMLElement);
    expect(screen.getByText("X-\\u{200B}Name")).toBeTruthy();
    expect(screen.getByText("a\\u{202E}b")).toBeTruthy();
  });

  it("lists proxied and imported traffic, and flags what was imported", async () => {
    vi.mocked(historyQuery).mockResolvedValue({
      rows: [row(2, { source: "import" }), row(1)],
      next: null,
      total: 2,
    });
    vi.mocked(historyExchange).mockResolvedValue(VIEW);
    render(<HistoryView projectId="p1" onSendToRepeater={vi.fn()} />);
    await screen.findByText("/item/2");
    expect(historyQuery).toHaveBeenCalledWith(
      "p1",
      expect.objectContaining({ sources: ["proxy", "import"] }),
      null,
      200,
    );
    expect(screen.getByText("imported")).toBeTruthy();
  });

  it("filters by status class and refuses a short search", async () => {
    setup();
    await screen.findByText("/item/3");
    fireEvent.click(screen.getByRole("button", { name: "Filters" }));
    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "5xx" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() =>
      expect(historyQuery).toHaveBeenLastCalledWith("p1", expect.objectContaining({ status_class: 5 }), null, 200),
    );
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "ab" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(screen.getByRole("alert").textContent).toContain("at least three characters");
  });

  it("keeps the reason an action failed through the live refresh (U-16)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      setup();
      fireEvent.click(await screen.findByText("/item/3"));
      vi.mocked(repeaterFromExchange).mockRejectedValue({ code: "invalid_input", message: "this request is not text" });
      fireEvent.click(await screen.findByRole("button", { name: "Send to Repeater" }));
      expect((await screen.findByRole("alert")).textContent).toContain("this request is not text");
      const asked = vi.mocked(historyQuery).mock.calls.length;
      await act(() => vi.advanceTimersByTimeAsync(4_500));
      expect(vi.mocked(historyQuery).mock.calls.length).toBeGreaterThan(asked);
      expect(screen.getByRole("alert").textContent).toContain("this request is not text");
      // The next thing the operator does clears it.
      fireEvent.click(screen.getByText("/item/2"));
      expect(screen.queryByRole("alert")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("says when a request's text is not the request (U-7)", () => {
    const body = { size: 4, truncated: false, stored: true, raw: "a=1", raw_shortened: false, decoded: null, decoded_shortened: false, decode_problem: null, binary: false };
    const head = "POST / HTTP/1.1\r\n\r\n";
    expect(notAsText({ head, body: null })).toBeNull();
    expect(notAsText({ head, body })).toBeNull();
    expect(notAsText({ head, body: { ...body, binary: true } })).toContain("not text");
    expect(notAsText({ head, body: { ...body, truncated: true } })).toContain("start of its body");
    expect(notAsText({ head, body: { ...body, raw_shortened: true } })).toContain("too large");
    expect(notAsText({ head, body: { ...body, stored: false, raw: "" } })).toContain("not stored");
    expect(notAsText({ head, body: { ...body, decoded: "{}" } })).toContain("compressed");
  });

  it("shows the decoded body as text and sends the request to Repeater", async () => {
    const { onSend } = setup();
    fireEvent.click(await screen.findByText("/item/3"));
    fireEvent.click(await screen.findByRole("tab", { name: "Response" }));
    fireEvent.click(screen.getByRole("tab", { name: "Decoded" }));
    const view = screen.getByLabelText("Response, decoded");
    expect(view.textContent).toContain("<script>alert(1)</script>");
    expect(view.querySelector("script")).toBeNull();

    const tab = { id: 5, position: 0, title: "GET", scheme: "https" as const, host: "shop.example.test", port: 443, version: "http1" as const, request: "GET / HTTP/1.1\r\n\r\n", update_length: false, last_exchange: null };
    vi.mocked(repeaterFromExchange).mockResolvedValue(tab);
    fireEvent.click(screen.getByRole("button", { name: "Send to Repeater" }));
    await waitFor(() => expect(onSend).toHaveBeenCalledWith(tab));
  });

  it("sends a row from its context menu, by keyboard, without opening it first", async () => {
    vi.mocked(historyQuery).mockResolvedValue({ rows: [row(3), row(2), row(1)], next: null, total: null });
    vi.mocked(historyExchange).mockResolvedValue(VIEW);
    const onSend = vi.fn();
    const onIntruder = vi.fn();
    render(<HistoryView projectId="p1" onSendToRepeater={onSend} onSendToIntruder={onIntruder} />);
    await screen.findByText("/item/3");
    const table = screen.getByRole("region", { name: "Captured exchanges" });
    table.focus();
    fireEvent.keyDown(table, { key: "ArrowDown" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    fireEvent.keyDown(table, { key: "F10", shiftKey: true });
    // Rows and the open menu: every control named and reachable.
    screen.getByRole("menu");
    expect(keyboardProblems(document.body)).toEqual([]);
    fireEvent.click(screen.getByRole("menuitem", { name: "Send to Intruder" }));
    expect(onIntruder).toHaveBeenCalledWith(expect.objectContaining({ id: 2 }));

    const tab = { id: 6, position: 0, title: "GET", scheme: "https" as const, host: "shop.example.test", port: 443, version: "http1" as const, request: "GET / HTTP/1.1\r\n\r\n", update_length: false, last_exchange: null };
    vi.mocked(repeaterFromExchange).mockResolvedValue(tab);
    fireEvent.keyDown(table, { key: "ContextMenu" });
    fireEvent.keyDown(screen.getByRole("menu"), { key: "Enter" });
    await waitFor(() => expect(repeaterFromExchange).toHaveBeenCalledWith("p1", 2));
    await waitFor(() => expect(onSend).toHaveBeenCalledWith(tab));
  });

  it("saves a comment, highlight and tags, and shows them in the list", async () => {
    setup();
    fireEvent.click(await screen.findByText("/item/3"));
    fireEvent.click(await screen.findByRole("tab", { name: "Notes" }));
    const saved = row(3, { comment: "Admin panel\nreachable as user", highlight: "red", tags: ["authz", "idor"] });
    vi.mocked(historyAnnotate).mockResolvedValue(saved);
    vi.mocked(historyTags).mockResolvedValue([
      { tag: "authz", count: 1 },
      { tag: "idor", count: 1 },
    ]);
    fireEvent.change(screen.getByLabelText(/^Comment/), { target: { value: "Admin panel\nreachable as user" } });
    fireEvent.change(screen.getByLabelText("Highlight"), { target: { value: "red" } });
    fireEvent.change(screen.getByLabelText(/^Tags/), { target: { value: "IDOR, authz" } });
    fireEvent.click(screen.getByRole("button", { name: "Save notes" }));
    await waitFor(() =>
      expect(historyAnnotate).toHaveBeenCalledWith("p1", 3, {
        comment: "Admin panel\nreachable as user",
        highlight: "red",
        tags: ["authz", "idor"],
      }),
    );
    expect(await screen.findByText("Saved.")).toBeTruthy();
    const listed = screen.getByText("Admin panel").closest("tr");
    if (listed === null) throw new Error("no row");
    expect(listed.className).toContain("hl-red");
    expect(within(listed).getByText("authz, idor")).toBeTruthy();
    expect(within(listed).getByText("Red")).toBeTruthy();
    await waitFor(() => expect(historyTags).toHaveBeenCalledTimes(2));
  });

  it("keeps notes that are not saved yet while another exchange is shown (U-31)", async () => {
    vi.mocked(historyQuery).mockResolvedValue({ rows: [row(3), row(2)], next: null, total: 2 });
    vi.mocked(historyExchange).mockImplementation((_p, id) => Promise.resolve({ ...VIEW, row: row(id) }));
    render(
      <KeptProvider>
        <HistoryView projectId="p1" onSendToRepeater={vi.fn()} />
      </KeptProvider>,
    );
    const open = async (path: string) => {
      fireEvent.click(await screen.findByText(path));
      fireEvent.click(await screen.findByRole("tab", { name: "Notes" }));
    };
    await open("/item/3");
    fireEvent.change(screen.getByLabelText(/^Comment/), { target: { value: "half a note" } });
    await open("/item/2");
    await waitFor(() => expect((screen.getByLabelText(/^Comment/) as HTMLTextAreaElement).value).toBe(""));
    fireEvent.click(screen.getByText("/item/3"));
    await waitFor(() => expect(historyExchange).toHaveBeenLastCalledWith("p1", 3));
    fireEvent.click(await screen.findByRole("tab", { name: "Notes" }));
    await waitFor(() => expect((screen.getByLabelText(/^Comment/) as HTMLTextAreaElement).value).toBe("half a note"));
    expect(screen.getByText("Not saved yet.")).toBeTruthy();
  });

  it("refuses an over-long tag before saving and shows the engine's refusal", async () => {
    setup();
    fireEvent.click(await screen.findByText("/item/3"));
    fireEvent.click(await screen.findByRole("tab", { name: "Notes" }));
    fireEvent.change(screen.getByLabelText(/^Tags/), { target: { value: "y".repeat(41) } });
    fireEvent.click(screen.getByRole("button", { name: "Save notes" }));
    expect(screen.getByRole("alert").textContent).toContain("at most 40 characters");
    expect(historyAnnotate).not.toHaveBeenCalled();

    vi.mocked(historyAnnotate).mockRejectedValue("a comment cannot contain control characters");
    fireEvent.change(screen.getByLabelText(/^Tags/), { target: { value: "ok" } });
    fireEvent.click(screen.getByRole("button", { name: "Save notes" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("control characters"));
  });
});

describe("RepeaterView", () => {
  it("writes a new request, keeps the Host line in step and shows the response", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(repeaterSave).mockImplementation((_p, t) => Promise.resolve({ ...t, id: 9 }));
    vi.mocked(repeaterSend).mockResolvedValue({
      tab_id: 9,
      exchange_id: 40,
      duration_ms: 31,
      response: { http_version: "HTTP/1.1", status: 404, text: "HTTP/1.1 404 Not Found\r\n\r\nnope", body_size: 4, body_truncated: false },
      error: null,
      variables_used: [],
      variables_unset: [],
      hops: [],
      redirect: null,
      follow_note: null,
    });
    render(
        <RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />,
    );
    const [newTab] = await screen.findAllByRole("button", { name: "New tab" });
    if (newTab === undefined) throw new Error("no New tab button");
    fireEvent.click(newTab);
    fireEvent.change(screen.getByLabelText("Host"), { target: { value: "shop.example.test" } });
    const editor = screen.getByRole("textbox", { name: "Request text" }) as HTMLTextAreaElement;
    expect(editor.value).toContain("Host: shop.example.test\n");
    fireEvent.click(screen.getByRole("button", { name: /^Send/ }));
    await waitFor(() =>
      expect(repeaterSend).toHaveBeenCalledWith("p1", expect.objectContaining({ id: 9, host: "shop.example.test", port: 443 })),
    );
    expect((await screen.findByRole("status")).textContent).toContain("HTTP/1.1 404");
    expect(screen.getByLabelText("Response").textContent).toContain("nope");

    // The tab got its place in the project before the send, once.
    expect(repeaterSave).toHaveBeenCalledWith("p1", expect.objectContaining({ id: 0 }));
    expect(repeaterSave).toHaveBeenCalledTimes(1);

    // Ctrl+Enter in the editor sends again without reaching for the button.
    fireEvent.keyDown(editor, { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(repeaterSend).toHaveBeenCalledTimes(2));
  });

  it("shows what arrived of a response that stopped early, and says so", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(repeaterSend).mockResolvedValue({
      tab_id: 9,
      exchange_id: 41,
      duration_ms: 5,
      response: { http_version: "HTTP/1.1", status: 500, text: "HTTP/1.1 500 Oops\r\n\r\ntrace", body_size: 5, body_truncated: false },
      error: "the connection closed early",
      variables_used: [],
      variables_unset: [],
      hops: [],
      redirect: null,
      follow_note: null,
    });
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    const [newTab] = await screen.findAllByRole("button", { name: "New tab" });
    if (newTab === undefined) throw new Error("no New tab button");
    fireEvent.click(newTab);
    fireEvent.change(screen.getByLabelText("Host"), { target: { value: "shop.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: /^Send/ }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "This is not the whole response: the connection closed early",
    );
    expect(screen.getByLabelText("Response").textContent).toContain("trace");
  });

  it("offers a redirect, follows it on a press and keeps each hop to look at", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([
      {
        id: 3,
        position: 0,
        title: "login",
        scheme: "https",
        host: "shop.example.test",
        port: 443,
        version: "http1",
        request: "POST /login HTTP/1.1\r\nHost: shop.example.test\r\n\r\n",
        update_length: true,
        last_exchange: null,
      },
    ]);
    vi.mocked(repeaterSend).mockResolvedValue({
      tab_id: 3,
      exchange_id: 50,
      duration_ms: 8,
      response: { http_version: "HTTP/1.1", status: 302, text: "HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n", body_size: 0, body_truncated: false },
      error: null,
      variables_used: [],
      variables_unset: [],
      hops: [],
      redirect: { from_exchange: 50, status: 302, method: "GET", url: "https://shop.example.test/home", same_host: true, in_scope: true },
      follow_note: null,
    });
    vi.mocked(repeaterFollow).mockResolvedValue({
      hop: {
        exchange_id: 51,
        duration_ms: 5,
        method: "GET",
        url: "https://shop.example.test/home",
        request: "GET /home HTTP/1.1\r\nHost: shop.example.test\r\n\r\n",
        response: { http_version: "HTTP/1.1", status: 200, text: "HTTP/1.1 200 OK\r\n\r\nwelcome", body_size: 7, body_truncated: false },
        error: null,
      },
      redirect: null,
      follow_note: null,
    });
    vi.mocked(repeaterSettingsSet).mockImplementation((_id, settings) => Promise.resolve(settings));
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Send/ }));
    expect((await screen.findByText(/It redirects to/)).textContent).toContain("https://shop.example.test/home with GET.");
    fireEvent.click(screen.getByRole("button", { name: "Follow redirect" }));
    await waitFor(() => expect(repeaterFollow).toHaveBeenCalledWith("p1", 50));
    expect((await screen.findByLabelText("Response")).textContent).toContain("welcome");
    expect(screen.getByText(/Request sent: GET https:\/\/shop.example.test\/home/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Follow redirect" })).toBeNull();
    // The first response is still there to look at.
    const chain = screen.getByRole("group", { name: "Redirects followed" });
    fireEvent.click(within(chain).getByRole("button", { name: "Sent: 302" }));
    expect(screen.getByLabelText("Response").textContent).toContain("302 Found");
    expect(keyboardProblems(document.body)).toEqual([]);

    // The project's setting: following on their own, and cookies, only when chosen.
    const mode = screen.getByLabelText("Follow redirects") as HTMLSelectElement;
    expect(mode.value).toBe("never");
    fireEvent.change(mode, { target: { value: "same_host" } });
    await waitFor(() =>
      expect(repeaterSettingsSet).toHaveBeenCalledWith("p1", { follow: "same_host", cookies: false }),
    );
    fireEvent.click(screen.getByLabelText("Send cookies redirects set"));
    await waitFor(() =>
      expect(repeaterSettingsSet).toHaveBeenLastCalledWith("p1", { follow: "same_host", cookies: true }),
    );
  });

  it("does not offer a redirect the scope does not allow, and says why one was not followed", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([
      {
        id: 3,
        position: 0,
        title: "away",
        scheme: "https",
        host: "shop.example.test",
        port: 443,
        version: "http1",
        request: "GET / HTTP/1.1\r\nHost: shop.example.test\r\n\r\n",
        update_length: true,
        last_exchange: null,
      },
    ]);
    vi.mocked(repeaterSend).mockResolvedValue({
      tab_id: 3,
      exchange_id: 60,
      duration_ms: 8,
      response: { http_version: "HTTP/1.1", status: 302, text: "HTTP/1.1 302 Found\r\n\r\n", body_size: 0, body_truncated: false },
      error: null,
      variables_used: [],
      variables_unset: [],
      hops: [],
      redirect: { from_exchange: 60, status: 302, method: "GET", url: "https://elsewhere.test/", same_host: false, in_scope: false },
      follow_note: "Not followed: the scope does not allow where it points.",
    });
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Send/ }));
    expect((await screen.findByText(/It redirects to/)).textContent).toContain("which the scope does not allow");
    expect((screen.getByRole("button", { name: "Follow redirect" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText("Not followed: the scope does not allow where it points.")).toBeTruthy();
  });
});

describe("Repeater environments", () => {
  const LAB = {
    id: 4,
    name: "Lab",
    variables: [
      { name: "target", value: "lab.test", secret: false },
      { name: "token", value: "Bearer s3cret", secret: true },
    ],
  };

  it("shows a hidden character in the name it refuses", () => {
    const env = { id: 0, name: "a", variables: [{ name: "to\u200bken", value: "", secret: false }] };
    expect(environmentProblem(env)).toContain('"to\\u{200B}ken" is not a variable name');
  });

  it("shows a hidden character in the name of the file it read", async () => {
    render(<ImportPanel projectId="p1" nextPosition={0} onOpened={vi.fn()} onEnvironments={vi.fn()} onClose={vi.fn()} />);
    const file = new File(["{}"], "api\u202enosj.exe");
    // jsdom's File has no text().
    Object.defineProperty(file, "text", { value: () => Promise.resolve("{}") });
    fireEvent.change(document.querySelector('input[type="file"]') as HTMLInputElement, { target: { files: [file] } });
    expect(await screen.findByPlaceholderText("Read from api\\u{202E}nosj.exe")).toBeTruthy();
  });

  it("checks names before saving", () => {
    expect(environmentProblem({ id: 0, name: " ", variables: [] })).toBe("An environment needs a name.");
    expect(environmentProblem({ id: 0, name: "a", variables: [{ name: "1x", value: "", secret: false }] })).toContain(
      "is not a variable name",
    );
    expect(
      environmentProblem({
        id: 0,
        name: "a",
        variables: [
          { name: "x", value: "", secret: false },
          { name: "x", value: "", secret: false },
        ],
      }),
    ).toBe('Two variables are called "x".');
    expect(environmentProblem(LAB)).toBeNull();
  });

  it("creates an environment, keeps secrets masked and makes it active", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    const saved = { active: null, environments: [{ ...LAB }] };
    vi.mocked(envSave).mockResolvedValue(saved);
    vi.mocked(envSetActive).mockResolvedValue({ ...saved, active: 4 });
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Variables" }));
    const panel = screen.getByRole("region", { name: "Environments" });
    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "Lab" } });
    fireEvent.change(within(panel).getByLabelText("Name of variable 1"), { target: { value: "target" } });
    fireEvent.change(within(panel).getByLabelText("Value of target"), { target: { value: "lab.test" } });
    fireEvent.click(within(panel).getByRole("button", { name: /Add variable/ }));
    fireEvent.change(within(panel).getByLabelText("Name of variable 2"), { target: { value: "token" } });
    fireEvent.click(within(panel).getByLabelText("token is secret"));
    const secret = within(panel).getByLabelText("Value of token") as HTMLInputElement;
    expect(secret.type).toBe("password");
    fireEvent.change(secret, { target: { value: "Bearer s3cret" } });
    fireEvent.click(within(panel).getByRole("button", { name: /Show/ }));
    expect((within(panel).getByLabelText("Value of token") as HTMLInputElement).type).toBe("text");
    fireEvent.click(within(panel).getByRole("button", { name: "Save environment" }));
    await waitFor(() => expect(envSave).toHaveBeenCalledWith("p1", { id: 0, name: "Lab", variables: LAB.variables }));
    expect(await within(panel).findByText("Saved.")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Environment"), { target: { value: "4" } });
    await waitFor(() => expect(envSetActive).toHaveBeenCalledWith("p1", 4));
    expect(await within(panel).findByRole("button", { name: "Lab (active)" })).toBeTruthy();
  });

  it("lists the hidden values a tab's Send will fill in, by reference only", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([
      {
        id: 3,
        position: 0,
        title: "Aelo: GET /search",
        scheme: "http",
        host: "app.test",
        port: 80,
        version: "http1",
        request: "GET /search?q={{secret:abcdefghjk}} HTTP/1.1\r\nHost: app.test\r\n\r\n",
        update_length: true,
        last_exchange: null,
      },
    ]);
    vi.mocked(aiReferencesDescribe).mockResolvedValue([
      { reference: "{{secret:abcdefghjk}}", field: "form field pass", origin: "http://app.test:80" },
    ]);
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    expect(await screen.findByText(/Send fills in these hidden values/)).toBeTruthy();
    expect(screen.getByText(/the form field pass captured from/)).toBeTruthy();
    expect(aiReferencesDescribe).toHaveBeenCalledWith("p1", expect.objectContaining({ id: 3 }));
  });

  it("refuses a bad variable name without saving", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Variables" }));
    const panel = screen.getByRole("region", { name: "Environments" });
    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "Lab" } });
    fireEvent.change(within(panel).getByLabelText("Name of variable 1"), { target: { value: "has space" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Save environment" }));
    expect(within(panel).getByRole("alert").textContent).toContain("is not a variable name");
    expect(envSave).not.toHaveBeenCalled();
  });

  it("says which variables a send used and which it left as written", async () => {
    vi.mocked(envList).mockResolvedValue({ active: 4, environments: [LAB] });
    vi.mocked(repeaterTabs).mockResolvedValue([
      {
        id: 7,
        position: 0,
        title: "api",
        scheme: "https",
        host: "{{target}}",
        port: 443,
        version: "http1",
        request: "GET /{{missing}} HTTP/1.1\r\nHost: {{target}}\r\n\r\n",
        update_length: true,
        last_exchange: null,
      },
    ]);
    vi.mocked(repeaterSend).mockResolvedValue({
      tab_id: 7,
      exchange_id: 41,
      duration_ms: 9,
      response: { http_version: "HTTP/1.1", status: 200, text: "HTTP/1.1 200 OK\r\n\r\n", body_size: 0, body_truncated: false },
      error: null,
      variables_used: ["target"],
      variables_unset: ["missing"],
      hops: [],
      redirect: null,
      follow_note: null,
    });
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    expect(((await screen.findByLabelText("Environment")) as HTMLSelectElement).value).toBe("4");
    fireEvent.click(await screen.findByRole("button", { name: /^Send/ }));
    expect((await screen.findByRole("status")).textContent).toContain("variables: target");
    expect(screen.getByText(/Sent as written/).textContent).toContain("{{missing}}");
  });
});

describe("API import", () => {
  const PREVIEW: ImportPreview = {
    format: "Postman collection",
    title: "Shop",
    requests: [
      {
        name: "Orders / Create",
        method: "POST",
        scheme: "https",
        host: "shop.test",
        port: 443,
        request: "POST /orders HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        in_scope: true,
      },
      {
        name: "Elsewhere",
        method: "GET",
        scheme: "https",
        host: "other.test",
        port: 443,
        request: "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n",
        in_scope: false,
      },
      {
        name: "Upload",
        method: "PUT",
        scheme: "https",
        host: "{{host}}",
        port: 443,
        request: "PUT /up HTTP/1.1\r\nHost: {{host}}\r\n\r\n",
        in_scope: null,
      },
    ],
    variables: [{ name: "token", value: "abc", secret: true }],
    warnings: ['Upload: the file field "f" was left out.'],
  };

  it("names the scope verdict and builds the tab", () => {
    expect(PREVIEW.requests.map(scopeLabel)).toEqual(["In scope", "Out of scope", "Host from a variable"]);
    const first = PREVIEW.requests[0];
    if (first === undefined) throw new Error("fixture");
    expect(tabFor(first, 3)).toEqual({
      id: 0,
      position: 3,
      title: "POST Orders / Create",
      scheme: "https",
      host: "shop.test",
      port: 443,
      version: "http1",
      request: first.request,
      update_length: true,
      last_exchange: null,
    });
    expect([...tabFor({ ...first, name: "x".repeat(200) }, 0).title].length).toBe(80);
  });

  it("reads a pasted description, leaves out-of-scope requests unticked and opens the rest", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(importParse).mockResolvedValue(PREVIEW);
    vi.mocked(repeaterSave).mockImplementation((_id, tab) => Promise.resolve({ ...tab, id: tab.position + 10 }));
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Import API" }));
    const panel = screen.getByRole("region", { name: "Import API" });
    fireEvent.change(within(panel).getByLabelText("Or paste it"), { target: { value: '{"info":{}}' } });
    fireEvent.change(within(panel).getByLabelText(/Base URL/), { target: { value: " https://shop.test " } });
    fireEvent.click(within(panel).getByRole("button", { name: "Read requests" }));
    await waitFor(() => expect(importParse).toHaveBeenCalledWith("p1", '{"info":{}}', "https://shop.test"));
    expect(await within(panel).findByText("Postman collection: Shop · 3 requests")).toBeTruthy();
    expect(within(panel).getByRole("list", { name: "Import warnings" }).textContent).toContain("left out");
    const boxes = within(panel).getAllByRole("checkbox") as HTMLInputElement[];
    expect(boxes.map((b) => b.checked)).toEqual([true, false, true]);
    fireEvent.click(within(panel).getByRole("button", { name: "Open 2 in Repeater" }));
    expect(await within(panel).findByText("Opened 2 tabs in Repeater.")).toBeTruthy();
    expect(vi.mocked(repeaterSave).mock.calls.map((c) => c[1].host)).toEqual(["shop.test", "{{host}}"]);
    expect(screen.getByRole("button", { name: "POST Orders / Create" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "PUT Upload" }).getAttribute("aria-pressed")).toBe("false");
  });

  it("turns the collection variables into an environment", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(importParse).mockResolvedValue(PREVIEW);
    const saved = { active: null, environments: [{ id: 7, name: "Shop", variables: PREVIEW.variables }] };
    vi.mocked(envSave).mockResolvedValue(saved);
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Import API" }));
    const panel = screen.getByRole("region", { name: "Import API" });
    fireEvent.change(within(panel).getByLabelText("Or paste it"), { target: { value: "{}" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Read requests" }));
    fireEvent.click(await within(panel).findByRole("button", { name: "Create environment" }));
    await waitFor(() =>
      expect(envSave).toHaveBeenCalledWith("p1", { id: 0, name: "Shop", variables: PREVIEW.variables }),
    );
    expect(await within(panel).findByText(/Saved the environment "Shop"/)).toBeTruthy();
    expect(within(screen.getByLabelText("Environment")).getByRole("option", { name: "Shop" })).toBeTruthy();
  });

  it("shows the engine's refusal and asks for input before reading", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(importParse).mockRejectedValue({ code: "invalid_input", message: "this looks like YAML" });
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Import API" }));
    const panel = screen.getByRole("region", { name: "Import API" });
    fireEvent.click(within(panel).getByRole("button", { name: "Read requests" }));
    expect(within(panel).getByRole("alert").textContent).toBe("Choose a file or paste a description first.");
    expect(importParse).not.toHaveBeenCalled();
    fireEvent.change(within(panel).getByLabelText("Or paste it"), { target: { value: "openapi: 3" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Read requests" }));
    expect((await within(panel).findByRole("alert")).textContent).toContain("looks like YAML");
  });
});

describe("ProxyView certificate", () => {
  it("creates the certificate in the keyring, and checks a passphrase first", async () => {
    vi.mocked(caStatus).mockResolvedValue({ state: "missing", protection: null, fingerprint: null, subject: null, not_before: null, not_after: null, root_pem: null });
    vi.mocked(browserStatus).mockResolvedValue([]);
    vi.mocked(caCreate).mockResolvedValue({ state: "unlocked", protection: "secret_service", fingerprint: "AA:BB", subject: "Aegis Interception CA", not_before: "2026-12-14T00:00:00Z", not_after: "2036-12-14T00:00:00Z", root_pem: "-----BEGIN CERTIFICATE-----" });
    render(
        <ProxyView projectId="p1" />,
    );
    const form = (await screen.findByRole("button", { name: "Create certificate" })).closest("form");
    if (form === null) throw new Error("no form");
    fireEvent.click(within(form).getByLabelText(/A passphrase/));
    fireEvent.change(within(form).getByLabelText("Passphrase"), { target: { value: "short" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create certificate" }));
    expect(screen.getByRole("alert").textContent).toContain("at least 12 characters");
    expect(caCreate).not.toHaveBeenCalled();

    fireEvent.click(within(form).getByLabelText(/The desktop keyring/));
    fireEvent.click(within(form).getByRole("button", { name: "Create certificate" }));
    await waitFor(() => expect(caCreate).toHaveBeenCalledWith(null));
    expect(await screen.findByText("AA:BB")).toBeTruthy();
  });
});

describe("ProxyView by keyboard", () => {
  const UNLOCKED = { state: "unlocked" as const, protection: "secret_service" as const, fingerprint: "AA:BB", subject: "Aegis Interception CA", not_before: "2026-12-14T00:00:00Z", not_after: "2036-12-14T00:00:00Z", root_pem: "-----BEGIN CERTIFICATE-----" };

  it("keeps focus on the control that replaces the one used", async () => {
    const STOPPED = { ...RUNNING, running: false, address: null };
    vi.mocked(proxyStatus).mockResolvedValue(STOPPED);
    vi.mocked(caStatus).mockResolvedValue(UNLOCKED);
    vi.mocked(browserStatus).mockResolvedValue([]);
    vi.mocked(proxyStart).mockResolvedValue(RUNNING);
    vi.mocked(proxyStop).mockResolvedValue(STOPPED);
    vi.mocked(caLock).mockResolvedValue({ ...UNLOCKED, state: "locked" });
    render(<ProxyView projectId="p1" />);

    // The port field starts at the default port and Enter starts the proxy.
    const port = (await screen.findByLabelText("Port on 127.0.0.1")) as HTMLInputElement;
    expect(port.value).toBe("8080");
    await waitFor(() => expect((screen.getByRole("button", { name: "Start proxy" }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.submit(port.closest("form") as HTMLFormElement);
    const stop = await screen.findByRole("button", { name: "Stop proxy" });
    await waitFor(() => expect(document.activeElement).toBe(stop));
    fireEvent.click(stop);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Port on 127.0.0.1")));

    // Delete asks for the word; Escape backs out to the button, focus and all.
    fireEvent.click(screen.getByRole("button", { name: "Delete certificate" }));
    const confirm = screen.getByLabelText("Type delete to confirm");
    expect(document.activeElement).toBe(confirm);
    fireEvent.keyDown(confirm, { key: "Escape" });
    expect(screen.queryByLabelText("Type delete to confirm")).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Delete certificate" }));

    // Locking swaps the panel for the Unlock form, which takes focus.
    fireEvent.click(screen.getByRole("button", { name: "Lock" }));
    const unlock = await screen.findByRole("button", { name: "Unlock" });
    await waitFor(() => expect(document.activeElement).toBe(unlock));
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("deletes the certificate with Enter once the word is typed", async () => {
    vi.mocked(caStatus).mockResolvedValue(UNLOCKED);
    vi.mocked(browserStatus).mockResolvedValue([]);
    vi.mocked(caDelete).mockResolvedValue({ state: "missing", protection: null, fingerprint: null, subject: null, not_before: null, not_after: null, root_pem: null });
    render(<ProxyView projectId="p1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete certificate" }));
    const confirm = screen.getByLabelText("Type delete to confirm");
    fireEvent.keyDown(confirm, { key: "Enter" });
    expect(caDelete).not.toHaveBeenCalled();
    fireEvent.change(confirm, { target: { value: "delete" } });
    fireEvent.keyDown(confirm, { key: "Enter" });
    await waitFor(() => expect(caDelete).toHaveBeenCalledTimes(1));
    const create = await screen.findByRole("button", { name: "Create certificate" });
    await waitFor(() => expect(document.activeElement).toBe(create));
  });
});

describe("tool screens accessibility", () => {
  const ROLES = ["button", "textbox", "checkbox", "radio", "combobox", "searchbox", "spinbutton"] as const;

  function everyControlNamed() {
    for (const role of ROLES) {
      const all = screen.queryAllByRole(role);
      const named = screen.queryAllByRole(role, { name: /\S/ });
      expect(named.length, `unnamed ${role}`).toBe(all.length);
    }
  }

  it("names every control on History, Repeater, Intercept and Proxy", async () => {
    vi.mocked(historyQuery).mockResolvedValue({ rows: [row(1)], next: null, total: null });
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(interceptList).mockResolvedValue([]);
    vi.mocked(caStatus).mockResolvedValue({ state: "missing", protection: null, fingerprint: null, subject: null, not_before: null, not_after: null, root_pem: null });
    vi.mocked(browserStatus).mockResolvedValue([
      { kind: "firefox", executable: "/usr/bin/firefox-esr", trusts_ca: false, running: false },
      { kind: "chromium", executable: null, trusts_ca: false, running: false },
    ]);

    const views = [
      <HistoryView projectId="p1" onSendToRepeater={vi.fn()} />,
      <RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />,
      <InterceptView projectId="p1" onOpenProxy={vi.fn()} />,
      <ProxyView projectId="p1" />,
    ];
    for (const view of views) {
      render(view);
      await waitFor(() => expect(screen.queryByText(/^Loading/)).toBeNull());
      everyControlNamed();
      cleanup();
    }
  });

  it("names every control in the environments panel", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(envList).mockResolvedValue({
      active: null,
      environments: [{ id: 1, name: "Lab", variables: [{ name: "token", value: "x", secret: true }] }],
    });
    render(<RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Variables" }));
    await screen.findByRole("region", { name: "Environments" });
    everyControlNamed();
  });
});

describe("Access testing", () => {
  it("checks a role before saving it", () => {
    const role = { id: 0, name: "Alice", headers: [{ name: "Cookie", value: "sid=a" }] };
    expect(roleProblem(role)).toBeNull();
    expect(roleProblem({ ...role, name: "  " })).toBe("Give the role a name.");
    expect(roleProblem({ ...role, headers: [{ name: "Bad Header", value: "" }] })).toContain("not a valid header name");
    expect(roleProblem({ ...role, headers: [{ name: "X", value: "a\r\nb" }] })).toContain("line breaks");
    expect(
      roleProblem({
        ...role,
        headers: [
          { name: "Cookie", value: "a" },
          { name: "cookie", value: "b" },
        ],
      }),
    ).toBe("cookie is set twice.");
  });

  it("adds requests once each and keeps the limit", () => {
    const items = Array.from({ length: MAX_ACCESS_REQUESTS + 3 }, (_, i) => accessItem(row(i + 1)));
    const first = addToQueue([], items.slice(0, 2));
    expect(first.queue.map((q) => q.id)).toEqual([1, 2]);
    expect(addToQueue(first.queue, [items[0] as AccessItem]).queue).toHaveLength(2);
    const full = addToQueue(first.queue, items);
    expect(full.queue).toHaveLength(MAX_ACCESS_REQUESTS);
    expect(full.dropped).toBe(3);
  });

  it("saves a role, runs the test and shows what each role got", async () => {
    const alice = { id: 1, name: "Alice", headers: [{ name: "Cookie", value: "sid=a" }] };
    const nobody = { id: 2, name: "Unauthenticated", headers: [{ name: "Cookie", value: "" }, { name: "Authorization", value: "" }] };
    vi.mocked(accessRoles).mockResolvedValue([alice]);
    vi.mocked(accessRoleSave).mockResolvedValue([alice, nobody]);
    const report: AccessReport = {
      rows: [
        {
          exchange_id: 7,
          method: "GET",
          host: "shop.example.test",
          path: "/account",
          status: 200,
          body_size: 120,
          problem: null,
          cells: [
            { role_id: 1, exchange_id: 20, status: 200, body_size: 120, verdict: "same", detail: "The same response as the original." },
            { role_id: 2, exchange_id: 21, status: 401, body_size: 0, verdict: "enforced", detail: "Refused with 401." },
          ],
        },
        { exchange_id: 8, method: "GET", host: "elsewhere.test", path: "/", status: 200, body_size: 5, problem: "out of scope", cells: [] },
      ],
    };
    vi.mocked(accessRun).mockResolvedValue(report);
    vi.mocked(historyExchange).mockResolvedValue({
      row: row(20),
      request: { head: "GET /account HTTP/1.1\r\nHost: shop.example.test", body: null },
      response: { head: "HTTP/1.1 200 OK\r\nContent-Type: text/plain", body: null },
      original_request: null,
      original_response: null,
    } as unknown as ExchangeView);
    const queue = [accessItem(row(7, { path: "/account" })), accessItem(row(8, { host: "elsewhere.test", path: "/" }))];
    const onQueueChange = vi.fn();
    render(<AccessView projectId="p1" queue={queue} onQueueChange={onQueueChange} />);

    await screen.findByRole("checkbox", { name: /Alice/ });
    fireEvent.click(screen.getByRole("button", { name: "Add unauthenticated" }));
    fireEvent.click(screen.getByRole("button", { name: "Save role" }));
    await waitFor(() =>
      expect(accessRoleSave).toHaveBeenCalledWith("p1", {
        id: 0,
        name: "Unauthenticated",
        headers: [
          { name: "Cookie", value: "" },
          { name: "Authorization", value: "" },
        ],
      }),
    );
    expect((await screen.findByRole<HTMLInputElement>("checkbox", { name: /Unauthenticated/ })).checked).toBe(true);

    // Ctrl+Enter runs the test from anywhere outside a form.
    fireEvent.keyDown(screen.getByRole("checkbox", { name: /Alice/ }), { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(accessRun).toHaveBeenCalledWith("p1", [7, 8], [1, 2]));
    const results = await screen.findByRole("table");
    expect(within(results).getByRole("columnheader", { name: "Alice" })).toBeTruthy();
    expect(within(results).getByText("out of scope")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("1 reply looks like the original");

    fireEvent.click(within(results).getByRole("button", { name: /Same as original: check it/ }));
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 20));
    expect((await screen.findByLabelText("Replayed response")).textContent).toContain("HTTP/1.1 200 OK");

    fireEvent.click(screen.getByRole("button", { name: "Remove GET shop.example.test/account" }));
    expect(onQueueChange).toHaveBeenCalledWith([queue[1]]);
  });

  it("explains why the test cannot run yet", async () => {
    vi.mocked(accessRoles).mockResolvedValue([]);
    render(<AccessView projectId="p1" queue={[]} onQueueChange={vi.fn()} />);
    expect(await screen.findByText("Add requests from history first.")).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Run access test" }).disabled).toBe(true);
  });
});

describe("Site map", () => {
  const entry = (over: Partial<SiteMapEntry>): SiteMapEntry => ({
    scheme: "https",
    host: "shop.example.test",
    port: 443,
    method: "GET",
    path: "/",
    count: 1,
    with_query: 0,
    latest_id: 1,
    latest_status: 200,
    latest_mime: "text/html",
    in_scope: true,
    ...over,
  });

  it("builds one tree per origin with folders before endpoints", () => {
    const entries = [
      entry({ path: "/", latest_id: 1 }),
      entry({ path: "/api/items", count: 3, latest_id: 2 }),
      entry({ path: "/api/items", method: "POST", latest_id: 3 }),
      entry({ path: "/api/", latest_id: 4 }),
      entry({ path: "/about", latest_id: 5 }),
      entry({ scheme: "http", host: "zz.test", port: 8080, path: "/x", in_scope: false, latest_id: 6 }),
    ];
    const tree = buildTree(entries);
    expect(tree.map((n) => n.label)).toEqual(["https://shop.example.test", "http://zz.test:8080"]);
    const shop = tree[0];
    if (shop === undefined) throw new Error("fixture");
    expect(shop.total).toBe(7);
    expect(shop.entries.map((e) => e.latest_id)).toEqual([1]);
    expect(shop.children.map((n) => n.label)).toEqual(["api/", "about"]);
    const api = shop.children[0];
    if (api === undefined) throw new Error("fixture");
    expect(api.entries.map((e) => e.latest_id)).toEqual([4]);
    expect(api.children.map((n) => [n.label, n.entries.length])).toEqual([["items", 2]]);
    expect(endpointsUnder(api).map((e) => e.latest_id)).toEqual([4, 2, 3]);
    expect(tree[1]?.inScope).toBe(false);
    expect(origin({ scheme: "https", host: "a.test", port: 8443 })).toBe("https://a.test:8443");
    expect(origin({ scheme: "http", host: "::1", port: 80 })).toBe("http://[::1]");
  });

  it("filters by text, method and scope", () => {
    const e = entry({ path: "/login" });
    expect(matchesFilter(e, "LOGIN", false)).toBe(true);
    expect(matchesFilter(e, "get", false)).toBe(true);
    expect(matchesFilter(e, "post", false)).toBe(false);
    expect(matchesFilter({ ...e, in_scope: false }, "", true)).toBe(false);
  });

  it("shows the tree and the latest exchange of an endpoint", async () => {
    vi.mocked(siteMap).mockResolvedValue({
      entries: [entry({ path: "/api/items", latest_id: 9, count: 2 })],
      truncated: false,
    });
    vi.mocked(historyExchange).mockResolvedValue({
      row: row(9, { path: "/api/items" }),
      request: { head: "GET /api/items HTTP/1.1\r\nHost: shop.example.test", body: null },
      response: { head: "HTTP/1.1 200 OK", body: null },
      original_request: null,
      original_response: null,
    } as unknown as ExchangeView);
    render(<SiteMapView projectId="p1" onSendToRepeater={vi.fn()} />);
    const tree = await screen.findByRole("tree", { name: "Site map" });
    const host = within(tree).getByRole("treeitem", { name: /^https:\/\/shop\.example\.test, 2 requests$/ });
    // The mouse: the arrow opens a branch, the name selects it.
    fireEvent.click(host.querySelector(".sitemap-toggle") as Element);
    expect(host.getAttribute("aria-expanded")).toBe("true");
    const api = within(tree).getByRole("treeitem", { name: /^api\// });
    fireEvent.click(api.querySelector(".sitemap-toggle") as Element);
    fireEvent.click(within(tree).getByRole("treeitem", { name: /^items,/ }).querySelector(".sitemap-label") as Element);
    expect(within(tree).getByRole("treeitem", { name: /^items,/ }).getAttribute("aria-selected")).toBe("true");
    fireEvent.click(within(screen.getByRole("region", { name: "Endpoints under items" })).getByText(
      "https://shop.example.test/api/items",
    ));
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 9));
    expect(await screen.findByRole("button", { name: "Send to Repeater" })).toBeTruthy();
  });

  it("walks the tree and the endpoints with one tab stop each", async () => {
    vi.mocked(siteMap).mockResolvedValue({
      entries: [entry({ path: "/api/items", latest_id: 9 }), entry({ path: "/about", latest_id: 10 })],
      truncated: false,
    });
    vi.mocked(historyExchange).mockResolvedValue({
      row: row(9, { path: "/api/items" }),
      request: { head: "GET /api/items HTTP/1.1\r\nHost: shop.example.test", body: null },
      response: { head: "HTTP/1.1 200 OK", body: null },
      original_request: null,
      original_response: null,
    } as unknown as ExchangeView);
    render(<SiteMapView projectId="p1" onSendToRepeater={vi.fn()} />);
    const tree = await screen.findByRole("tree", { name: "Site map" });
    const stops = () => Array.from(tree.querySelectorAll<HTMLElement>('[role="treeitem"]')).filter((t) => t.tabIndex === 0);
    expect(stops()).toHaveLength(1);
    const host = stops()[0] as HTMLElement;
    host.focus();
    fireEvent.keyDown(host, { key: "ArrowRight" });
    expect(host.getAttribute("aria-expanded")).toBe("true");
    fireEvent.keyDown(host, { key: "ArrowRight" });
    const api = within(tree).getByRole("treeitem", { name: /^api\// });
    expect(document.activeElement).toBe(api);
    fireEvent.keyDown(api, { key: "ArrowRight" });
    fireEvent.keyDown(api, { key: "ArrowDown" });
    const items = within(tree).getByRole("treeitem", { name: /^items,/ });
    expect(document.activeElement).toBe(items);
    expect(stops()).toEqual([items]);
    fireEvent.keyDown(items, { key: "ArrowLeft" });
    expect(document.activeElement).toBe(api);
    fireEvent.keyDown(api, { key: "ArrowLeft" });
    expect(api.getAttribute("aria-expanded")).toBe("false");
    fireEvent.keyDown(api, { key: "Enter" });
    expect(api.getAttribute("aria-selected")).toBe("true");
    const endpoints = screen.getByRole("region", { name: "Endpoints under api/" });
    expect(endpoints.querySelectorAll("button")).toHaveLength(0);
    fireEvent.keyDown(endpoints, { key: "ArrowDown" });
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith("p1", 9));
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("starts a host scan at the root, or at the in-scope page nearest it", () => {
    const start = (entries: SiteMapEntry[]) => crawlStart(entries)?.path ?? null;
    expect(start([entry({ path: "/app/x" }), entry({ path: "/" })])).toBe("/");
    // A POST on the root does not beat a GET elsewhere.
    expect(start([entry({ path: "/", method: "POST" }), entry({ path: "/a" })])).toBe("/a");
    // Only a folder is in scope: the root is out, so the nearest in-scope GET.
    expect(
      start([
        entry({ path: "/", in_scope: false }),
        entry({ path: "/app/deep/page", latest_id: 2 }),
        entry({ path: "/app/", latest_id: 3 }),
        entry({ path: "/app/login", method: "POST", latest_id: 4 }),
        entry({ path: "/other", in_scope: false, latest_id: 5 }),
      ]),
    ).toBe("/app/");
    // A POST only, if that is all that is in scope.
    expect(start([entry({ path: "/api/x", method: "POST" })])).toBe("/api/x");
    expect(start([entry({ path: "/", in_scope: false })])).toBeNull();
  });

  it("scans one origin at a time, with the scheme and port of the entry it starts from", async () => {
    vi.mocked(siteMap).mockResolvedValue({
      entries: [
        entry({ scheme: "http", port: 80, path: "/", latest_id: 1 }),
        entry({ scheme: "https", port: 443, path: "/app/", latest_id: 2 }),
        entry({ scheme: "https", port: 443, path: "/", in_scope: false, latest_id: 3 }),
      ],
      truncated: false,
    });
    const onScanHost = vi.fn();
    render(<SiteMapView projectId="p1" onSendToRepeater={vi.fn()} onScanHost={onScanHost} />);
    const tree = await screen.findByRole("tree", { name: "Site map" });
    // The same host on http and on https is two origins, each its own choice.
    const https = within(tree).getByRole("treeitem", { name: /^https:\/\/shop\.example\.test,/ });
    const http = within(tree).getByRole("treeitem", { name: /^http:\/\/shop\.example\.test,/ });
    fireEvent.click(https.querySelector(".sitemap-label") as Element);
    fireEvent.click(await screen.findByRole("button", { name: "Scan this host" }));
    expect(onScanHost).toHaveBeenLastCalledWith({
      scheme: "https",
      host: "shop.example.test",
      port: 443,
      start: "/app/",
    });
    fireEvent.click(http.querySelector(".sitemap-label") as Element);
    fireEvent.click(await screen.findByRole("button", { name: "Scan this host" }));
    expect(onScanHost).toHaveBeenLastCalledWith({
      scheme: "http",
      host: "shop.example.test",
      port: 80,
      start: "/",
    });
  });

  it("offers to scan an in-scope host, and only a host", async () => {
    vi.mocked(siteMap).mockResolvedValue({
      entries: [
        entry({ path: "/api/items", latest_id: 9 }),
        entry({ scheme: "http", host: "zz.test", port: 8080, path: "/x", in_scope: false, latest_id: 6 }),
      ],
      truncated: false,
    });
    const onScanHost = vi.fn();
    render(<SiteMapView projectId="p1" onSendToRepeater={vi.fn()} onScanHost={onScanHost} />);
    const tree = await screen.findByRole("tree", { name: "Site map" });
    expect(screen.queryByRole("button", { name: "Scan this host" })).toBeNull();
    const host = within(tree).getByRole("treeitem", { name: /^https:\/\/shop\.example\.test,/ });
    fireEvent.click(host.querySelector(".sitemap-label") as Element);
    fireEvent.click(await screen.findByRole("button", { name: "Scan this host" }));
    expect(onScanHost).toHaveBeenCalledWith({
      scheme: "https",
      host: "shop.example.test",
      port: 443,
      start: "/api/items",
    });
    // A folder under the host is not a host.
    fireEvent.click(host.querySelector(".sitemap-toggle") as Element);
    fireEvent.click(within(tree).getByRole("treeitem", { name: /^api\// }).querySelector(".sitemap-label") as Element);
    expect(screen.queryByRole("button", { name: "Scan this host" })).toBeNull();
    // A host out of scope is not offered.
    const off = within(tree).getByRole("treeitem", { name: /^http:\/\/zz\.test:8080,/ });
    fireEvent.click(off.querySelector(".sitemap-label") as Element);
    expect(screen.queryByRole("button", { name: "Scan this host" })).toBeNull();
  });

  it("explains an empty site map", async () => {
    vi.mocked(siteMap).mockResolvedValue({ entries: [], truncated: false });
    render(<SiteMapView projectId="p1" onSendToRepeater={vi.fn()} />);
    expect(await screen.findByText("Nothing seen yet")).toBeTruthy();
  });
});

describe("Match and replace", () => {
  it("checks what it can before asking the engine", () => {
    const head = blankRule();
    expect(ruleProblem(head, 1)).toContain("give one");
    expect(ruleProblem({ ...head, replacement: "X-A: 1" }, 1)).toBeNull();
    expect(ruleProblem({ ...head, pattern: "a", replacement: "b\r\nX: 1" }, 2)).toContain("one line");
    expect(ruleProblem({ ...head, target: "response_body" }, 3)).toContain("needs something to match");
    expect(ruleProblem({ ...head, target: "response_body", pattern: "a", replacement: "b\nc" }, 3)).toBeNull();
  });

  it("moves a rule and leaves the ends alone", () => {
    const a = { ...blankRule(), pattern: "a" };
    const b = { ...blankRule(), pattern: "b" };
    expect(moveRule([a, b], 0, 1).map((r) => r.pattern)).toEqual(["b", "a"]);
    expect(moveRule([a, b], 0, -1).map((r) => r.pattern)).toEqual(["a", "b"]);
    expect(moveRule([a, b], 1, 1).map((r) => r.pattern)).toEqual(["a", "b"]);
  });

  it("adds, saves and tries rules", async () => {
    vi.mocked(matchRules).mockResolvedValue([]);
    vi.mocked(matchRulesSet).mockImplementation((_id, rules) => Promise.resolve(rules));
    vi.mocked(matchRulesTest).mockResolvedValue({ changed: "GET / HTTP/1.1\r\nX-A: 1\r\n\r\n" });
    render(<MatchReplaceView projectId="p1" />);
    await screen.findByText("No rules");
    const save = screen.getByRole("button", { name: "Save rules" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    fireEvent.change(screen.getByLabelText("Rule 1 replace"), { target: { value: "X-A: 1" } });
    fireEvent.click(save);
    await waitFor(() => expect(matchRulesSet).toHaveBeenCalledTimes(1));
    expect(vi.mocked(matchRulesSet).mock.calls[0]?.[1]).toEqual([
      { enabled: true, target: "request_head", regex: false, pattern: "", replacement: "X-A: 1", comment: "" },
    ]);
    await screen.findByText(/Saved\./);
    expect(save.disabled).toBe(true);

    fireEvent.change(screen.getByLabelText("Message to try"), { target: { value: "GET / HTTP/1.1\r\n\r\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Try rules" }));
    const after = await screen.findByLabelText("Message after the rules");
    expect(after.textContent).toContain("X-A: 1");
    expect(vi.mocked(matchRulesTest).mock.calls[0]?.[1]).toBe("request");
  });

  it("keeps rules that are not saved yet while other tools are open (U-31)", async () => {
    vi.mocked(matchRules).mockResolvedValue([]);
    vi.mocked(matchRulesSet).mockImplementation((_id, rules) => Promise.resolve(rules));
    const page = (open: boolean) => <KeptProvider>{open && <MatchReplaceView projectId="p1" />}</KeptProvider>;
    const view = render(page(true));
    fireEvent.click(await screen.findByRole("button", { name: "Add rule" }));
    fireEvent.change(screen.getByLabelText("Rule 1 replace"), { target: { value: "X-A: 1" } });
    view.rerender(page(false));
    view.rerender(page(true));
    expect(((await screen.findByLabelText("Rule 1 replace")) as HTMLInputElement).value).toBe("X-A: 1");
    const save = screen.getByRole("button", { name: "Save rules" }) as HTMLButtonElement;
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await screen.findByText(/Saved\./);
    expect(save.disabled).toBe(true);
  });

  it("keeps the operator's place when rules are added, moved and removed by keyboard", async () => {
    const rule = (pattern: string) => ({ ...blankRule(), target: "request_body" as const, pattern, replacement: "x" });
    vi.mocked(matchRules).mockResolvedValue([rule("a"), rule("b"), rule("c")]);
    vi.mocked(matchRulesSet).mockImplementation((_id, rules) => Promise.resolve(rules));
    vi.mocked(matchRulesTest).mockResolvedValue({ changed: null });
    render(<MatchReplaceView projectId="p1" />);
    await screen.findByLabelText("Rule 3 match");
    expect(keyboardProblems(document.body)).toEqual([]);
    const pattern = (n: number) => (screen.getByLabelText(`Rule ${n} match`) as HTMLInputElement).value;

    // Down moves the rule, and focus moves with it.
    fireEvent.click(screen.getByRole("button", { name: "Move rule 1 down" }));
    expect([pattern(1), pattern(2), pattern(3)]).toEqual(["b", "a", "c"]);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Move rule 2 down" }));
    // At the bottom the Down button is off, so focus lands on Up.
    fireEvent.click(screen.getByRole("button", { name: "Move rule 2 down" }));
    expect(pattern(3)).toBe("a");
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Move rule 3 up" }));

    // Removing the last rule leaves focus on the one before it.
    fireEvent.click(screen.getByRole("button", { name: "Remove rule 3" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Remove rule 2" }));
    // A new rule takes focus at its first field.
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    expect(document.activeElement).toBe(screen.getByLabelText("Rule 3 applies to"));
    fireEvent.change(screen.getByLabelText("Rule 3 replace"), { target: { value: "X-A: 1" } });

    // Ctrl+Enter saves from inside the rules, and tries from the sample.
    fireEvent.keyDown(screen.getByLabelText("Rule 3 replace"), { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(matchRulesSet).toHaveBeenCalledTimes(1));
    const sample = screen.getByLabelText("Message to try");
    fireEvent.change(sample, { target: { value: "GET / HTTP/1.1\r\n\r\n" } });
    fireEvent.keyDown(sample, { key: "Enter", ctrlKey: true });
    expect(await screen.findByText("No rule changed this message.")).toBeTruthy();
    expect(matchRulesSet).toHaveBeenCalledTimes(1);
  });

  it("shows the engine's reason when it refuses a rule", async () => {
    vi.mocked(matchRules).mockResolvedValue([]);
    vi.mocked(matchRulesSet).mockRejectedValue({ code: "invalid_input", message: "rule 1: the regular expression is not valid" });
    render(<MatchReplaceView projectId="p1" />);
    await screen.findByText("No rules");
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    fireEvent.change(screen.getByLabelText("Rule 1 applies to"), { target: { value: "request_body" } });
    fireEvent.change(screen.getByLabelText("Rule 1 match"), { target: { value: "(" } });
    fireEvent.click(screen.getByLabelText("Rule 1 is a regular expression"));
    fireEvent.click(screen.getByRole("button", { name: "Save rules" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("rule 1");
  });
});
