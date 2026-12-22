// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// What is typed in Repeater is kept: across tools, during a send, without a
// host, and when Aegis quits a moment after the last key.
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { envList, repeaterDelete, repeaterSave, repeaterSend, repeaterSettings, repeaterTabs } from "../api";
import type { RepeaterResult } from "../bindings/RepeaterResult";
import type { RepeaterTabView } from "../bindings/RepeaterTabView";
import { KeptProvider } from "./kept";
import { flushPendingSaves } from "./pendingSaves";
import { RepeaterView } from "./RepeaterView";

vi.mock("../api", () => ({
  aiReferencesDescribe: vi.fn(() => Promise.resolve([])),
  envDelete: vi.fn(),
  envList: vi.fn(),
  envSave: vi.fn(),
  envSetActive: vi.fn(),
  historyExchange: vi.fn(() => new Promise(() => undefined)),
  importParse: vi.fn(),
  repeaterDelete: vi.fn(),
  repeaterFollow: vi.fn(),
  repeaterSave: vi.fn(),
  repeaterSend: vi.fn(),
  repeaterSettings: vi.fn(),
  repeaterSettingsSet: vi.fn(),
  repeaterTabs: vi.fn(),
}));

function tab(over: Partial<RepeaterTabView> = {}): RepeaterTabView {
  return {
    id: 3,
    position: 0,
    title: "login",
    scheme: "http",
    host: "lab.test",
    port: 80,
    version: "http1",
    request: "GET /one HTTP/1.1\nHost: lab.test\n\n",
    update_length: true,
    last_exchange: null,
    ...over,
  };
}

function result(over: Partial<RepeaterResult> = {}): RepeaterResult {
  return {
    tab_id: 3,
    exchange_id: 40,
    duration_ms: 5,
    response: { http_version: "HTTP/1.1", status: 200, text: "HTTP/1.1 200 OK\r\n\r\nthe answer", body_size: 10, body_truncated: false },
    error: null,
    variables_used: [],
    variables_unset: [],
    hops: [],
    redirect: null,
    follow_note: null,
    ...over,
  };
}

const view = (over: Partial<Parameters<typeof RepeaterView>[0]> = {}) => (
  <RepeaterView projectId="p1" incoming={null} onIncomingTaken={vi.fn()} {...over} />
);
const host = (child: ReactElement | null) => <KeptProvider>{child}</KeptProvider>;
const editor = () => screen.getByLabelText("Request text") as HTMLTextAreaElement;
const type = (text: string) => fireEvent.change(editor(), { target: { value: text } });
const newTab = () => {
  const [first] = screen.getAllByRole("button", { name: "New tab" });
  if (first === undefined) throw new Error("no New tab button");
  fireEvent.click(first);
};

let nextId = 100;
beforeEach(() => {
  nextId = 100;
  vi.mocked(repeaterTabs).mockResolvedValue([tab()]);
  vi.mocked(repeaterSave).mockImplementation((_p, t) => Promise.resolve({ ...t, id: t.id === 0 ? nextId++ : t.id }));
  vi.mocked(repeaterDelete).mockResolvedValue();
  vi.mocked(repeaterSettings).mockResolvedValue({ follow: "never", cookies: false });
  vi.mocked(envList).mockResolvedValue({ active: null, environments: [] });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.clearAllMocks();
});

describe("Repeater keeps what is typed", () => {
  it("saves an edit at once when its project closes before the pause is over", async () => {
    const shown = render(host(view()));
    await screen.findByLabelText("Request text");
    type("GET /edited HTTP/1.1\nHost: lab.test\n\n");
    expect(repeaterSave).not.toHaveBeenCalled();
    shown.rerender(host(null));
    await waitFor(() =>
      expect(repeaterSave).toHaveBeenCalledWith("p1", expect.objectContaining({ id: 3, request: "GET /edited HTTP/1.1\nHost: lab.test\n\n" })),
    );
  });

  it("saves an edit that still waits when Aegis quits", async () => {
    render(host(view()));
    await screen.findByLabelText("Request text");
    type("GET /last HTTP/1.1\nHost: lab.test\n\n");
    await act(() => flushPendingSaves());
    expect(repeaterSave).toHaveBeenCalledWith("p1", expect.objectContaining({ id: 3, request: "GET /last HTTP/1.1\nHost: lab.test\n\n" }));
  });

  it("keeps a tab that has no host yet, and says that it is not in the project", async () => {
    const shown = render(host(view()));
    await screen.findByLabelText("Request text");
    newTab();
    type("GET /draft HTTP/1.1\n\n");
    expect(screen.getByText(/It is saved in the project once it has a host/)).toBeTruthy();
    shown.rerender(host(null));
    shown.rerender(host(view()));
    fireEvent.click(await screen.findByRole("button", { name: "Request 2" }));
    expect(editor().value).toBe("GET /draft HTTP/1.1\n\n");
    expect(repeaterSave).not.toHaveBeenCalled();
  });

  it("keeps an edit made during a send, and saves it with the exchange that was sent", async () => {
    let answer: (r: RepeaterResult) => void = () => undefined;
    vi.mocked(repeaterSend).mockReturnValue(new Promise((r) => (answer = r)));
    render(host(view()));
    fireEvent.click(await screen.findByRole("button", { name: "Send" }));
    await waitFor(() => expect(repeaterSend).toHaveBeenCalled());
    type("GET /two HTTP/1.1\nHost: lab.test\n\n");
    await act(async () => {
      answer(result());
      await Promise.resolve();
    });
    expect(await screen.findByText(/HTTP\/1\.1 200/, { selector: "p" })).toBeTruthy();
    expect(editor().value).toContain("/two");
    await act(() => flushPendingSaves());
    expect(repeaterSave).toHaveBeenLastCalledWith("p1", expect.objectContaining({ id: 3, last_exchange: 40, request: "GET /two HTTP/1.1\nHost: lab.test\n\n" }));
  });

  it("adds tabs opened elsewhere when it is shown again, and keeps its own", async () => {
    const shown = render(host(view({ visible: true })));
    await screen.findByLabelText("Request text");
    type("GET /mine HTTP/1.1\nHost: lab.test\n\n");
    shown.rerender(host(view({ visible: false })));
    vi.mocked(repeaterTabs).mockResolvedValue([tab(), tab({ id: 4, position: 1, title: "from Aelo" })]);
    shown.rerender(host(view({ visible: true })));
    expect(await screen.findByRole("button", { name: "from Aelo" })).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "login" })).toHaveLength(1);
    expect(editor().value).toContain("/mine");
  });
});

describe("Repeater's send", () => {
  it("sends once however often Ctrl+Enter is pressed during it", async () => {
    vi.mocked(repeaterSend).mockReturnValue(new Promise(() => undefined));
    render(host(view()));
    await screen.findByLabelText("Request text");
    for (let i = 0; i < 3; i += 1) fireEvent.keyDown(editor(), { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(repeaterSend).toHaveBeenCalled());
    fireEvent.keyDown(editor(), { key: "Enter", ctrlKey: true });
    expect(repeaterSend).toHaveBeenCalledTimes(1);
  });

  it("gives a new tab one place in the project, however often its send is refused", async () => {
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(repeaterSend).mockRejectedValue({ code: "out_of_scope", message: "not in scope" });
    render(host(view()));
    await screen.findByText("No requests yet");
    newTab();
    fireEvent.change(screen.getByLabelText("Host"), { target: { value: "elsewhere.test" } });
    for (let i = 1; i <= 3; i += 1) {
      fireEvent.click(screen.getByRole("button", { name: "Send" }));
      await waitFor(() => expect(repeaterSend).toHaveBeenCalledTimes(i));
      await screen.findByRole("button", { name: "Send" });
    }
    expect(vi.mocked(repeaterSave).mock.calls.filter(([, t]) => t.id === 0)).toHaveLength(1);
    expect(vi.mocked(repeaterSend).mock.calls.map(([, t]) => t.id)).toEqual([100, 100, 100]);
  });

  it("shows the answer of a new tab that is edited while its first send waits", async () => {
    let answer: (r: RepeaterResult) => void = () => undefined;
    vi.mocked(repeaterTabs).mockResolvedValue([]);
    vi.mocked(repeaterSend).mockReturnValue(new Promise((r) => (answer = r)));
    render(host(view()));
    await screen.findByText("No requests yet");
    newTab();
    fireEvent.change(screen.getByLabelText("Host"), { target: { value: "lab.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(repeaterSend).toHaveBeenCalled());
    type("GET /later HTTP/1.1\nHost: lab.test\n\n");
    await act(() => flushPendingSaves());
    await act(async () => {
      answer(result({ tab_id: 100 }));
      await Promise.resolve();
    });
    expect((await screen.findByLabelText("Response")).textContent).toContain("the answer");
    expect(vi.mocked(repeaterSave).mock.calls.filter(([, t]) => t.id === 0)).toHaveLength(1);
  });

  it("does not send to a port that is not shown", async () => {
    render(host(view()));
    await screen.findByLabelText("Request text");
    fireEvent.change(screen.getByLabelText("Port"), { target: { value: "" } });
    expect((screen.getByRole("button", { name: "Send" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.keyDown(editor(), { key: "Enter", ctrlKey: true });
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(repeaterSend).not.toHaveBeenCalled();
    // Another scheme brings its own port, in the field as well.
    fireEvent.change(screen.getByLabelText("Port"), { target: { value: "80" } });
    fireEvent.change(screen.getByLabelText("Scheme"), { target: { value: "https" } });
    expect((screen.getByLabelText("Port") as HTMLInputElement).value).toBe("443");
  });
});
