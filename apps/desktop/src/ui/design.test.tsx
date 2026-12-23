// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The design-system pieces: preferences, shortcuts, menus, toasts, the
// palette, and how the shell uses them.
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { agentBridgeStatus, appInfo } from "../api";
import { CommandPalette } from "./CommandPalette";
import { AeloResize } from "./AeloResize";
import { MenuButton } from "./Menu";
import { copyToClipboard } from "./clipboard";
import { VirtualTable } from "../tools/VirtualTable";
import { keyboardProblems } from "../test/keyboardAudit";
import {
  DEFAULT_PREFERENCES,
  AELO_WIDTH_MAX,
  AELO_WIDTH_MIN,
  STORAGE_KEY,
  getPreferences,
  parsePreferences,
  projectNav,
  rememberProjectNav,
  reloadPreferences,
  rowHeightFor,
  setPreference,
} from "./preferences";
import { isTextField, matchShortcut } from "./shortcuts";
import { clearToasts, notify, ToastRegion, TOAST_TIMEOUT_MS } from "./toast";

vi.mock("../api", () => ({
  DEFAULT_PROXY_PORT: 8080,
  accessRoles: vi.fn(() => Promise.resolve([])),
  proxyStatus: vi.fn(() => Promise.resolve({ running: false, address: null, problem: null, intercept_requests: false, intercept_responses: false, intercept_websockets: false, held: 0, ca_needed: false })),
  proxyStop: vi.fn(() => Promise.resolve({ running: false, address: null, problem: null, intercept_requests: false, intercept_responses: false, intercept_websockets: false, held: 0, ca_needed: false })),
  appInfo: vi.fn(),
  agentBridgeStatus: vi.fn(),
  projectList: vi.fn(() => Promise.resolve([])),
  projectLastOpened: vi.fn(() => Promise.resolve(null)),
  projectCreate: vi.fn(),
  projectOpen: vi.fn(),
  projectRename: vi.fn(),
  projectSetArchived: vi.fn(),
  projectDelete: vi.fn(),
  projectSetSettings: vi.fn(),
  scopeAddRule: vi.fn(),
  scopeRemoveRule: vi.fn(),
  scopeCheck: vi.fn(),
  agentShared: vi.fn(() => Promise.resolve(null)),
  agentShare: vi.fn(() => Promise.resolve(null)),
  aiSettingsGet: vi.fn(() => Promise.resolve({ models: [], agents: [], active: null })),
  aiChatGet: vi.fn(() => Promise.resolve({ entries: [], busy: false, cloud_allowed: false, revision: 1, pending: 0 })),
  aiChatWatch: vi.fn(() => new Promise(() => undefined)),
}));

beforeEach(() => {
  window.localStorage.clear();
  reloadPreferences();
  clearToasts();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("preferences", () => {
  it("starts from the defaults and keeps only valid stored fields", () => {
    expect(parsePreferences(null)).toEqual(DEFAULT_PREFERENCES);
    expect(parsePreferences("not json")).toEqual(DEFAULT_PREFERENCES);
    const parsed = parsePreferences(
      JSON.stringify({ theme: "day", density: "huge", guidance: "yes", aeloWidth: 5000, projects: { a: { view: "scanner", proxyTab: 7 } } }),
    );
    expect(parsed.theme).toBe("day");
    expect(parsed.density).toBe("compact");
    expect(parsed.guidance).toBe(true);
    expect(parsed.aeloWidth).toBe(720);
    expect(parsed.projects).toEqual({ a: { view: "scanner" } });
  });

  it("keeps the panel width saved before the assistant was renamed", () => {
    expect(parsePreferences(JSON.stringify({ kiroWidth: 480 })).aeloWidth).toBe(480);
    expect(parsePreferences(JSON.stringify({ kiroWidth: 480, aeloWidth: 520 })).aeloWidth).toBe(520);
  });

  it("stores a change and puts theme and density on the root element", () => {
    setPreference("theme", "day");
    setPreference("density", "comfortable");
    expect(document.documentElement.dataset.theme).toBe("day");
    expect(document.documentElement.dataset.density).toBe("comfortable");
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}")).toMatchObject({ theme: "day", density: "comfortable" });
    expect(rowHeightFor("comfortable")).toBe(30);
    expect(rowHeightFor("compact")).toBe(26);
  });

  it("follows the system theme when asked to", () => {
    const original = window.matchMedia;
    window.matchMedia = ((query: string) => ({ matches: query.includes("light"), media: query, addEventListener: () => undefined, removeEventListener: () => undefined })) as unknown as typeof window.matchMedia;
    try {
      setPreference("theme", "system");
      expect(document.documentElement.dataset.theme).toBe("day");
    } finally {
      window.matchMedia = original;
    }
  });

  it("remembers where each project was left and picks up cleared storage", () => {
    rememberProjectNav("p1", { view: "scanner", proxyTab: "history" });
    rememberProjectNav("p1", { targetTab: "sitemap" });
    expect(projectNav("p1")).toEqual({ view: "scanner", proxyTab: "history", targetTab: "sitemap" });
    window.localStorage.clear();
    expect(projectNav("p1")).toEqual({});
    expect(getPreferences().theme).toBe("night");
  });
});

describe("shortcuts", () => {
  const key = (k: string, mods: Partial<KeyboardEvent> = {}, target: EventTarget | null = document.body) => ({
    key: k,
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    target,
    ...mods,
  });

  it("maps the documented keys", () => {
    expect(matchShortcut(key("k", { ctrlKey: true }))).toEqual({ id: "palette" });
    expect(matchShortcut(key("l", { ctrlKey: true }))).toEqual({ id: "aelo" });
    expect(matchShortcut(key("q", { ctrlKey: true }))).toEqual({ id: "quit" });
    expect(matchShortcut(key("Q", { ctrlKey: true, shiftKey: true }))).toBeNull();
    expect(matchShortcut(key("3", { ctrlKey: true }))).toEqual({ id: "tool", index: 2 });
    expect(matchShortcut(key(",", { ctrlKey: true }))).toEqual({ id: "settings" });
    expect(matchShortcut(key("/", { ctrlKey: true }))).toEqual({ id: "sheet" });
    expect(matchShortcut(key("F1"))).toEqual({ id: "sheet" });
    expect(matchShortcut(key("ArrowLeft", { altKey: true }))).toEqual({ id: "back" });
    expect(matchShortcut(key("a", { ctrlKey: true }))).toBeNull();
  });

  it("leaves typing alone except for the keys that work everywhere", () => {
    const input = document.createElement("input");
    expect(isTextField(input)).toBe(true);
    expect(matchShortcut(key("3", { ctrlKey: true }, input))).toBeNull();
    expect(matchShortcut(key(",", { ctrlKey: true }, input))).toBeNull();
    expect(matchShortcut(key("ArrowLeft", { altKey: true }, input))).toBeNull();
    expect(matchShortcut(key("k", { ctrlKey: true }, input))).toEqual({ id: "palette" });
    const box = document.createElement("input");
    box.type = "checkbox";
    expect(isTextField(box)).toBe(false);
  });
});

describe("MenuButton", () => {
  it("opens on the first item, moves with arrows and letters, runs with Enter and returns focus", () => {
    const picked: string[] = [];
    render(
      <MenuButton
        label="Send to"
        items={[
          { id: "a", label: "Intruder", onSelect: () => picked.push("a") },
          { id: "b", label: "Access", disabled: true, disabledReason: "No", onSelect: () => picked.push("b") },
          { id: "c", label: "Sequencer", onSelect: () => picked.push("c") },
        ]}
      />,
    );
    const button = screen.getByRole("button", { name: "Send to" });
    fireEvent.keyDown(button, { key: "ArrowDown" });
    const menu = screen.getByRole("menu", { name: "Send to" });
    expect(document.activeElement?.textContent).toContain("Intruder");
    fireEvent.keyDown(menu, { key: "ArrowDown" });
    // The disabled item is skipped.
    expect(document.activeElement?.textContent).toContain("Sequencer");
    fireEvent.keyDown(menu, { key: "i" });
    expect(document.activeElement?.textContent).toContain("Intruder");
    fireEvent.keyDown(menu, { key: "Enter" });
    expect(picked).toEqual(["a"]);
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(button);
  });

  it("closes on Escape without running anything", () => {
    const onSelect = vi.fn();
    render(<MenuButton label="Send to" items={[{ id: "a", label: "Intruder", onSelect }]} />);
    fireEvent.click(screen.getByRole("button", { name: "Send to" }));
    fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    expect(onSelect).not.toHaveBeenCalled();
  });
});

describe("row context menu", () => {
  type Row = { id: number; path: string };
  const rows: Row[] = [
    { id: 1, path: "/a" },
    { id: 2, path: "/b" },
  ];

  function Table(props: { ran: string[]; selected: string[] }) {
    return (
      <VirtualTable<Row>
        label="Captured exchanges"
        columns={[{ key: "path", header: "Path", render: (r) => r.path }]}
        rows={rows}
        rowId={(r) => String(r.id)}
        selectedId={props.selected.at(-1) ?? null}
        onSelect={(id) => props.selected.push(id)}
        rowMenu={(r) => [
          { id: "rep", label: "Send to Repeater", onSelect: () => props.ran.push(`rep:${r.id}`) },
          { id: "off", label: "Send to Nowhere", disabled: true, disabledReason: "No", onSelect: () => props.ran.push("off") },
          { id: "int", label: "Send to Intruder", onSelect: () => props.ran.push(`int:${r.id}`) },
        ]}
      />
    );
  }

  it("opens with Shift+F10 on the selected row, runs an item and returns focus to the table", () => {
    const ran: string[] = [];
    const selected: string[] = ["2"];
    render(<Table ran={ran} selected={selected} />);
    const table = screen.getByRole("region", { name: "Captured exchanges" });
    table.focus();
    fireEvent.keyDown(table, { key: "F10", shiftKey: true });
    const menu = screen.getByRole("menu", { name: /Actions for the selected row/ });
    expect(document.activeElement?.textContent).toBe("Send to Repeater");
    // Down skips the disabled item; the table behind does not move.
    fireEvent.keyDown(menu, { key: "ArrowDown" });
    expect(document.activeElement?.textContent).toBe("Send to Intruder");
    expect(selected).toEqual(["2"]);
    fireEvent.keyDown(menu, { key: "Enter" });
    expect(ran).toEqual(["int:2"]);
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(table);
  });

  it("opens from the Menu key and a right-click, and Escape closes without running anything", () => {
    const ran: string[] = [];
    const selected: string[] = [];
    render(<Table ran={ran} selected={selected} />);
    const table = screen.getByRole("region", { name: "Captured exchanges" });
    table.focus();
    // No selection yet: the Menu key selects the first row.
    fireEvent.keyDown(table, { key: "ContextMenu" });
    expect(selected).toEqual(["1"]);
    fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(table);

    const second = screen.getByText("/b").closest("tr") as HTMLElement;
    fireEvent.contextMenu(second, { clientX: 40, clientY: 50 });
    expect(selected.at(-1)).toBe("2");
    fireEvent.click(screen.getByRole("menuitem", { name: "Send to Repeater" }));
    expect(ran).toEqual(["rep:2"]);
  });
});

describe("keyboard audit", () => {
  it("reports unnamed and unreachable controls, positive tabindex and mouse-only targets", () => {
    const { container } = render(
      <div>
        <button type="button" aria-label="Fine" />
        <button type="button" />
        <span role="button" tabIndex={-1}>
          Stuck
        </span>
        <input aria-label="Order" tabIndex={2} />
        <div onClick={() => undefined}>Clickable box</div>
        <div role="tablist" aria-label="Tabs">
          <button type="button" role="tab" tabIndex={0}>
            One
          </button>
          <button type="button" role="tab" tabIndex={-1}>
            Two
          </button>
        </div>
      </div>,
    );
    expect(keyboardProblems(container)).toEqual([
      'no name: <button> ""',
      'not reachable by keyboard: <span role=button> "Stuck"',
      'positive tabindex: <input> "Order"',
      'mouse only: <div> "Clickable box"',
    ]);
  });
});

describe("toasts", () => {
  it("shows every hidden character of a copied host, and leaves a name's spelling", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    render(<ToastRegion />);
    const host = "می\u200cخواهم.example";
    await act(() => copyToClipboard(host));
    vi.unstubAllGlobals();
    // The clipboard gets the real one.
    expect(writeText).toHaveBeenCalledWith(host);
    expect(screen.getByText("Copied می\\u{200C}خواهم.example")).toBeTruthy();
    act(() => void notify("info", "Imported می\u200cخواهم\u202e."));
    expect(screen.getByText("Imported می\u200cخواهم\\u{202E}.")).toBeTruthy();
  });

  it("lets a success leave by itself and keeps an error until dismissed", () => {
    vi.useFakeTimers();
    render(<ToastRegion />);
    act(() => {
      notify("ok", "Sent to Organizer");
      notify("error", "Could not send to Intruder: denied");
    });
    expect(within(screen.getByLabelText("Notices")).getByText("Sent to Organizer")).toBeTruthy();
    expect(within(screen.getByLabelText("Errors")).getByText(/denied/)).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
    act(() => {
      vi.advanceTimersByTime(TOAST_TIMEOUT_MS + 10);
    });
    expect(screen.queryByText("Sent to Organizer")).toBeNull();
    expect(screen.getByText(/denied/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Dismiss notice" }));
    expect(screen.queryByText(/denied/)).toBeNull();
  });
});

describe("CommandPalette", () => {
  it("groups results, lists unavailable items with the reason, and skips them", () => {
    const onPick = vi.fn();
    render(
      <CommandPalette
        items={[
          { id: "view:scanner", label: "Scanner", icon: "scanner", section: "Tools", disabled: true, disabledReason: "Open a project first" },
          { id: "view:decoder", label: "Decoder", icon: "decoder", section: "Tools" },
          { id: "theme:day", label: "Theme: Day", icon: "theme", section: "Actions", keywords: "light" },
        ]}
        extra={(q) => (q.length >= 3 ? [{ id: `search:${q}`, label: `Search HTTP history for “${q}”`, icon: "search", section: "Search" }] : [])}
        onPick={onPick}
        onClose={() => undefined}
      />,
    );
    expect(screen.getByRole("group", { name: "Tools" })).toBeTruthy();
    expect(screen.getByText("Open a project first")).toBeTruthy();
    const input = screen.getByRole("combobox", { name: "Go to" });
    // The first selectable item is active, not the disabled one.
    expect(input.getAttribute("aria-activedescendant")).toBe("pal-view:decoder");
    fireEvent.change(input, { target: { value: "light" } });
    expect(screen.getByRole("option", { name: /Theme: Day/ })).toBeTruthy();
    fireEvent.change(input, { target: { value: "admin" } });
    expect(screen.getByRole("option", { name: /Search HTTP history for “admin”/ })).toBeTruthy();
    fireEvent.keyDown(input, { key: "Enter" });
    expect(onPick).toHaveBeenCalledWith("search:admin");
  });
});

describe("AeloResize", () => {
  it("changes and remembers the panel width from the keyboard, within its limits", () => {
    render(<AeloResize />);
    const edge = screen.getByRole("separator", { name: "Aelo panel width" });
    expect(keyboardProblems(document.body)).toEqual([]);
    const start = getPreferences().aeloWidth;
    fireEvent.keyDown(edge, { key: "ArrowLeft" });
    expect(getPreferences().aeloWidth).toBe(start + 16);
    fireEvent.keyDown(edge, { key: "ArrowRight" });
    fireEvent.keyDown(edge, { key: "ArrowRight" });
    expect(getPreferences().aeloWidth).toBe(start - 16);
    fireEvent.keyDown(edge, { key: "End" });
    expect(getPreferences().aeloWidth).toBe(AELO_WIDTH_MAX);
    fireEvent.keyDown(edge, { key: "ArrowLeft" });
    expect(getPreferences().aeloWidth).toBe(AELO_WIDTH_MAX);
    fireEvent.keyDown(edge, { key: "Home" });
    expect(getPreferences().aeloWidth).toBe(AELO_WIDTH_MIN);
    expect(document.documentElement.style.getPropertyValue("--aelo-panel-width")).toBe(
      `${AELO_WIDTH_MIN}px`,
    );
    // A reload reads the same width back from storage.
    reloadPreferences();
    expect(getPreferences().aeloWidth).toBe(AELO_WIDTH_MIN);
  });
});

describe("shell", () => {
  beforeEach(() => {
    vi.mocked(appInfo).mockResolvedValue({ name: "Aegis", version: "0.1.0" });
    vi.mocked(agentBridgeStatus).mockResolvedValue({ state: "listening", detail: null });
  });

  async function enter() {
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Continue without a project" }));
    await screen.findByText("0.1.0");
  }

  it("orders the tool bar by stage with one tab stop", async () => {
    await enter();
    const nav = screen.getByRole("navigation", { name: "Tools" });
    const labels = within(nav).getAllByRole("button").map((b) => b.textContent);
    expect(labels).toEqual([
      "Dashboard", "Target", "Proxy", "Crawl", "Repeater", "Intruder", "Access", "Session", "Sequencer",
      "Scanner", "Collaborator", "Logger", "Organizer", "Decoder", "Comparer", "Projects", "Agents", "Settings",
    ]);
    const stops = within(nav).getAllByRole("button").filter((b) => b.tabIndex === 0);
    expect(stops.map((b) => b.textContent)).toEqual(["Dashboard"]);
    const dashboard = within(nav).getByRole("button", { name: "Dashboard" });
    dashboard.focus();
    fireEvent.keyDown(dashboard, { key: "ArrowRight" });
    // Project tools are disabled, so the next stop is Decoder.
    expect(document.activeElement?.textContent).toBe("Decoder");
  });

  it("reaches tools, Settings and the previous tool from the keyboard", async () => {
    await enter();
    fireEvent.keyDown(window, { key: "1", ctrlKey: true });
    expect(screen.getByRole("button", { name: "Dashboard" }).getAttribute("aria-current")).toBe("page");
    // Ctrl+2 is Target, which needs a project: nothing happens.
    fireEvent.keyDown(window, { key: "2", ctrlKey: true });
    expect(screen.getByRole("button", { name: "Dashboard" }).getAttribute("aria-current")).toBe("page");
    fireEvent.keyDown(window, { key: ",", ctrlKey: true });
    expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "ArrowLeft", altKey: true });
    expect(screen.getByRole("button", { name: "Dashboard" }).getAttribute("aria-current")).toBe("page");
  });

  it("shows the shortcut sheet with Ctrl+/ and closes it with Escape", async () => {
    await enter();
    fireEvent.keyDown(window, { key: "/", ctrlKey: true });
    const sheet = screen.getByRole("dialog", { name: "Keyboard shortcuts" });
    expect(within(sheet).getByText("Open the command palette")).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
    fireEvent.keyDown(sheet, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).toBeNull();
  });

  it("switches theme, density and guidance from Settings, General", async () => {
    await enter();
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    fireEvent.click(screen.getByRole("radio", { name: /^Day/ }));
    expect(document.documentElement.dataset.theme).toBe("day");
    fireEvent.click(screen.getByRole("radio", { name: /^Comfortable/ }));
    expect(document.documentElement.dataset.density).toBe("comfortable");
    fireEvent.click(screen.getByRole("checkbox", { name: /Show hints/ }));
    expect(getPreferences().guidance).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
    expect(screen.queryByRole("group", { name: "Guidance" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "First engagement" })).toBeNull();
  });

  it("shows no setup checklist: the Dashboard without a project only points at Projects", async () => {
    await enter();
    expect(screen.queryByRole("heading", { name: "First engagement" })).toBeNull();
    expect(screen.queryByText(/of \d+ done/)).toBeNull();
    expect(screen.getByText(/No project is open/)).toBeTruthy();
  });

  it("offers themes and grouped tools in the palette", async () => {
    await enter();
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const input = screen.getByRole("combobox", { name: "Go to" });
    expect(screen.getByRole("group", { name: "Tools" })).toBeTruthy();
    expect(within(screen.getByRole("group", { name: "Tools" })).getByRole("option", { name: /Scanner.*Open a project first/ }).getAttribute("aria-disabled")).toBe("true");
    expect(keyboardProblems(document.body)).toEqual([]);
    fireEvent.change(input, { target: { value: "theme day" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(document.documentElement.dataset.theme).toBe("day");
    expect(screen.queryByRole("dialog", { name: "Go to" })).toBeNull();
  });
});
