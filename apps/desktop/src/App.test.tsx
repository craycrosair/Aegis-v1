// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { keyboardProblems } from "./test/keyboardAudit";
import App from "./App";
import { agentBridgeStatus, appInfo } from "./api";

vi.mock("./api", () => ({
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

/** Leaves the start screen for the dashboard, as with no project. */
async function enterWorkspace() {
  fireEvent.click(await screen.findByRole("button", { name: "Continue without a project" }));
}

const mockAppInfo = vi.mocked(appInfo);
const mockAgentBridgeStatus = vi.mocked(agentBridgeStatus);

describe("App", () => {
  beforeEach(() => {
    mockAppInfo.mockResolvedValue({ name: "Aegis", version: "0.1.0" });
    mockAgentBridgeStatus.mockResolvedValue({
      state: "listening",
      detail: null,
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.clearAllMocks();
  });

  it("shows the version returned by appInfo", async () => {
    render(<App />);
    await enterWorkspace();

    const overviewVersion = await screen.findByText("0.1.0");
    await screen.findByText("Listening");
    expect(overviewVersion.textContent).toBe("0.1.0");
    expect(screen.getByText("v0.1.0").textContent).toBe("v0.1.0");
  });

  it("shows the detail message when the agent bridge is disabled", async () => {
    mockAgentBridgeStatus.mockResolvedValue({
      state: "disabled",
      detail: "XDG_RUNTIME_DIR is not set",
    });

    render(<App />);
    await enterWorkspace();

    await screen.findByText("0.1.0");
    const detail = await screen.findByText("XDG_RUNTIME_DIR is not set");
    expect(detail.textContent).toBe("XDG_RUNTIME_DIR is not set");
    expect(screen.getByText("Disabled").textContent).toBe("Disabled");
    expect(screen.queryByText(/listening/i)).toBeNull();
  });

  it("shows an error and never shows Listening when invoke rejects", async () => {
    mockAgentBridgeStatus.mockRejectedValue(
      new Error("agent socket check failed"),
    );

    render(<App />);
    await enterWorkspace();

    await screen.findByText("0.1.0");
    const errorAlert = await screen.findByRole("alert");
    expect(errorAlert.textContent).toContain("agent socket check failed");
    expect(screen.queryByText(/listening/i)).toBeNull();
  });

  it("opens the Agents tab with the command to connect Claude Code", async () => {
    render(<App />);
    await enterWorkspace();
    await screen.findByText("0.1.0");

    const agentsTab = screen.getByRole("button", { name: "Agents" });
    fireEvent.click(agentsTab);

    expect(agentsTab.getAttribute("aria-current")).toBe("page");
    expect(await screen.findByText("aegis_status")).toBeTruthy();
    expect(
      screen.getByText("claude mcp add --scope user aegis -- /usr/bin/aegis-mcp").textContent,
    ).toBe("claude mcp add --scope user aegis -- /usr/bin/aegis-mcp");

    // Each snippet has its own Copy, which says whether it worked.
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    fireEvent.click(screen.getByRole("button", { name: "Copy the Claude Code command" }));
    expect(writeText).toHaveBeenCalledWith("claude mcp add --scope user aegis -- /usr/bin/aegis-mcp");
    expect(await screen.findByText("Copied the Claude Code command.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy the MCP server entry" })).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("leaves hidden tools off the bar, keeps them in Ctrl+K, and numbers Ctrl+1–9 by what is shown", async () => {
    window.localStorage.setItem(
      "aegis.ui.v1",
      JSON.stringify({ toolOrder: ["comparer", "decoder"], hiddenTools: ["target", "proxy", "crawl", "dashboard"] }),
    );
    try {
      render(<App />);
      await enterWorkspace();
      const bar = screen.getByRole("navigation", { name: "Tools" });
      const shown = Array.from(bar.querySelectorAll("[data-tool]")).map((b) => b.getAttribute("data-tool"));
      expect(shown).not.toContain("target");
      // Pinned: the stored list cannot hide the Dashboard.
      expect(shown[0]).toBe("dashboard");
      expect(shown.indexOf("comparer")).toBeLessThan(shown.indexOf("decoder"));
      // Ctrl+2 is now the second tool shown.
      expect(bar.querySelector(`[data-tool="${shown[1] ?? ""}"]`)?.getAttribute("aria-keyshortcuts")).toBe("Control+2");
      // Hidden, not gone: the palette still offers Target.
      fireEvent.keyDown(window, { key: "k", ctrlKey: true });
      fireEvent.change(screen.getByRole("combobox", { name: "Go to" }), { target: { value: "Target" } });
      expect(screen.getAllByRole("option").some((o) => o.textContent?.startsWith("Target"))).toBe(true);
    } finally {
      window.localStorage.clear();
    }
  });

  it("puts the tools in a rail that moves by arrow keys and folds to icons, remembered", async () => {
    try {
      render(<App />);
      await enterWorkspace();
      const rail = screen.getByRole("navigation", { name: "Tools" });
      expect(rail.getAttribute("aria-orientation")).toBe("vertical");
      const dashboard = rail.querySelector<HTMLButtonElement>('[data-tool="dashboard"]') as HTMLButtonElement;
      dashboard.focus();
      fireEvent.keyDown(dashboard, { key: "End" });
      expect(document.activeElement?.getAttribute("data-tool")).toBe("settings");
      fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowDown" });
      expect(document.activeElement?.getAttribute("data-tool")).toBe("dashboard");

      const shell = document.querySelector(".app-shell") as HTMLElement;
      expect(shell.getAttribute("data-rail")).toBe("labels");
      fireEvent.click(screen.getByRole("button", { name: "Icons only" }));
      expect(shell.getAttribute("data-rail")).toBe("icons");
      expect(JSON.parse(window.localStorage.getItem("aegis.ui.v1") ?? "{}").railCollapsed).toBe(true);
      // The names stay for screen readers and the tooltip.
      expect(dashboard.textContent).toContain("Dashboard");
      fireEvent.click(screen.getByRole("button", { name: "Show tool names" }));
      expect(shell.getAttribute("data-rail")).toBe("labels");
      // Tools are workspaces; the reading screens are pages.
      expect(document.querySelector("main")?.getAttribute("data-layout")).toBe("page");
      fireEvent.click(rail.querySelector('[data-tool="decoder"]') as HTMLElement);
      expect(document.querySelector("main")?.getAttribute("data-layout")).toBe("workspace");
    } finally {
      window.localStorage.clear();
    }
  });

  it("starts on the start screen with no tool tabs", async () => {
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Start your first engagement" })).toBeTruthy();
    expect(screen.queryByRole("navigation", { name: "Tools" })).toBeNull();
  });

  it("keeps Aelo closed until the Aelo button or Ctrl+L opens it", async () => {
    render(<App />);
    await enterWorkspace();
    await screen.findByText("0.1.0");
    const toggle = screen.getByRole("button", { name: "Aelo (Ctrl+L)" });
    expect(toggle.getAttribute("aria-pressed")).toBe("false");
    expect(screen.queryByRole("complementary", { name: /Aelo/ })).toBeNull();

    fireEvent.keyDown(window, { key: "l", ctrlKey: true });
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
    expect(await screen.findByRole("complementary", { name: /Aelo/ })).toBeTruthy();

    fireEvent.keyDown(window, { key: "l", ctrlKey: true });
    expect(screen.queryByRole("complementary", { name: /Aelo/ })).toBeNull();

    fireEvent.click(toggle);
    const panel = await screen.findByRole("complementary", { name: /Aelo/ });

    // Closed from inside, focus lands on the work area, not on nothing.
    const inside = within(panel).getAllByRole("button")[0] as HTMLElement;
    inside.focus();
    expect(document.activeElement).toBe(inside);
    fireEvent.keyDown(inside, { key: "l", ctrlKey: true });
    expect(screen.queryByRole("complementary", { name: /Aelo/ })).toBeNull();
    expect(document.activeElement?.classList.contains("main-pane")).toBe(true);
  });

  it("keeps Decoder work while another tool is open", async () => {
    render(<App />);
    await enterWorkspace();
    fireEvent.click(screen.getByRole("button", { name: "Decoder" }));
    const input = screen.getByRole("textbox", { name: "Text of pane 1" });
    fireEvent.change(input, { target: { value: "a%20b" } });
    fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
    fireEvent.click(screen.getByRole("button", { name: "Decoder" }));
    expect((screen.getByRole("textbox", { name: "Text of pane 1" }) as HTMLTextAreaElement).value).toBe("a%20b");
  });

  it("polls bridge status every 5 seconds and clears the timer on unmount", async () => {
    const setIntervalSpy = vi.spyOn(window, "setInterval");
    const clearIntervalSpy = vi.spyOn(window, "clearInterval");

    const { unmount } = render(<App />);
    await enterWorkspace();
    await screen.findByText("0.1.0");
    await screen.findByText("Listening");

    // testing-library uses timers too, so find ours by its period.
    const call = setIntervalSpy.mock.calls.findIndex(([, ms]) => ms === 5000);
    expect(call).toBeGreaterThanOrEqual(0);
    const timerId: unknown = setIntervalSpy.mock.results[call]?.value;
    expect(clearIntervalSpy).not.toHaveBeenCalledWith(timerId);
    unmount();
    expect(clearIntervalSpy).toHaveBeenCalledWith(timerId);
  });
});
