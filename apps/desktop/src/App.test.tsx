// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { agentBridgeStatus, appInfo } from "./api";

vi.mock("./api", () => ({
  proxyStatus: vi.fn(() => Promise.resolve({ running: false, address: null, problem: null, intercept_requests: false, intercept_responses: false, held: 0, ca_needed: false })),
  proxyStop: vi.fn(() => Promise.resolve({ running: false, address: null, problem: null, intercept_requests: false, intercept_responses: false, held: 0, ca_needed: false })),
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
}));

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

    await screen.findByText("0.1.0");
    const errorAlert = await screen.findByRole("alert");
    expect(errorAlert.textContent).toContain("agent socket check failed");
    expect(screen.queryByText(/listening/i)).toBeNull();
  });

  it("switches to the Claude Code view and shows aegis_status", async () => {
    render(<App />);
    await screen.findByText("0.1.0");
    await screen.findByText("Listening");

    const claudeButton = screen.getByRole("button", { name: "Claude Code" });
    fireEvent.click(claudeButton);

    expect(claudeButton.getAttribute("aria-current")).toBe("page");
    expect(screen.getByText("aegis_status").textContent).toBe("aegis_status");
    expect(
      screen.getByText("claude mcp add --scope user aegis -- /usr/bin/aegis-mcp")
        .textContent,
    ).toBe("claude mcp add --scope user aegis -- /usr/bin/aegis-mcp");
  });

  it("polls bridge status every 5 seconds and clears the timer on unmount", async () => {
    const setIntervalSpy = vi.spyOn(window, "setInterval");
    const clearIntervalSpy = vi.spyOn(window, "clearInterval");

    const { unmount } = render(<App />);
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
