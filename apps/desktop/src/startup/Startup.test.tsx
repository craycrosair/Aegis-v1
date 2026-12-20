// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { agentBridgeStatus, appInfo } from "../api";
import { COMMAND_TIMEOUT_MS, Startup } from "./Startup";

vi.mock("../api", () => ({
  DEFAULT_PROXY_PORT: 8080,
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
}));

const mockAppInfo = vi.mocked(appInfo);
const mockAgentBridgeStatus = vi.mocked(agentBridgeStatus);

async function renderStartup() {
  render(<Startup />);
  await act(() => vi.advanceTimersByTimeAsync(0));
}

describe("Startup", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    mockAppInfo.mockResolvedValue({ name: "Aegis", version: "0.1.0" });
    mockAgentBridgeStatus.mockResolvedValue({
      state: "listening",
      detail: null,
    });
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.clearAllMocks();
  });

  it("opens the workspace as soon as both startup commands have answered", async () => {
    await renderStartup();
    expect(screen.getByRole("button", { name: "Continue without a project" })).toBeTruthy();
    expect(mockAppInfo).toHaveBeenCalledTimes(1);
    expect(mockAgentBridgeStatus).toHaveBeenCalledTimes(1);
    expect(screen.getByText("v0.1.0").textContent).toBe("v0.1.0");
  });

  it("keeps the loading line and no workspace while appInfo is unresolved", async () => {
    mockAppInfo.mockImplementation(() => new Promise(() => {}));
    await renderStartup();
    expect(screen.getByRole("progressbar")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Aegis" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Continue without a project" })).toBeNull();
  });

  it("shows an alert with Retry when appInfo rejects and opens after Retry succeeds", async () => {
    mockAppInfo.mockRejectedValue(new Error("IPC channel unavailable"));
    await renderStartup();
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toContain("IPC channel unavailable");
    expect(screen.queryByRole("button", { name: "Continue without a project" })).toBeNull();

    mockAppInfo.mockResolvedValue({ name: "Aegis", version: "0.1.0" });
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await act(() => vi.advanceTimersByTimeAsync(0));
    expect(screen.getByRole("button", { name: "Continue without a project" })).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("times out after COMMAND_TIMEOUT_MS when appInfo never settles", async () => {
    mockAppInfo.mockImplementation(() => new Promise(() => {}));
    await renderStartup();
    await act(() => vi.advanceTimersByTimeAsync(COMMAND_TIMEOUT_MS - 1));
    expect(screen.queryByRole("alert")).toBeNull();
    await act(() => vi.advanceTimersByTimeAsync(1));
    expect(screen.getByRole("alert").textContent).toContain("No answer from the Rust backend");
    expect(screen.queryByRole("button", { name: "Continue without a project" })).toBeNull();
  });

  it("still opens the workspace when the agent channel is disabled", async () => {
    mockAgentBridgeStatus.mockResolvedValue({ state: "disabled", detail: "XDG_RUNTIME_DIR is not set" });
    await renderStartup();
    expect(screen.getByRole("button", { name: "Continue without a project" })).toBeTruthy();
  });

  it("still opens the workspace when agentBridgeStatus rejects", async () => {
    mockAgentBridgeStatus.mockRejectedValue(new Error("agent socket check failed"));
    await renderStartup();
    expect(screen.queryByText("Aegis could not start")).toBeNull();
    expect(screen.getByRole("button", { name: "Continue without a project" })).toBeTruthy();
  });
});
