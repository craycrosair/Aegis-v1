import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { agentBridgeStatus, appInfo } from "../api";
import {
  COMMAND_TIMEOUT_MS,
  FADE_MS,
  INTRO_MS,
  PAINT_FALLBACK_MS,
  REDUCED_INTRO_MS,
  Startup,
} from "./Startup";

vi.mock("../api", () => ({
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

/** Render and let the first frames pass, so the intro clock is running. */
async function renderPlaying() {
  render(<Startup />);
  await act(() => vi.advanceTimersByTimeAsync(50));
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

  it("waits for INTRO_MS before opening the workspace and removes the splash after FADE_MS", async () => {
    await renderPlaying();

    await act(() => vi.advanceTimersByTimeAsync(INTRO_MS - 1));
    expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();
    expect(screen.getByRole("heading", { name: "Aegis" })).toBeTruthy();

    await act(() => vi.advanceTimersByTimeAsync(1));
    expect(screen.getByRole("button", { name: "Overview" })).toBeTruthy();
    expect(
      screen.getByRole("heading", { name: "Aegis", hidden: true }),
    ).toBeTruthy();

    await act(() => vi.advanceTimersByTimeAsync(FADE_MS));
    expect(
      screen.queryByRole("heading", { name: "Aegis", hidden: true }),
    ).toBeNull();
  });

  it("calls appInfo and agentBridgeStatus once up to hand-over and reuses prefetched AppInfo", async () => {
    await renderPlaying();

    await act(() => vi.advanceTimersByTimeAsync(INTRO_MS));
    expect(mockAppInfo).toHaveBeenCalledTimes(1);
    expect(mockAgentBridgeStatus).toHaveBeenCalledTimes(1);
    expect(screen.getByText("0.1.0").textContent).toBe("0.1.0");
    expect(screen.getByText("v0.1.0").textContent).toBe("v0.1.0");

    await act(() => vi.advanceTimersByTimeAsync(FADE_MS));
    expect(mockAppInfo).toHaveBeenCalledTimes(1);
  });

  it("keeps the loading line and no workspace while appInfo is unresolved", async () => {
    mockAppInfo.mockImplementation(() => new Promise(() => {}));

    await renderPlaying();

    await act(() => vi.advanceTimersByTimeAsync(0));
    expect(screen.getByRole("progressbar")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();

    await act(() => vi.advanceTimersByTimeAsync(COMMAND_TIMEOUT_MS - 51));
    expect(screen.getByRole("progressbar")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();
  });

  it("shows an alert with Retry when appInfo rejects and opens after Retry succeeds", async () => {
    mockAppInfo.mockRejectedValue(new Error("IPC channel unavailable"));

    await renderPlaying();

    await act(() => vi.advanceTimersByTimeAsync(INTRO_MS));
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toContain("IPC channel unavailable");
    const retryButton = screen.getByRole("button", { name: "Retry" });
    expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();

    mockAppInfo.mockResolvedValue({ name: "Aegis", version: "0.1.0" });
    fireEvent.click(retryButton);
    await act(() => vi.advanceTimersByTimeAsync(0));

    expect(screen.getByRole("button", { name: "Overview" })).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("times out after COMMAND_TIMEOUT_MS when appInfo never settles", async () => {
    mockAppInfo.mockImplementation(() => new Promise(() => {}));

    await renderPlaying();

    await act(() => vi.advanceTimersByTimeAsync(COMMAND_TIMEOUT_MS - 51));
    expect(screen.queryByRole("alert")).toBeNull();

    await act(() => vi.advanceTimersByTimeAsync(1));
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toContain("No answer from the Rust backend");
    expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();
  });

  it("still opens the workspace when the agent channel is disabled", async () => {
    mockAgentBridgeStatus.mockResolvedValue({
      state: "disabled",
      detail: "XDG_RUNTIME_DIR is not set",
    });

    await renderPlaying();

    await act(() => vi.advanceTimersByTimeAsync(0));
    expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();

    await act(() => vi.advanceTimersByTimeAsync(INTRO_MS));
    expect(screen.getByRole("button", { name: "Overview" })).toBeTruthy();
  });

  it("still opens the workspace when agentBridgeStatus rejects", async () => {
    mockAgentBridgeStatus.mockRejectedValue(
      new Error("agent socket check failed"),
    );

    await renderPlaying();

    await act(() => vi.advanceTimersByTimeAsync(0));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();

    await act(() => vi.advanceTimersByTimeAsync(INTRO_MS));
    expect(screen.getByRole("button", { name: "Overview" })).toBeTruthy();
  });

  it("opens the workspace after REDUCED_INTRO_MS when reduced motion is preferred", async () => {
    const originalMatchMedia = Object.getOwnPropertyDescriptor(
      window,
      "matchMedia",
    );
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      writable: true,
      value: vi.fn((query: string) => ({
        matches: query === "(prefers-reduced-motion: reduce)",
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    });

    try {
      await renderPlaying();

      await act(() => vi.advanceTimersByTimeAsync(REDUCED_INTRO_MS - 1));
      expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();

      await act(() => vi.advanceTimersByTimeAsync(1));
      expect(screen.getByRole("button", { name: "Overview" })).toBeTruthy();
    } finally {
      if (originalMatchMedia) {
        Object.defineProperty(window, "matchMedia", originalMatchMedia);
      } else {
        Reflect.deleteProperty(window, "matchMedia");
      }
    }
  });

  it("does not start the intro clock before a frame has been painted", async () => {
    vi.spyOn(window, "requestAnimationFrame").mockReturnValue(0);

    render(<Startup />);

    await act(() => vi.advanceTimersByTimeAsync(PAINT_FALLBACK_MS - 1));
    expect(document.querySelector(".startup-playing")).toBeNull();
    expect(screen.queryByRole("button", { name: "Overview" })).toBeNull();

    await act(() => vi.advanceTimersByTimeAsync(1));
    expect(document.querySelector(".startup-playing")).not.toBeNull();
    await act(() => vi.advanceTimersByTimeAsync(INTRO_MS));
    expect(screen.getByRole("button", { name: "Overview" })).toBeTruthy();
  });
});
