// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { oobPoll, oobSettings } from "../api";
import type { OobPollReport } from "../bindings/OobPollReport";
import type { OobSettingsView } from "../bindings/OobSettingsView";
import type { ProjectId } from "../bindings/ProjectId";
import {
  POLL_MAX_MS,
  POLL_MS,
  type PollerState,
  pollerStatus,
  retryDelay,
  useCollaboratorPoller,
} from "./collaboratorPoller";

vi.mock("../api", () => ({
  oobPoll: vi.fn(),
  oobSettings: vi.fn(),
}));

const ON: OobSettingsView = {
  enabled: true,
  poll_url: "http://127.0.0.1:8899",
  payload_domain: "cb.example.org",
  secret_set: true,
  secret_problem: null,
};
const OFF: OobSettingsView = { ...ON, enabled: false };
const EMPTY: OobPollReport = { added: [], ignored: 0, warnings: [] };

function callbackReport(id: number): OobPollReport {
  return {
    added: [
      { id, protocol: "dns", at: 0, source: "198.51.100.7", token: "abc", detail: "abc.cb.example.org", payload: null },
    ],
    ignored: 0,
    warnings: [],
  };
}

/** Lets timers due now run and the promises they start settle. */
async function flush(ms = 0) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.mocked(oobSettings).mockResolvedValue(ON);
  vi.mocked(oobPoll).mockResolvedValue(EMPTY);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.resetAllMocks();
});

describe("retryDelay", () => {
  it("doubles from 10 seconds after each failure, up to five minutes", () => {
    expect(retryDelay(0)).toBe(POLL_MS);
    expect(retryDelay(1)).toBe(20_000);
    expect(retryDelay(2)).toBe(40_000);
    expect(retryDelay(5)).toBe(POLL_MAX_MS);
    expect(retryDelay(400)).toBe(POLL_MAX_MS);
  });
});

describe("useCollaboratorPoller", () => {
  it("polls when the project opens and every 10 seconds, whichever tool is shown", async () => {
    const { result } = renderHook(() => useCollaboratorPoller("p1"));
    await flush();
    expect(oobPoll).toHaveBeenCalledTimes(1);
    expect(oobPoll).toHaveBeenCalledWith("p1");
    expect(result.current.state.on).toBe(true);
    expect(result.current.state.lastGood).not.toBeNull();
    await flush(POLL_MS);
    expect(oobPoll).toHaveBeenCalledTimes(2);
    await flush(POLL_MS);
    expect(oobPoll).toHaveBeenCalledTimes(3);
  });

  it("never polls with no project open or with the client off", async () => {
    renderHook(() => useCollaboratorPoller(null));
    await flush(POLL_MS * 3);
    expect(oobSettings).not.toHaveBeenCalled();
    expect(oobPoll).not.toHaveBeenCalled();

    vi.mocked(oobSettings).mockResolvedValue(OFF);
    const { result } = renderHook(() => useCollaboratorPoller("p1"));
    await flush(POLL_MS * 3);
    expect(oobSettings).toHaveBeenCalled();
    expect(oobPoll).not.toHaveBeenCalled();
    expect(result.current.state.on).toBe(false);
  });

  it("stops when the project closes, and drops an answer that arrives after", async () => {
    let answer: (r: OobPollReport) => void = () => {};
    vi.mocked(oobPoll).mockReturnValue(new Promise((resolve) => (answer = resolve)));
    const { result, rerender } = renderHook(({ id }: { id: ProjectId | null }) => useCollaboratorPoller(id), {
      initialProps: { id: "p1" as ProjectId | null },
    });
    await flush();
    expect(result.current.state.polling).toBe(true);
    rerender({ id: null });
    await act(async () => {
      answer(callbackReport(1));
      await vi.advanceTimersByTimeAsync(POLL_MS * 5);
    });
    expect(oobPoll).toHaveBeenCalledTimes(1);
    expect(result.current.state.seq).toBe(0);
    expect(result.current.state.projectId).toBeNull();
  });

  it("starts over when the settings are edited, dropping what was waiting, and stops when turned off", async () => {
    let answer: (r: OobPollReport) => void = () => {};
    vi.mocked(oobPoll).mockReturnValueOnce(new Promise((resolve) => (answer = resolve)));
    const { result } = renderHook(() => useCollaboratorPoller("p1"));
    await flush();
    expect(oobPoll).toHaveBeenCalledTimes(1);

    // Edited while the first poll waits: its answer is dropped, and a poll
    // under the new settings follows at once.
    act(() => result.current.settingsChanged());
    await flush();
    expect(oobPoll).toHaveBeenCalledTimes(1);
    await act(async () => {
      answer(callbackReport(1));
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(oobPoll).toHaveBeenCalledTimes(2);
    expect(result.current.state.report?.added).toEqual([]);

    // Turned off: nothing more is asked.
    vi.mocked(oobSettings).mockResolvedValue(OFF);
    act(() => result.current.settingsChanged());
    await flush(POLL_MS * 4);
    expect(oobPoll).toHaveBeenCalledTimes(2);
    expect(result.current.state.on).toBe(false);
  });

  it("waits longer after each failure and goes back to 10 seconds once a poll works", async () => {
    vi.mocked(oobPoll)
      .mockRejectedValueOnce({ code: "unavailable", message: "connection refused" })
      .mockRejectedValueOnce({ code: "unavailable", message: "connection refused" })
      .mockResolvedValue(EMPTY);
    const { result } = renderHook(() => useCollaboratorPoller("p1"));
    await flush();
    expect(oobPoll).toHaveBeenCalledTimes(1);
    expect(result.current.state.problem).toContain("connection refused");
    expect(result.current.state.retryAt).not.toBeNull();
    await flush(19_999);
    expect(oobPoll).toHaveBeenCalledTimes(1);
    await flush(1);
    expect(oobPoll).toHaveBeenCalledTimes(2);
    await flush(39_999);
    expect(oobPoll).toHaveBeenCalledTimes(2);
    await flush(1);
    expect(oobPoll).toHaveBeenCalledTimes(3);
    expect(result.current.state.problem).toBeNull();
    await flush(POLL_MS);
    expect(oobPoll).toHaveBeenCalledTimes(4);
  });

  it("never starts a poll while another waits for its answer", async () => {
    vi.mocked(oobPoll).mockReturnValue(new Promise(() => {}));
    const { result } = renderHook(() => useCollaboratorPoller("p1"));
    await flush();
    act(() => result.current.pollNow());
    await flush(POLL_MS * 4);
    expect(oobPoll).toHaveBeenCalledTimes(1);
    expect(result.current.state.polling).toBe(true);
  });

  it("counts the polls that brought callbacks, which can raise Scanner findings", async () => {
    vi.mocked(oobPoll).mockResolvedValueOnce(EMPTY).mockResolvedValueOnce(callbackReport(7));
    const { result } = renderHook(() => useCollaboratorPoller("p1"));
    await flush();
    expect(result.current.state.findingsSeq).toBe(0);
    await flush(POLL_MS);
    expect(result.current.state.findingsSeq).toBe(1);
    expect(result.current.state.seq).toBe(2);
  });
});

describe("pollerStatus", () => {
  const base: PollerState = {
    projectId: "p1",
    on: true,
    settingsProblem: null,
    polling: false,
    lastGood: null,
    problem: null,
    retryAt: null,
    seq: 0,
    report: null,
    findingsSeq: 0,
  };
  const at = new Date(2026, 11, 21, 13, 5, 9).getTime();

  it("says nothing when the client is off and names the last poll when on", () => {
    expect(pollerStatus({ ...base, on: false })).toBeNull();
    expect(pollerStatus({ ...base, polling: true })).toBe("Collaborator: polling…");
    expect(pollerStatus({ ...base, lastGood: { at, added: 0, ignored: 0 } })).toBe(
      "Collaborator: polled at 13:05:09",
    );
    expect(
      pollerStatus({
        ...base,
        lastGood: { at, added: 0, ignored: 0 },
        problem: "connection refused",
        retryAt: at + 20_000,
      }),
    ).toBe("Collaborator: poll failed, next try at 13:05:29; last good poll at 13:05:09");
    expect(pollerStatus({ ...base, on: null, settingsProblem: "locked" })).toBe(
      "Collaborator: settings not read",
    );
  });
});
