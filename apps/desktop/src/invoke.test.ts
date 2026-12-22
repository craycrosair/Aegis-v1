// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { invoke as call } from "@tauri-apps/api/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { invoke } from "./invoke";
import commandsSource from "../src-tauri/src/commands.rs?raw";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

const SECRET = "https://target.test/?token=t-77";

/** Fails the first call with `err`; the report that follows is taken. */
function failWith(err: unknown) {
  vi.mocked(call).mockReset();
  vi.mocked(call).mockRejectedValueOnce(err).mockResolvedValue(undefined);
}

const reports = () => vi.mocked(call).mock.calls.filter(([name]) => name === "page_error");

describe("calling the engine", () => {
  beforeEach(() => {
    vi.mocked(call).mockReset();
  });

  it("reports a command that never started by its name and a kind, never by the error's text", async () => {
    const cases: Array<[unknown, string]> = [
      // The owner's F4, with something private where Tauri quotes the value.
      [`invalid args \`exchangeId\` for command \`repeater_follow\`: invalid type: string "${SECRET}", expected i64`, "bad_arguments"],
      ["repeater_follow not allowed. Command not found", "not_allowed"],
      ["Command repeater_follow not found", "unknown_command"],
      [`something else about ${SECRET}`, "other"],
      [new TypeError(`cannot send ${SECRET}`), "other"],
    ];
    for (const [err, kind] of cases) {
      failWith(err);
      await expect(invoke("repeater_follow", { id: "Client B", exchange_id: 1 })).rejects.toBe(err);
      expect(reports()).toEqual([["page_error", { command: "repeater_follow", kind }]]);
      expect(JSON.stringify(reports())).not.toMatch(/target\.test|t-77|Client B/);
    }
  });

  it("leaves to the engine what the engine already logs", async () => {
    failWith({ code: "network", message: `no answer from ${SECRET}` });
    await expect(invoke("repeater_send", {})).rejects.toMatchObject({ code: "network" });
    expect(reports()).toEqual([]);
  });

  it("passes answers through, and a report that fails changes nothing", async () => {
    vi.mocked(call).mockResolvedValueOnce(7);
    await expect(invoke("project_list")).resolves.toBe(7);
    expect(call).toHaveBeenCalledTimes(1);
    vi.mocked(call).mockReset();
    vi.mocked(call).mockRejectedValue("invalid args");
    await expect(invoke("project_list")).rejects.toBe("invalid args");
    expect(reports()).toHaveLength(1);
  });

  it("sends the kinds the engine reads", () => {
    const listed = /const PAGE_ERROR_KINDS: [^=]*= \[([^\]]*)\]/.exec(commandsSource)?.[1] ?? "";
    const kinds = [...listed.matchAll(/"(\w+)"/g)].map(([, k]) => k);
    expect(kinds).toEqual(["bad_arguments", "not_allowed", "unknown_command", "other"]);
  });
});
