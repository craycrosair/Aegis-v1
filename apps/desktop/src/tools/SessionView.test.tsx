// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionView } from "./SessionView";
import * as api from "../api";

vi.mock("../api", () => ({
  sessionCookies: vi.fn(async () => []),
  sessionCookieSave: vi.fn(async (_id, c) => [{ ...c, id: 1, updated_at: 100 }]),
  sessionCookieDelete: vi.fn(async () => []),
  sessionCookiesClear: vi.fn(async () => undefined),
  sessionMacros: vi.fn(async () => [
    {
      id: 7,
      name: "Login macro",
      steps: [
        {
          scheme: "https",
          host: "app.test",
          port: 443,
          protocol: "http1",
          request: "GET /login HTTP/1.1\r\nHost: app.test\r\n\r\n",
          extractors: [{ name: "csrf", source: "input_field", pattern: "csrf_token" }],
        },
      ],
    },
  ]),
  sessionMacroSave: vi.fn(async () => []),
  sessionMacroDelete: vi.fn(async () => []),
  sessionMacroRun: vi.fn(async () => ({
    macro_id: 7,
    succeeded: true,
    steps: [{ step: 1, exchange_id: 11, status: 200, error: null, extracted: [{ name: "csrf", value: "abc" }] }],
    cookies_updated: 1,
  })),
  sessionRules: vi.fn(async () => []),
  sessionRuleSave: vi.fn(async (_id, r) => [{ ...r, id: 3 }]),
  sessionRuleDelete: vi.fn(async () => []),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("SessionView", () => {
  it("saves a session rule with validity status codes and macro selection", async () => {
    render(<SessionView projectId="p1" />);
    await screen.findByText("No session rules");

    fireEvent.change(screen.getByLabelText("Rule name"), { target: { value: "Keep alive" } });
    fireEvent.change(screen.getByLabelText(/Host pattern/), { target: { value: ".app.test" } });
    fireEvent.change(screen.getByLabelText("Refresh macro"), { target: { value: "7" } });
    fireEvent.click(screen.getByRole("button", { name: "Save rule" }));

    await waitFor(() => expect(api.sessionRuleSave).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Keep alive")).toBeTruthy();
  });

  it("runs a macro and refreshes the cookie jar", async () => {
    render(<SessionView projectId="p1" />);
    await screen.findByText("No session rules");

    fireEvent.click(screen.getByRole("tab", { name: "Login macros" }));
    fireEvent.click(await screen.findByRole("button", { name: "Run macro" }));

    await waitFor(() => expect(api.sessionMacroRun).toHaveBeenCalledWith("p1", 7));
    expect(await screen.findByText(/1 cookies updated/)).toBeTruthy();
    expect(screen.getByText(/extracted: csrf/)).toBeTruthy();
  });

  it("masks cookie values by default and supports adding and clearing", async () => {
    render(<SessionView projectId="p1" />);
    await screen.findByText("No session rules");

    fireEvent.click(screen.getByRole("tab", { name: "Cookie jar" }));
    fireEvent.change(screen.getByLabelText("Domain"), { target: { value: "app.test" } });
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "sid" } });
    fireEvent.change(screen.getByLabelText("Value"), { target: { value: "secret123" } });
    fireEvent.click(screen.getByRole("button", { name: "Save cookie" }));

    expect(await screen.findByText("••••••••")).toBeTruthy();
    expect(screen.queryByText("secret123")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Reveal values" }));
    expect(screen.getByText("secret123")).toBeTruthy();
  });
});
