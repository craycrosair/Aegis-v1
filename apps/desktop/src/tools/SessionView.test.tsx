// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { keyboardProblems } from "../test/keyboardAudit";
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
    steps: [
      {
        step: 1,
        exchange_id: 11,
        status: 200,
        error: null,
        extracted: [{ name: "csrf", value: "abc-secret" }],
      },
    ],
    cookies_updated: 1,
  })),
  sessionMacroCancel: vi.fn(async () => undefined),
  sessionRules: vi.fn(async () => []),
  sessionRuleSave: vi.fn(async (_id, r) => [{ ...r, id: r.id || 3 }]),
  sessionRuleDelete: vi.fn(async () => []),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("SessionView", () => {
  it("shows cookies that requests stored since it was opened (U-13)", async () => {
    const stored = { id: 4, domain: "app.test", host_only: true, path: "/", name: "sid", value: "v", secure: false, http_only: true, expires_at: null, updated_at: 1 };
    const view = render(<SessionView projectId="p1" />);
    fireEvent.click(await screen.findByRole("tab", { name: /Cookie/ }));
    expect(await screen.findByText("Cookie jar is empty")).toBeTruthy();
    view.rerender(<SessionView projectId="p1" visible={false} />);
    vi.mocked(api.sessionCookies).mockResolvedValueOnce([stored] as never);
    view.rerender(<SessionView projectId="p1" visible />);
    expect(await screen.findByText("sid")).toBeTruthy();
  });

  it("saves a session rule, validates refresh-before-send, and links tabpanel to tab", async () => {
    render(<SessionView projectId="p1" />);
    await screen.findByText("No session rules");

    const panel = screen.getByRole("tabpanel");
    expect(panel.id).toBe("panel-rules");
    expect(screen.getByRole("tab", { name: "Session rules" }).getAttribute("aria-controls")).toBe(
      "panel-rules",
    );

    // Refresh-before-send without a macro shows validation error without calling API.
    fireEvent.click(screen.getByLabelText("Run macro before send"));
    fireEvent.click(screen.getByRole("button", { name: "Save rule" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(api.sessionRuleSave).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Rule name"), { target: { value: "Keep alive" } });
    fireEvent.change(screen.getByLabelText(/Host pattern/), { target: { value: ".app.test" } });
    fireEvent.change(screen.getByLabelText("Refresh macro"), { target: { value: "7" } });
    fireEvent.click(screen.getByRole("button", { name: "Save rule" }));

    await waitFor(() => expect(api.sessionRuleSave).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Keep alive")).toBeTruthy();
  });

  it("reorders rules and macro steps", async () => {
    vi.mocked(api.sessionRules).mockResolvedValueOnce([
      {
        id: 1,
        enabled: true,
        name: "First rule",
        position: 0,
        host_pattern: "",
        apply_repeater: true,
        apply_scanner: false,
        apply_intruder: false,
        apply_crawler: false,
        use_cookie_jar: true,
        macro_id: null,
        refresh_before_send: false,
        validity: null,
      },
      {
        id: 2,
        enabled: true,
        name: "Second rule",
        position: 1,
        host_pattern: ".app.test",
        apply_repeater: true,
        apply_scanner: true,
        apply_intruder: false,
        apply_crawler: false,
        use_cookie_jar: true,
        macro_id: 7,
        refresh_before_send: false,
        validity: null,
      },
    ]);
    render(<SessionView projectId="p1" />);
    await screen.findByText("First rule");

    fireEvent.click(screen.getByRole("button", { name: "Move rule Second rule up" }));
    await waitFor(() => expect(api.sessionRuleSave).toHaveBeenCalledTimes(2));

    // Macro step ordering and HTTP/2 protocol selection.
    fireEvent.click(screen.getByRole("tab", { name: "Login macros" }));
    fireEvent.click(screen.getByRole("button", { name: "Add step" }));
    expect(screen.getByText("Step 2")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Move step 2 up" }));
    expect(screen.getByLabelText("Move step 1 up")).toHaveProperty("disabled", true);
  });

  it("runs a macro, masks extracted values by default, and supports cancel", async () => {
    render(<SessionView projectId="p1" />);
    await screen.findByText("No session rules");

    fireEvent.click(screen.getByRole("tab", { name: "Login macros" }));
    fireEvent.click(await screen.findByRole("button", { name: "Run macro" }));

    await waitFor(() => expect(api.sessionMacroRun).toHaveBeenCalledWith("p1", 7));
    expect(await screen.findByText(/1 cookies updated/)).toBeTruthy();
    expect(screen.getByText(/csrf=••••••••/)).toBeTruthy();
    expect(screen.queryByText(/abc-secret/)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Reveal extracted values" }));
    expect(screen.getByText(/csrf=abc-secret/)).toBeTruthy();
  });

  it("masks cookie values by default, supports filtering, and confirms jar clear with Escape", async () => {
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

    // Filter cookies.
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter cookies" }), {
      target: { value: "nomatch" },
    });
    expect(screen.getByText("No matching cookies")).toBeTruthy();
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter cookies" }), {
      target: { value: "" },
    });

    // Clear jar inline confirmation supports Escape.
    fireEvent.click(screen.getByRole("button", { name: "Clear jar" }));
    const cancelBtn = screen.getByRole("button", { name: "Cancel" });
    expect(document.activeElement).toBe(cancelBtn);
    fireEvent.keyDown(cancelBtn, { key: "Escape" });
    expect(screen.queryByRole("button", { name: "Confirm clear jar" })).toBeNull();
  });

  it("saves the rule being edited with Ctrl+Enter from any of its fields", async () => {
    render(<SessionView projectId="p1" />);
    await screen.findByText("No session rules");
    expect(keyboardProblems(document.body)).toEqual([]);
    const name = screen.getByLabelText("Rule name");
    fireEvent.change(name, { target: { value: "Keep alive" } });
    fireEvent.keyDown(name, { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(api.sessionRuleSave).toHaveBeenCalledTimes(1));
    expect(vi.mocked(api.sessionRuleSave).mock.calls[0]?.[1]).toMatchObject({ name: "Keep alive" });
    // Outside an editor, Ctrl+Enter does nothing.
    fireEvent.keyDown(screen.getByRole("tab", { name: "Session rules" }), { key: "Enter", ctrlKey: true });
    expect(api.sessionRuleSave).toHaveBeenCalledTimes(1);
  });

  it("adds an extractor with empty fields and explains the pattern without an example", async () => {
    render(<SessionView projectId="p1" />);
    await screen.findByText("No session rules");
    fireEvent.click(screen.getByRole("tab", { name: "Login macros" }));
    fireEvent.click(await screen.findByRole("button", { name: "Add extractor" }));
    expect((screen.getByLabelText("Step 1 extractor 1 name") as HTMLInputElement).value).toBe("");
    const pattern = screen.getByLabelText("Step 1 extractor 1 pattern") as HTMLInputElement;
    expect(pattern.value).toBe("");
    expect(pattern.placeholder).toBe("");
    expect(screen.getByText(/regular expression whose first group is the value/)).toBeTruthy();
    for (const field of screen.getAllByRole("textbox")) {
      const placeholder = (field as HTMLInputElement).placeholder;
      // Hints say what to type; none is a sample value.
      expect(placeholder === "" || /^Blank:|^Filter by/.test(placeholder)).toBe(true);
    }
  });
});
