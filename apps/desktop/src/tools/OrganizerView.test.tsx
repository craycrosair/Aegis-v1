// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { organizerEdit, organizerItems, organizerRemove } from "../api";
import type { OrganizerItem } from "../bindings/OrganizerItem";
import { keyboardProblems } from "../test/keyboardAudit";
import { ToastRegion, clearToasts } from "../ui/toast";
import { OrganizerView } from "./OrganizerView";

vi.mock("../api", () => ({
  organizerItems: vi.fn(),
  organizerEdit: vi.fn(),
  organizerRemove: vi.fn(),
}));

function item(over: Partial<OrganizerItem>): OrganizerItem {
  return {
    id: 1,
    exchange_id: 10,
    scheme: "https",
    method: "GET",
    host: "lab.test",
    port: 443,
    path: "/account",
    status: 200,
    title: "Account page",
    note: "",
    state: "open",
    created_at: 0,
    ...over,
  };
}

afterEach(() => {
  cleanup();
  clearToasts();
  vi.clearAllMocks();
});

describe("OrganizerView", () => {
  it("says how to fill an empty worklist", async () => {
    vi.mocked(organizerItems).mockResolvedValue([]);
    render(<OrganizerView projectId="p1" />);
    expect(await screen.findByRole("heading", { name: "Nothing set aside yet" })).toBeTruthy();
    expect(screen.getByText(/Shift\+F10/)).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("shows what was sent to it while another tool was open (U-5)", async () => {
    vi.mocked(organizerItems).mockResolvedValue([]);
    const view = render(<OrganizerView projectId="p1" visible={false} />);
    vi.mocked(organizerItems).mockResolvedValue([item({ title: "Sent from Logger" })]);
    view.rerender(<OrganizerView projectId="p1" visible />);
    expect(await screen.findByText("Sent from Logger")).toBeTruthy();
    expect(screen.getByText("GET https://lab.test/account")).toBeTruthy();
    vi.mocked(organizerItems).mockResolvedValue([item({ title: "Sent from Logger" }), item({ id: 2, title: "And another", port: 8443 })]);
    view.rerender(<OrganizerView projectId="p1" visible={false} />);
    view.rerender(<OrganizerView projectId="p1" visible />);
    expect(await screen.findByText("And another")).toBeTruthy();
    expect(screen.getByText("GET https://lab.test:8443/account")).toBeTruthy();
  });

  it("picks, moves and notes an entry by keyboard", async () => {
    const first = item({ id: 1, title: "Account page" });
    const second = item({ id: 2, title: "Reset form", path: "/reset", method: "POST" });
    vi.mocked(organizerItems).mockResolvedValue([first, second]);
    vi.mocked(organizerEdit).mockImplementation((_p, id, change) =>
      Promise.resolve({ ...(id === 1 ? first : second), ...change } as OrganizerItem),
    );
    render(
      <>
        <OrganizerView projectId="p1" />
        <ToastRegion />
      </>,
    );
    const list = await screen.findByRole("region", { name: "Worklist" });
    expect(screen.getByText("2 to do · 0 in progress · 0 done")).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);

    // Arrows pick an entry; its detail opens beside the list.
    fireEvent.keyDown(list, { key: "End" });
    const detail = screen.getByRole("region", { name: "Selected entry" });
    expect(within(detail).getByRole("heading", { name: "Reset form" })).toBeTruthy();
    expect(within(detail).getByText("POST https://lab.test/reset · 200")).toBeTruthy();

    // The state is a group of three; the current one is pressed.
    const states = within(detail).getByRole("group", { name: "State" });
    expect(within(states).getByRole("button", { name: "To do" }).getAttribute("aria-pressed")).toBe("true");
    vi.mocked(organizerItems).mockResolvedValue([first, { ...second, state: "in_progress" }]);
    fireEvent.click(within(states).getByRole("button", { name: "In progress" }));
    await waitFor(() => expect(organizerEdit).toHaveBeenCalledWith("p1", 2, { state: "in_progress" }));
    await waitFor(() =>
      expect(within(states).getByRole("button", { name: "In progress" }).getAttribute("aria-pressed")).toBe("true"),
    );
    expect(screen.getByText("1 to do · 1 in progress · 0 done")).toBeTruthy();

    // Ctrl+Enter saves the note from the field.
    const note = within(detail).getByLabelText(/Note/);
    fireEvent.change(note, { target: { value: "Token not rotated after reset" } });
    fireEvent.keyDown(note, { key: "Enter", ctrlKey: true });
    await waitFor(() =>
      expect(organizerEdit).toHaveBeenLastCalledWith("p1", 2, { note: "Token not rotated after reset" }),
    );
    expect(await screen.findByText("Note saved.")).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("removes an entry and says the request stays in history", async () => {
    vi.mocked(organizerItems).mockResolvedValueOnce([item({})]).mockResolvedValue([]);
    vi.mocked(organizerRemove).mockResolvedValue(undefined);
    render(
      <>
        <OrganizerView projectId="p1" />
        <ToastRegion />
      </>,
    );
    fireEvent.keyDown(await screen.findByRole("region", { name: "Worklist" }), { key: "Home" });
    fireEvent.click(screen.getByRole("button", { name: "Remove from worklist" }));
    await waitFor(() => expect(organizerRemove).toHaveBeenCalledWith("p1", 1));
    expect(await screen.findByText(/The request stays in history\./)).toBeTruthy();
    expect(await screen.findByRole("heading", { name: "Nothing set aside yet" })).toBeTruthy();
  });
});
