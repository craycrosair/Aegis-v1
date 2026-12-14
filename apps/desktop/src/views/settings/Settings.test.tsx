// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ProjectSettings } from "../../bindings/ProjectSettings";
import { PrefsProvider } from "../../ui/prefs";
import { SettingsView } from "../SettingsView";

vi.mock("../../api", () => ({ projectVerify: vi.fn(() => Promise.resolve()) }));

const DETAIL: ProjectDetail = {
  project: { id: "p1", name: "Alpha", created_at: 1765000000000, archived: false },
  settings: { rate_per_sec: 10, max_redirects: 5, timeout_secs: 30 },
  rules: [
    { id: 1, rule: { action: "include", scheme: "https", host_kind: "exact", host: "a.example.test", port: null, path_prefix: null, allow_private: false, note: null } },
    { id: 2, rule: { action: "exclude", scheme: null, host_kind: "exact", host: "b.example.test", port: null, path_prefix: null, allow_private: false, note: null } },
  ],
  scope_revision: 3,
  history_count: 0,
};

function setup(over: Partial<Parameters<typeof SettingsView>[0]> = {}) {
  const props = {
    detail: DETAIL,
    onSaveSettings: vi.fn<(id: string, s: ProjectSettings) => Promise<void>>(() => Promise.resolve()),
    onRename: vi.fn(() => Promise.resolve()),
    onArchive: vi.fn(() => Promise.resolve()),
    appInfoState: { status: "ready", data: { name: "Aegis", version: "0.1.0" } } as const,
    bridgeState: { status: "ready", data: { state: "listening", detail: null } } as const,
    onNavigate: vi.fn(),
    ...over,
  };
  render(
    <PrefsProvider>
      <SettingsView {...props} />
    </PrefsProvider>,
  );
  return props;
}

const open = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

describe("Settings structure", () => {
  it("lists nine sections, marks the current one and shows its heading", () => {
    setup();
    const nav = screen.getByRole("navigation", { name: "Settings sections" });
    expect(nav.querySelectorAll("li").length).toBe(9);
    expect(screen.getByRole("button", { name: "General" }).getAttribute("aria-current")).toBe("page");
    open("Scope");
    expect(screen.getByRole("heading", { level: 2, name: "Scope" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Scope" }).getAttribute("aria-current")).toBe("page");
  });

  it("filters sections by search and says when nothing matches", () => {
    setup();
    const search = screen.getByRole("searchbox", { name: "Search settings" });
    fireEvent.change(search, { target: { value: "verify" } });
    expect(screen.getByRole("navigation", { name: "Settings sections" }).querySelectorAll("li").length).toBe(1);
    expect(screen.getByRole("heading", { level: 2, name: "Data and storage" })).toBeTruthy();
    fireEvent.change(search, { target: { value: "zzzz" } });
    expect(screen.getByText("No settings match")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Clear search" }));
    expect(screen.getByRole("navigation", { name: "Settings sections" }).querySelectorAll("li").length).toBe(9);
  });

  it("moves between sections with arrow keys", () => {
    setup();
    const general = screen.getByRole("button", { name: "General" });
    general.focus();
    fireEvent.keyDown(general, { key: "ArrowDown" });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Project" }));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "End" });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "About" }));
  });
});

describe("Request limits", () => {
  it("rejects values outside the documented ranges without calling the backend", () => {
    const props = setup();
    open("Request limits");
    fireEvent.change(screen.getByLabelText(/Requests per second/), { target: { value: "500" } });
    fireEvent.change(screen.getByLabelText(/Maximum redirects/), { target: { value: "21" } });
    fireEvent.change(screen.getByLabelText(/Timeout seconds/), { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    expect(props.onSaveSettings).not.toHaveBeenCalled();
    expect(screen.getByRole("alert").textContent).toContain("Enter valid numbers for all request limits.");
    const rate = screen.getByLabelText(/Requests per second/);
    expect(rate.getAttribute("aria-invalid")).toBe("true");
    expect(document.getElementById(rate.getAttribute("aria-describedby") ?? "")?.textContent).toBe(
      "Enter a number from 0.1 to 100.",
    );
  });

  it("saves valid limits and reports success; reports a backend error", async () => {
    const props = setup();
    open("Request limits");
    fireEvent.change(screen.getByLabelText(/Requests per second/), { target: { value: "2.5" } });
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    await screen.findByText("Settings saved.");
    expect(props.onSaveSettings).toHaveBeenCalledWith("p1", { rate_per_sec: 2.5, max_redirects: 5, timeout_secs: 30 });
    vi.mocked(props.onSaveSettings).mockRejectedValueOnce({ code: "invalid", message: "refused" });
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    await screen.findByText("refused (invalid)");
    expect(screen.queryByText("Settings saved.")).toBeNull();
  });
});

describe("honesty", () => {
  it("shows no build-constant traffic claims or placeholder rows", () => {
    setup();
    open("Security and privacy");
    expect(screen.getByText(/do not sandbox Claude Code/)).toBeTruthy();
    expect(screen.queryByText(/build constant/)).toBeNull();
    expect(screen.queryByText(/Not available yet/)).toBeNull();
  });

  it("summarises scope from the project and links to the Scope page", () => {
    const props = setup();
    open("Scope");
    const rows = screen.getAllByRole("definition").map((d) => d.textContent);
    expect(rows).toEqual(["2", "1", "3"]);
    open("Open Scope");
    expect(props.onNavigate).toHaveBeenCalledWith("scope");
  });

  it("shows agent channel errors as alerts", () => {
    setup({ bridgeState: { status: "error", message: "boom" } });
    open("Integrations");
    expect(screen.getByRole("alert").textContent).toContain("boom");
  });

  it("keeps archive behind an inline confirmation", async () => {
    const props = setup();
    open("Data and storage");
    fireEvent.click(screen.getByRole("button", { name: "Archive project" }));
    expect(props.onArchive).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm archive" }));
    await waitFor(() => expect(props.onArchive).toHaveBeenCalledWith("p1"));
  });

  it("Guided/Expert hides hints only, never controls", () => {
    setup();
    expect(screen.queryByLabelText("Guidance")).not.toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Expert" }));
    expect(screen.queryByLabelText("Guidance")).toBeNull();
    expect(screen.getByRole("button", { name: "Expert" }).getAttribute("aria-pressed")).toBe("true");
    open("Data and storage");
    expect(screen.getByRole("button", { name: "Verify database" })).toBeTruthy();
  });
});
