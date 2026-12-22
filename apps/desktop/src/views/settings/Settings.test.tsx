// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ProjectSettings } from "../../bindings/ProjectSettings";
import { keyboardProblems } from "../../test/keyboardAudit";
import { SettingsView } from "../SettingsView";

vi.mock("../../api", () => ({
  projectSummary: vi.fn(() => Promise.resolve({ history_count: 41279 })),
  projectVerify: vi.fn(() => Promise.resolve()),
}));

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
      <SettingsView {...props} />,
  );
  return props;
}

const open = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

describe("Settings structure", () => {
  it("lists twelve sections, marks the current one and shows its heading", () => {
    setup();
    const nav = screen.getByRole("navigation", { name: "Settings sections" });
    expect(nav.querySelectorAll("li").length).toBe(12);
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
    expect(screen.getByRole("navigation", { name: "Settings sections" }).querySelectorAll("li").length).toBe(12);
  });

  it("moves between sections with arrow keys", () => {
    setup();
    const general = screen.getByRole("button", { name: "General" });
    general.focus();
    fireEvent.keyDown(general, { key: "ArrowDown" });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Tool bar" }));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "End" });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "About" }));
  });
});

describe("Tool bar", () => {
  it("reorders and hides tools by keyboard, keeps the pinned ones, and restores the default", () => {
    setup();
    open("Tool bar");
    expect(screen.getByRole("heading", { level: 2, name: "Tool bar" })).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);

    // Move Intruder up: it leads its stage, and focus stays with it.
    fireEvent.click(screen.getByRole("button", { name: "Move Intruder up" }));
    const test = screen.getByRole("region", { name: "Test" });
    expect(within(test).getAllByRole("checkbox").map((c) => c.closest("label")?.textContent)).toEqual([
      "Show Intruder",
      "Show Repeater",
      "Show Access",
      "Show Session",
      "Show Sequencer",
    ]);
    // At the top Up is off, so focus lands on Down.
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Move Intruder down" }));

    // Hide Logger; Dashboard, Projects and Settings cannot be hidden.
    fireEvent.click(screen.getByRole("checkbox", { name: "Show Logger" }));
    expect((screen.getByRole("checkbox", { name: "Show Logger" }) as HTMLInputElement).checked).toBe(false);
    for (const name of ["Show Dashboard", "Show Projects", "Show Settings"]) {
      const box = screen.getByRole("checkbox", { name }) as HTMLInputElement;
      expect(box.disabled).toBe(true);
      expect(box.checked).toBe(true);
    }
    const stored = JSON.parse(window.localStorage.getItem("aegis.ui.v1") ?? "{}") as {
      toolOrder: string[];
      hiddenTools: string[];
    };
    expect(stored.hiddenTools).toEqual(["logger"]);
    expect(stored.toolOrder.indexOf("intruder")).toBeLessThan(stored.toolOrder.indexOf("repeater"));

    fireEvent.click(screen.getByRole("button", { name: "Restore the default tool bar" }));
    expect((screen.getByRole("checkbox", { name: "Show Logger" }) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByRole("button", { name: "Restore the default tool bar" }) as HTMLButtonElement).disabled).toBe(true);
    expect(document.activeElement).toBe(screen.getByRole("checkbox", { name: "Show Target" }));
  });
});

describe("Request limits", () => {
  it("rejects values outside the documented ranges without calling the backend", () => {
    const props = setup();
    open("Request limits");
    fireEvent.change(screen.getByLabelText(/Requests per second/), { target: { value: "500" } });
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
    fireEvent.change(screen.getByLabelText(/Redirects Repeater follows/), { target: { value: "21" } });
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    expect(props.onSaveSettings).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText(/Redirects Repeater follows/), { target: { value: "3" } });
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    await screen.findByText("Settings saved.");
    expect(props.onSaveSettings).toHaveBeenCalledWith("p1", { rate_per_sec: 2.5, max_redirects: 3, timeout_secs: 30 });
    vi.mocked(props.onSaveSettings).mockRejectedValueOnce({ code: "invalid", message: "refused" });
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    await screen.findByText("refused");
    expect(screen.queryByText("Settings saved.")).toBeNull();
  });
});

describe("Request limits wording", () => {
  it("says which traffic each limit applies to, and that only Repeater follows redirects", () => {
    setup();
    open("Request limits");
    expect(screen.queryByText(/no feature sends requests/)).toBeNull();
    expect(screen.getByText(/Only Repeater follows redirects/)).toBeTruthy();
    const redirects = screen.getByLabelText(/Redirects Repeater follows on its own/);
    const redirectHelp =
      document.getElementById(redirects.getAttribute("aria-describedby") ?? "")?.textContent ?? "";
    expect(redirectHelp).toContain("checked against the scope and paced");
    const rate = screen.getByLabelText(/Requests per second/);
    const help = document.getElementById(rate.getAttribute("aria-describedby") ?? "")?.textContent ?? "";
    expect(help).toContain("Intruder, the active scanner");
    expect(help).toContain("browser's traffic through the proxy is not slowed");
  });
});

describe("honesty", () => {
  it("shows no build-constant traffic claims or placeholder rows and discloses TLS revocation limits", () => {
    setup();
    open("Security and privacy");
    expect(screen.getByText(/do not sandbox Claude Code/)).toBeTruthy();
    expect(screen.getByText(/OCSP and CRL.*not checked/i)).toBeTruthy();
    expect(screen.queryByText(/build constant/)).toBeNull();
    expect(screen.queryByText(/Not available yet/)).toBeNull();
  });

  it("counts the history now and says where the data is (U-23)", async () => {
    setup();
    open("Data and storage");
    // The project was opened with 0 exchanges recorded.
    expect(await screen.findByText((41279).toLocaleString())).toBeTruthy();
    expect(screen.getByText("~/.local/share/aegis")).toBeTruthy();
    expect(screen.queryByText(/Not available yet/)).toBeNull();
    open("About");
    expect(screen.queryByText(/Not available yet/)).toBeNull();
    expect(screen.getByText(/does not look for updates/)).toBeTruthy();
  });

  it("summarises scope from the project and links to the Target tab", () => {
    const props = setup();
    open("Scope");
    const rows = screen.getAllByRole("definition").map((d) => d.textContent);
    expect(rows).toEqual(["2", "1", "3"]);
    open("Open Target");
    expect(props.onNavigate).toHaveBeenCalledWith("target");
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
});
