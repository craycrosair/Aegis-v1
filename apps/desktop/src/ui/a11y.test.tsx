// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ProjectDetail } from "../bindings/ProjectDetail";
import { SettingsView } from "../views/SettingsView";
import { ScopeView } from "../views/ScopeView";
import { keyboardProblems } from "../test/keyboardAudit";
import { CommandPalette } from "./CommandPalette";
import { EmptyState, Hint, Tabs } from "./primitives";

vi.mock("../api", () => ({ projectSummary: vi.fn(() => new Promise(() => undefined)), projectVerify: vi.fn(() => Promise.resolve()), scopeCheck: vi.fn() }));

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

const DETAIL: ProjectDetail = {
  project: { id: "p1", name: "Alpha", created_at: 0, archived: false },
  settings: { rate_per_sec: 10, max_redirects: 5, timeout_secs: 30 },
  rules: [
    { id: 1, rule: { action: "include", scheme: "https", host_kind: "exact", host: "a.example.test", port: null, path_prefix: null, allow_private: false, note: null } },
    { id: 2, rule: { action: "exclude", scheme: null, host_kind: "exact", host: "b.example.test", port: null, path_prefix: null, allow_private: false, note: null } },
  ],
  scope_revision: 2,
  history_count: 0,
};

function settings() {
  render(
      <SettingsView
        detail={DETAIL}
        onSaveSettings={vi.fn(() => Promise.resolve())}
        onRename={vi.fn(() => Promise.resolve())}
        onArchive={vi.fn(() => Promise.resolve())}
        appInfoState={{ status: "ready", data: { name: "Aegis", version: "0.1.0" } }}
        bridgeState={{ status: "ready", data: { state: "listening", detail: null } }}
        onNavigate={vi.fn()}
      />,
  );
}

describe("Settings accessibility", () => {
  it("search controls the section list and the content region, both of which exist", () => {
    settings();
    const search = screen.getByRole("searchbox", { name: "Search settings" });
    const ids = (search.getAttribute("aria-controls") ?? "").split(" ");
    expect(ids).toHaveLength(2);
    for (const id of ids) expect(document.getElementById(id)).not.toBeNull();
    fireEvent.change(search, { target: { value: "zzzz" } });
    for (const id of ids) expect(document.getElementById(id)).not.toBeNull();
    expect(document.getElementById(ids[1] ?? "")?.querySelector("h2")).not.toBeNull();
  });

  it("choosing a section focuses its heading; typing in search does not move focus", () => {
    settings();
    fireEvent.click(screen.getByRole("button", { name: "Scope" }));
    expect(document.activeElement).toBe(screen.getByRole("heading", { level: 2, name: "Scope" }));
    const search = screen.getByRole("searchbox", { name: "Search settings" });
    search.focus();
    fireEvent.change(search, { target: { value: "limits" } });
    expect(document.activeElement).toBe(search);
    expect(screen.getByRole("heading", { level: 2, name: "Request limits" })).toBeTruthy();
  });

  it("the section list is one tab stop: the selected section, or the first match", () => {
    settings();
    const stops = () => screen.getAllByRole("button").filter((b) => b.closest(".settings-nav-list") && b.tabIndex === 0);
    expect(stops().map((b) => b.textContent)).toEqual(["General"]);
    fireEvent.change(screen.getByRole("searchbox", { name: "Search settings" }), { target: { value: "verify" } });
    expect(stops()).toHaveLength(1);
  });
});

describe("Scope accessibility", () => {
  function scope() {
    render(
        <ScopeView detail={DETAIL} onAddRule={vi.fn(() => Promise.resolve())} onRemoveRule={vi.fn(() => Promise.resolve())} />,
    );
  }

  it("each Remove button is described by its own rule", () => {
    scope();
    const texts = screen.getAllByRole("button", { name: "Remove" }).map((b) =>
      (b.getAttribute("aria-describedby") ?? "").split(" ").map((id) => document.getElementById(id)?.textContent ?? "").join(" "),
    );
    expect(texts[0]).toContain("a.example.test");
    expect(texts[1]).toContain("b.example.test");
  });

  it("asking to remove focuses Cancel; Escape cancels and returns focus to Remove", () => {
    scope();
    const remove = screen.getAllByRole("button", { name: "Remove" })[0] as HTMLElement;
    fireEvent.click(remove);
    const cancel = screen.getByRole("button", { name: "Cancel" });
    expect(document.activeElement).toBe(cancel);
    fireEvent.keyDown(cancel, { key: "Escape" });
    expect(screen.queryByRole("button", { name: "Confirm remove" })).toBeNull();
    expect(document.activeElement).toBe(screen.getAllByRole("button", { name: "Remove" })[0]);
  });

  it("adds a rule with Enter and puts focus back on Host for the next one", async () => {
    const onAddRule = vi.fn(() => Promise.resolve());
    render(<ScopeView detail={DETAIL} onAddRule={onAddRule} onRemoveRule={vi.fn(() => Promise.resolve())} />);
    const host = screen.getByLabelText("Host") as HTMLInputElement;
    fireEvent.change(host, { target: { value: "c.example.test" } });
    fireEvent.submit(host.closest("form") as HTMLFormElement);
    await waitFor(() => expect(onAddRule).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(host.value).toBe(""));
    expect(document.activeElement).toBe(host);
    expect(screen.getByText("Included c.example.test.")).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
  });
});

describe("Primitives", () => {
  it("guidance is a named group, not a nested landmark", () => {
    render(
        <Hint>Text</Hint>,
    );
    expect(screen.getByRole("group", { name: "Guidance" })).toBeTruthy();
    expect(screen.queryByRole("complementary")).toBeNull();
  });

  it("an empty state takes the heading level it is given", () => {
    render(
      <>
        <EmptyState icon="list" title="Three">x</EmptyState>
        <EmptyState icon="list" title="Two" level={2}>x</EmptyState>
      </>,
    );
    expect(screen.getByRole("heading", { level: 3, name: "Three" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "Two" })).toBeTruthy();
  });

  it("only the selected tab points at a panel", () => {
    render(<Tabs label="T" active="a" onChange={() => undefined} tabs={[{ id: "a", label: "A" }, { id: "b", label: "B" }]} />);
    expect(screen.getByRole("tab", { name: "A" }).getAttribute("aria-controls")).toBe("panel-a");
    expect(screen.getByRole("tab", { name: "B" }).hasAttribute("aria-controls")).toBe(false);
  });

  it("the palette input is named, and closing returns focus to the opener", () => {
    const opener = document.createElement("button");
    document.body.appendChild(opener);
    opener.focus();
    const { unmount } = render(<CommandPalette items={[{ id: "a", label: "Alpha", icon: "list" }]} onPick={() => undefined} onClose={() => undefined} />);
    expect(screen.getByRole("combobox", { name: "Go to" })).toBeTruthy();
    expect(document.activeElement).not.toBe(opener);
    unmount();
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });
});
