// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ScopeRuleInput } from "../../bindings/ScopeRuleInput";
import { PrefsProvider } from "../../ui/prefs";
import { ScopeView } from "../ScopeView";

vi.mock("../../api", () => ({ scopeCheck: vi.fn() }));

const rule = (over: Partial<ScopeRuleInput>): ScopeRuleInput => ({
  action: "include",
  scheme: "https",
  host_kind: "exact",
  host: "a.example.test",
  port: null,
  path_prefix: null,
  allow_private: false,
  note: null,
  ...over,
});

function detailWith(rules: ScopeRuleInput[]): ProjectDetail {
  return {
    project: { id: "p1", name: "Alpha", created_at: 0, archived: false },
    settings: { rate_per_sec: 10, max_redirects: 5, timeout_secs: 30 },
    rules: rules.map((r, i) => ({ id: i + 1, rule: r })),
    scope_revision: 7,
    history_count: 0,
  };
}

function setup(rules: ScopeRuleInput[]) {
  const onRemoveRule = vi.fn(() => Promise.resolve());
  render(
    <PrefsProvider>
      <ScopeView detail={detailWith(rules)} onAddRule={vi.fn(() => Promise.resolve())} onRemoveRule={onRemoveRule} />
    </PrefsProvider>,
  );
  return { onRemoveRule };
}

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

describe("Scope page", () => {
  it("shows every field of a rule without a scrolling wrapper, host in its own element", () => {
    setup([
      rule({ host: "very-long-host.engineering.example.test", host_kind: "subdomains", port: 8443, path_prefix: "/v2/export", note: "Staging", allow_private: true }),
      rule({ action: "exclude", scheme: null, host: "10.0.0.0/8", host_kind: "cidr" }),
    ]);
    expect(screen.getByText("very-long-host.engineering.example.test")).toBeTruthy();
    expect(screen.getByText(":8443")).toBeTruthy();
    expect(screen.getByText("/v2/export")).toBeTruthy();
    expect(screen.getByText("private allowed")).toBeTruthy();
    expect(screen.getByText("Staging")).toBeTruthy();
    const table = within(screen.getByRole("table"));
    expect(table.getByText("Subdomains of")).toBeTruthy();
    expect(table.getByText("IP range")).toBeTruthy();
    expect(screen.getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Action", "Target", "Notes", "Actions"]);
    expect(document.querySelector(".scope-table-wrap")).not.toBeNull();
  });

  it("summarises counts and keeps the backend order", () => {
    setup([rule({ host: "z.example.test" }), rule({ action: "exclude", host: "a.example.test" })]);
    expect(screen.getByLabelText("Scope summary").textContent).toMatch(/2\s*rules.*1\s*include.*1\s*exclude.*revision\s*7/);
    const hosts = Array.from(document.querySelectorAll(".scope-host")).map((e) => e.textContent);
    expect(hosts).toEqual(["z.example.test", "a.example.test"]);
  });

  it("keeps remove behind an inline confirmation that can be cancelled", async () => {
    const { onRemoveRule } = setup([rule({})]);
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(onRemoveRule).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("button", { name: "Confirm remove" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm remove" }));
    await waitFor(() => expect(onRemoveRule).toHaveBeenCalledWith("p1", 1));
  });

  it("explains the empty state in plain words", () => {
    setup([]);
    expect(screen.getByText("Nothing is in scope, so Aegis will not contact any host.")).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("Expert mode keeps the precedence rule visible as plain text", () => {
    setup([]);
    fireEvent.keyDown(window, { key: "x" });
    window.localStorage.setItem("aegis.ui.mode", "expert");
    cleanup();
    setup([]);
    expect(screen.getByText("Exclude rules always win. Anything not included is out of scope.")).toBeTruthy();
    expect(screen.queryByLabelText("Guidance")).toBeNull();
  });
});
