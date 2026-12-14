// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { DataTable } from "./DataTable";
import { HttpView } from "./HttpView";
import { PrefsProvider, usePrefs } from "./prefs";
import { Hint, SplitPane, Tabs } from "./primitives";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

function TabsHarness() {
  const [active, setActive] = useState("a");
  return (
    <Tabs
      label="Demo"
      active={active}
      onChange={setActive}
      tabs={[
        { id: "a", label: "A" },
        { id: "b", label: "B" },
        { id: "c", label: "C" },
      ]}
    />
  );
}

describe("Tabs", () => {
  it("moves with arrow keys, wraps, and keeps one tab stop", () => {
    render(<TabsHarness />);
    const tabA = screen.getByRole("tab", { name: "A" });
    fireEvent.keyDown(tabA, { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: "C" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByRole("tab", { name: "A" }).getAttribute("tabindex")).toBe("-1");
    fireEvent.keyDown(screen.getByRole("tab", { name: "C" }), { key: "Home" });
    expect(screen.getByRole("tab", { name: "A" }).getAttribute("aria-selected")).toBe("true");
  });
});

describe("SplitPane", () => {
  it("resizes from the keyboard and stays inside its limits", () => {
    render(<SplitPane direction="row" initial={50} min={20} label="Resize" a={<p>a</p>} b={<p>b</p>} />);
    const sep = screen.getByRole("separator", { name: "Resize" });
    fireEvent.keyDown(sep, { key: "ArrowRight" });
    expect(sep.getAttribute("aria-valuenow")).toBe("52");
    fireEvent.keyDown(sep, { key: "Home" });
    expect(sep.getAttribute("aria-valuenow")).toBe("20");
    fireEvent.keyDown(sep, { key: "ArrowLeft" });
    expect(sep.getAttribute("aria-valuenow")).toBe("20");
    fireEvent.keyDown(sep, { key: "End" });
    expect(sep.getAttribute("aria-valuenow")).toBe("80");
  });
});

describe("DataTable", () => {
  const rows = [{ id: "1" }, { id: "2" }, { id: "3" }];
  function Harness() {
    const [sel, setSel] = useState<string | null>("1");
    return (
      <DataTable
        label="Rows"
        rows={rows}
        rowId={(r) => r.id}
        selectedId={sel}
        onSelect={setSel}
        columns={[{ key: "id", header: "ID", render: (r) => r.id }]}
      />
    );
  }
  it("selects with arrow keys and clamps at the ends", () => {
    render(<Harness />);
    const region = screen.getByRole("region", { name: "Rows" });
    fireEvent.keyDown(region, { key: "ArrowDown" });
    expect(screen.getAllByRole("row")[2]?.getAttribute("aria-selected")).toBe("true");
    fireEvent.keyDown(region, { key: "End" });
    fireEvent.keyDown(region, { key: "ArrowDown" });
    expect(screen.getAllByRole("row")[3]?.getAttribute("aria-selected")).toBe("true");
  });
});

describe("HttpView", () => {
  it("shows hostile text as text, never as markup", () => {
    const { container } = render(
      <HttpView label="raw" raw={'GET /<img src=x onerror=alert(1)> HTTP/1.1\nX-A: <script>1</script>\n\n<b>body</b>'} />,
    );
    expect(container.querySelector("img, script, b")).toBeNull();
    expect(container.textContent).toContain("<script>1</script>");
  });
  it("colours the status line by class", () => {
    const { container } = render(<HttpView label="raw" raw={"HTTP/1.1 404 Not Found\n\n"} />);
    expect(container.querySelector(".s4")?.textContent).toBe("404 Not Found");
  });
});

describe("guided and expert modes", () => {
  function Toggle() {
    const { mode, setMode } = usePrefs();
    return (
      <>
        <button type="button" onClick={() => setMode(mode === "guided" ? "expert" : "guided")}>
          toggle
        </button>
        <Hint>explanation</Hint>
      </>
    );
  }
  it("defaults to guided, hides hints in expert, and remembers the choice", () => {
    const first = render(
      <PrefsProvider>
        <Toggle />
      </PrefsProvider>,
    );
    expect(screen.queryByText("explanation")).not.toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "toggle" }));
    expect(screen.queryByText("explanation")).toBeNull();
    first.unmount();
    render(
      <PrefsProvider>
        <Toggle />
      </PrefsProvider>,
    );
    expect(screen.queryByText("explanation")).toBeNull();
  });
});
