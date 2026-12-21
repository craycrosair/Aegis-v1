// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { getPreferences, parsePreferences, resetLayout } from "./preferences";
import { SplitPane } from "./primitives";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

function split(b: string | null = "detail") {
  return render(<SplitPane direction="column" id="test.detail" initial={50} label="Resize the list" a={<p>list</p>} b={b} />);
}

describe("SplitPane", () => {
  it("moves by keyboard, keeps the position per tool, and restores the default", () => {
    split();
    const edge = screen.getByRole("separator", { name: "Resize the list" });
    expect(edge.getAttribute("aria-valuenow")).toBe("50");
    fireEvent.keyDown(edge, { key: "ArrowDown" });
    expect(edge.getAttribute("aria-valuenow")).toBe("52");
    fireEvent.keyDown(edge, { key: "ArrowUp", shiftKey: true });
    expect(edge.getAttribute("aria-valuenow")).toBe("42");
    expect(getPreferences().splits["test.detail.column"]).toBe(42);
    // Kept across a remount, as after reopening the tool.
    cleanup();
    split();
    expect(screen.getByRole("separator").getAttribute("aria-valuenow")).toBe("42");
    fireEvent.keyDown(screen.getByRole("separator"), { key: "End" });
    expect(screen.getByRole("separator").getAttribute("aria-valuenow")).toBe("85");
    fireEvent.keyDown(screen.getByRole("separator"), { key: "Enter" });
    expect(screen.getByRole("separator").getAttribute("aria-valuenow")).toBe("50");
  });

  it("goes back to the default when the layout is reset", () => {
    split();
    const edge = screen.getByRole("separator");
    fireEvent.keyDown(edge, { key: "Home" });
    expect(edge.getAttribute("aria-valuenow")).toBe("15");
    act(() => resetLayout());
    expect(screen.getByRole("separator").getAttribute("aria-valuenow")).toBe("50");
  });

  it("collapses to the first pane when there is no detail", () => {
    split(null);
    expect(screen.queryByRole("separator")).toBeNull();
    expect(screen.getByText("list")).toBeTruthy();
  });

  it("ignores stored positions that are not numbers or out of bounds", () => {
    const prefs = parsePreferences(JSON.stringify({ splits: { a: "40", b: 500, c: -3, d: 33 } }));
    expect(prefs.splits).toEqual({ b: 90, c: 10, d: 33 });
    const cols = parsePreferences(
      JSON.stringify({ columns: { history: { order: ["path", 4], hidden: "x", widths: { path: 5, host: "9", url: 300 } } } }),
    );
    expect(cols.columns.history).toEqual({ order: ["path"], hidden: [], widths: { path: 40, url: 300 } });
  });
});
