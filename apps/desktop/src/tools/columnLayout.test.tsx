// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Column } from "../ui/DataTable";
import { getPreferences, resetLayout } from "../ui/preferences";
import { keyboardProblems } from "../test/keyboardAudit";
import { fitColumns, moveColumn } from "./columnLayout";
import { VirtualTable } from "./VirtualTable";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

interface Row {
  id: number;
}

// The shape of History's columns: essential ones, a flexible Path and
// optional ones that give way from the highest number.
const COLS: Column<Row>[] = [
  { key: "id", header: "#", width: "64px", priority: 3, render: (r) => r.id },
  { key: "mark", header: "Mark", width: "76px", priority: 6, render: () => "" },
  { key: "method", header: "Method", width: "72px", essential: true, render: () => "GET" },
  { key: "host", header: "Host", width: "180px", essential: true, render: () => "lab.test" },
  { key: "path", header: "Path", flex: true, minWidth: 200, render: (r) => `/item/${r.id}` },
  { key: "status", header: "Status", width: "64px", essential: true, render: () => 200 },
  { key: "flags", header: "Flags", width: "120px", priority: 7, render: () => "" },
  { key: "tags", header: "Tags", width: "120px", priority: 8, render: () => "" },
  { key: "comment", header: "Comment", width: "200px", priority: 9, render: () => "" },
];

const keys = (list: ReadonlyArray<{ key: string }>) => list.map((c) => c.key);

describe("column layout", () => {
  it("keeps Path at any width and lets the optional columns give way first", () => {
    // Everything fits at 1600: all shown.
    expect(keys(fitColumns(COLS, undefined, 1600).shown)).toEqual(keys(COLS));
    // About the room History has at 1100x720: Comment, Tags and Flags go before Path does.
    const narrow = fitColumns(COLS, undefined, 760);
    expect(keys(narrow.shown)).toContain("path");
    expect(keys(narrow.squeezed)).toEqual(["flags", "tags", "comment"]);
    // Even at 400 the essentials and Path stay.
    expect(keys(fitColumns(COLS, undefined, 400).shown)).toEqual(["method", "host", "path", "status"]);
  });

  it("applies the operator's order, hidden columns and widths, and never hides Path", () => {
    const prefs = { order: ["path", "host"], hidden: ["mark", "path", "host"], widths: { host: 250, id: 3 } };
    const fitted = fitColumns(COLS, prefs, null);
    expect(keys(fitted.shown).slice(0, 2)).toEqual(["path", "host"]);
    expect(keys(fitted.hidden)).toEqual(["mark"]);
    expect(fitted.shown.find((c) => c.key === "host")?.px).toBe(250);
    expect(fitted.shown.find((c) => c.key === "id")?.px).toBe(40);
    expect(fitted.shown.find((c) => c.key === "path")?.px).toBeNull();
    expect(moveColumn(COLS, prefs, "host", -1).slice(0, 2)).toEqual(["host", "path"]);
  });
});

describe("VirtualTable with a column layout", () => {
  it("mounts fewer than 150 rows out of 100 000", () => {
    const rows = Array.from({ length: 100_000 }, (_, i) => ({ id: i + 1 }));
    render(
      <VirtualTable label="Rows" layoutId="t" columns={COLS} rows={rows} rowId={(r) => String(r.id)} selectedId={null} onSelect={vi.fn()} />,
    );
    const region = screen.getByRole("region", { name: "Rows" });
    expect(region.querySelectorAll("tr[data-row]").length).toBeLessThan(150);
    expect(region.querySelector("table")?.getAttribute("aria-rowcount")).toBe("100001");
  });

  it("hides, moves and sizes columns from the chooser by keyboard, and keeps them", () => {
    render(
      <VirtualTable label="Rows" layoutId="t" columns={COLS} rows={[{ id: 1 }]} rowId={(r) => String(r.id)} selectedId={null} onSelect={vi.fn()} />,
    );
    const open = screen.getByRole("button", { name: "Choose the columns of Rows" });
    fireEvent.click(open);
    const box = screen.getByRole("dialog", { name: "Columns of Rows" });
    expect(keyboardProblems(document.body)).toEqual([]);
    // Path and the essential columns cannot be hidden.
    expect((within(box).getByRole("checkbox", { name: /Show Path/ }) as HTMLInputElement).disabled).toBe(true);
    fireEvent.click(within(box).getByRole("checkbox", { name: /Show Comment/ }));
    expect(screen.queryByRole("columnheader", { name: "Comment" })).toBeNull();
    fireEvent.click(within(box).getByRole("button", { name: "Move Host left" }));
    const headers = screen.getAllByRole("columnheader").map((h) => h.textContent);
    expect(headers.indexOf("Host")).toBeLessThan(headers.indexOf("Method"));
    expect(document.activeElement).toBe(within(box).getByRole("button", { name: "Move Host left" }));
    fireEvent.change(within(box).getByLabelText("Host width in pixels"), { target: { value: "260" } });
    expect(screen.getByRole("columnheader", { name: "Host" }).style.width).toBe("260px");
    expect(getPreferences().columns.t).toMatchObject({ hidden: ["comment"], widths: { host: 260 } });
    // Esc closes and returns to the button.
    fireEvent.keyDown(within(box).getByRole("button", { name: "Done" }), { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(open);
    // Reset layout brings the defaults back.
    act(() => resetLayout());
    expect(screen.getByRole("columnheader", { name: "Comment" })).toBeTruthy();
  });
});
