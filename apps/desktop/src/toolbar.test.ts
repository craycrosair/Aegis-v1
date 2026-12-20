// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { TOOL_TABS, arrangeTools, moveTool, orderedGroups, toolGroups } from "./toolbar";
import { parsePreferences } from "./ui/preferences";

const views = (list: ReadonlyArray<{ view: string }>) => list.map((t) => t.view);

describe("tool bar order", () => {
  it("splits the default bar into its six stages", () => {
    expect(toolGroups(TOOL_TABS).map(views)).toEqual([
      ["dashboard"],
      ["target", "proxy", "crawl"],
      ["repeater", "intruder", "access", "session", "sequencer"],
      ["scanner", "collaborator", "logger", "organizer"],
      ["decoder", "comparer"],
      ["projects", "agents", "settings"],
    ]);
  });

  it("is the default with no preference, with a group mark at each stage", () => {
    const bar = arrangeTools(TOOL_TABS, [], []);
    expect(views(bar)).toEqual(views(TOOL_TABS));
    expect(bar.filter((t) => t.group === true).map((t) => t.view)).toEqual([
      "target",
      "repeater",
      "scanner",
      "decoder",
      "projects",
    ]);
  });

  it("moves a tool within its group only, and keeps tools the order does not name", () => {
    let order = moveTool(TOOL_TABS, [], "intruder", -1);
    expect(orderedGroups(TOOL_TABS, order)[2]?.map((t) => t.view).slice(0, 2)).toEqual(["intruder", "repeater"]);
    // At the top of its group it stays put.
    expect(moveTool(TOOL_TABS, order, "intruder", -1)).toEqual(order);
    // An order saved before a tool existed: the new tool keeps its default place.
    order = order.filter((v) => v !== "collaborator");
    expect(orderedGroups(TOOL_TABS, order)[3]?.map((t) => t.view)).toEqual([
      "scanner",
      "logger",
      "organizer",
      "collaborator",
    ]);
    // A name from another group cannot pull a tool across.
    expect(views(arrangeTools(TOOL_TABS, ["settings", "dashboard"], []))[0]).toBe("dashboard");
  });

  it("hides tools but never the pinned ones, and marks the first shown tool of a group", () => {
    const bar = arrangeTools(TOOL_TABS, [], ["target", "dashboard", "settings", "decoder", "comparer"]);
    expect(views(bar)).not.toContain("target");
    expect(views(bar)).toContain("dashboard");
    expect(views(bar)).toContain("settings");
    // A whole group hidden leaves no mark behind; the next group starts with its first shown tool.
    expect(bar.find((t) => t.view === "proxy")?.group).toBe(true);
    expect(bar.find((t) => t.view === "projects")?.group).toBe(true);
    expect(views(bar)).not.toContain("decoder");
  });

  it("reads stored lists safely", () => {
    const prefs = parsePreferences(
      JSON.stringify({ toolOrder: ["proxy", "proxy", 3, "x".repeat(65), "target"], hiddenTools: "logger" }),
    );
    expect(prefs.toolOrder).toEqual(["proxy", "target"]);
    expect(prefs.hiddenTools).toEqual([]);
  });
});
