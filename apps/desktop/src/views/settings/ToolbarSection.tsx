// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Tool bar settings (E4): the order of tools within each stage, and which
// tools are shown. Hidden tools stay one Ctrl+K search away.
import {
  PINNED_TOOLS,
  TOOL_GROUP_TITLES,
  TOOL_TABS,
  moveTool,
  orderedGroups,
  type ToolView,
} from "../../toolbar";
import { Icon } from "../../ui/Icon";
import { setPreference, usePreferences } from "../../ui/preferences";
import { byLabel, useFocusNext } from "../../ui/useFocusNext";

export function ToolbarSection() {
  const prefs = usePreferences();
  const { root, focusNext } = useFocusNext<HTMLDivElement>();
  const hidden = new Set(prefs.hiddenTools);
  const groups = orderedGroups(TOOL_TABS, prefs.toolOrder);
  const changed = prefs.toolOrder.length > 0 || prefs.hiddenTools.length > 0;

  const move = (view: ToolView, label: string, by: -1 | 1) => {
    const way = by < 0 ? "up" : "down";
    // Focus stays on the moved tool's button, or its other one at a group's edge.
    focusNext(byLabel(`Move ${label} ${way}`), byLabel(`Move ${label} ${way === "up" ? "down" : "up"}`));
    setPreference("toolOrder", moveTool(TOOL_TABS, prefs.toolOrder, view, by));
  };

  const show = (view: ToolView, on: boolean) => {
    setPreference(
      "hiddenTools",
      on ? prefs.hiddenTools.filter((v) => v !== view) : [...prefs.hiddenTools, view],
    );
  };

  const restore = () => {
    focusNext(".toolbar-list input:not(:disabled)");
    setPreference("toolOrder", []);
    setPreference("hiddenTools", []);
  };

  return (
    <div className="settings-stack" ref={root}>
      <p className="muted">
        Tools keep to their stage, so the bar still reads from discovery to reporting. A hidden tool
        is still one Ctrl+K search away, and Ctrl+1 to Ctrl+9 follow the tools shown.
      </p>
      {groups.map((group, g) => (
        <section key={TOOL_GROUP_TITLES[g] ?? g} aria-labelledby={`toolbar-group-${g}`}>
          <h3 id={`toolbar-group-${g}`} className="settings-subsection-title">
            {TOOL_GROUP_TITLES[g]}
          </h3>
          <ol className="toolbar-list">
            {group.map((tool, i) => {
              const pinned = PINNED_TOOLS.has(tool.view);
              return (
                <li key={tool.view} className={hidden.has(tool.view) ? "is-hidden" : undefined}>
                  <label className="checkbox-label toolbar-show">
                    <input
                      type="checkbox"
                      checked={pinned || !hidden.has(tool.view)}
                      disabled={pinned}
                      aria-describedby={pinned ? "toolbar-pinned" : undefined}
                      onChange={(e) => show(tool.view, e.target.checked)}
                    />
                    <Icon name={tool.icon} size={14} />
                    <span>Show {tool.label}</span>
                  </label>
                  <span className="grow" />
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Move ${tool.label} up`}
                    disabled={i === 0}
                    onClick={() => move(tool.view, tool.label, -1)}
                  >
                    Up
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Move ${tool.label} down`}
                    disabled={i === group.length - 1}
                    onClick={() => move(tool.view, tool.label, 1)}
                  >
                    Down
                  </button>
                </li>
              );
            })}
          </ol>
        </section>
      ))}
      <p id="toolbar-pinned" className="field-hint">
        Dashboard, Projects and Settings always stay on the bar.
      </p>
      <div>
        <button type="button" className="btn btn-sm" disabled={!changed} onClick={restore}>
          Restore the default tool bar
        </button>
      </div>
    </div>
  );
}
