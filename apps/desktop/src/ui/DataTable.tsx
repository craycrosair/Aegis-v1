// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useRef, type KeyboardEvent, type ReactNode } from "react";

export interface Column<T> {
  key: string;
  header: string;
  width?: string;
  numeric?: boolean;
  clip?: boolean;
  mono?: boolean;
  render: (row: T) => ReactNode;
  /**
   * In a table with a column layout: 1 is shown whatever the width; higher
   * numbers give way first when the table is too narrow for every column.
   */
  priority?: number;
  /** Takes the room the others leave, never below `minWidth`. One per table. */
  flex?: boolean;
  /** The narrowest the column may be, in pixels. */
  minWidth?: number;
  /** Cannot be hidden by the operator either. */
  essential?: boolean;
}

/**
 * Dense, selectable table. One tab stop; Up/Down/Home/End move the selection,
 * which is how an expert reads a long history without the mouse.
 */
export function DataTable<T>(props: {
  label: string;
  columns: Column<T>[];
  rows: T[];
  rowId: (row: T) => string;
  selectedId: string | null;
  onSelect: (id: string) => void;
  empty?: ReactNode;
  /** A class for a row, such as one that marks it as set aside. */
  rowClass?: (row: T) => string | undefined;
}) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const { rows } = props;
  const index = rows.findIndex((r) => props.rowId(r) === props.selectedId);

  const select = (i: number) => {
    const row = rows[Math.min(rows.length - 1, Math.max(0, i))];
    if (row === undefined) return;
    const id = props.rowId(row);
    props.onSelect(id);
    wrapRef.current
      ?.querySelector(`[data-row-id="${CSS.escape(id)}"]`)
      ?.scrollIntoView?.({ block: "nearest" });
  };

  const onKey = (event: KeyboardEvent) => {
    if (event.key === "ArrowDown") select(index + 1);
    else if (event.key === "ArrowUp") select(index < 0 ? 0 : index - 1);
    else if (event.key === "Home") select(0);
    else if (event.key === "End") select(rows.length - 1);
    else return;
    event.preventDefault();
  };

  if (rows.length === 0 && props.empty !== undefined) return <>{props.empty}</>;

  return (
    <div
      ref={wrapRef}
      className="panel-body"
      tabIndex={0}
      role="region"
      aria-label={props.label}
      onKeyDown={onKey}
    >
      <table className="data-table data-table-fixed">
        <thead>
          <tr>
            {props.columns.map((c) => (
              <th key={c.key} className={c.numeric ? "num" : undefined} style={{ width: c.width }}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const id = props.rowId(row);
            return (
              <tr
                key={id}
                data-row=""
                data-row-id={id}
                aria-selected={id === props.selectedId}
                className={props.rowClass?.(row)}
                onClick={() => props.onSelect(id)}
              >
                {props.columns.map((c) => (
                  <td
                    key={c.key}
                    ref={(el) => {
                      // Clipped with an ellipsis: the full text is in the DOM and in the tooltip.
                      if (el !== null && c.clip) el.title = el.textContent ?? "";
                    }}
                    className={[c.numeric ? "num" : "", c.clip ? "cell-clip" : "", c.mono ? "mono" : ""]
                      .filter(Boolean)
                      .join(" ")}
                  >
                    {c.render(row)}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
