// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import type { Column } from "../ui/DataTable";
import { ContextMenu, type MenuItem, type MenuPoint } from "../ui/Menu";
import { rowHeightFor, usePreferences } from "../ui/preferences";

const OVERSCAN = 12;
/** Ask for the next page when this many rows are left below the window. */
const PREFETCH_ROWS = 40;

/**
 * A selectable table that renders only the rows in view, so a history of tens
 * of thousands of exchanges stays fast. One tab stop; Up/Down/PageUp/PageDown/
 * Home/End move the selection. With `rowMenu`, Shift+F10, the Menu key or a
 * right-click opens that row's actions.
 */
export function VirtualTable<T>(props: {
  label: string;
  columns: Column<T>[];
  rows: T[];
  rowId: (row: T) => string;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onNearEnd?: () => void;
  /** Extra classes for a row, such as the operator's highlight. */
  rowClass?: (row: T) => string | undefined;
  empty?: ReactNode;
  /** Actions for one row, shown in its context menu. */
  rowMenu?: (row: T) => MenuItem[];
}) {
  const { rows, onNearEnd } = props;
  // Row height follows the density setting, the same value as --row-height.
  const rowHeight = rowHeightFor(usePreferences().density);
  const wrapRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(600);
  const [menu, setMenu] = useState<{ items: MenuItem[]; at: MenuPoint } | null>(null);

  useLayoutEffect(() => {
    const el = wrapRef.current;
    if (el === null) return;
    const measure = () => {
      if (el.clientHeight > 0) setHeight(el.clientHeight);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const first = Math.max(0, Math.floor(scrollTop / rowHeight) - OVERSCAN);
  const last = Math.min(rows.length, Math.ceil((scrollTop + height) / rowHeight) + OVERSCAN);

  useEffect(() => {
    if (onNearEnd !== undefined && rows.length > 0 && last >= rows.length - PREFETCH_ROWS) {
      onNearEnd();
    }
  }, [last, rows.length, onNearEnd]);

  const index = rows.findIndex((r) => props.rowId(r) === props.selectedId);
  const page = Math.max(1, Math.floor(height / rowHeight) - 1);

  const select = (i: number) => {
    const target = Math.min(rows.length - 1, Math.max(0, i));
    const row = rows[target];
    if (row === undefined) return;
    props.onSelect(props.rowId(row));
    const el = wrapRef.current;
    if (el === null) return;
    // Header row is sticky and one row tall.
    const top = target * rowHeight;
    const visibleTop = el.scrollTop;
    const visibleBottom = el.scrollTop + el.clientHeight - rowHeight * 2;
    if (top < visibleTop) el.scrollTop = top;
    else if (top > visibleBottom) el.scrollTop = top - el.clientHeight + rowHeight * 2;
  };

  const openMenu = (row: T, at?: MenuPoint) => {
    const items = props.rowMenu?.(row) ?? [];
    if (items.length === 0) return;
    const id = props.rowId(row);
    let point = at;
    if (point === undefined) {
      // From the keyboard: under the start of the row.
      const rect = wrapRef.current
        ?.querySelector(`[data-row-id="${CSS.escape(id)}"]`)
        ?.getBoundingClientRect();
      point = { x: (rect?.left ?? 0) + 16, y: rect?.bottom ?? 0 };
    }
    setMenu({ items, at: point });
  };

  const onKey = (event: KeyboardEvent) => {
    if (props.rowMenu !== undefined && ((event.key === "F10" && event.shiftKey) || event.key === "ContextMenu")) {
      event.preventDefault();
      const at = index < 0 ? 0 : index;
      const row = rows[at];
      if (row === undefined) return;
      if (index < 0) select(0);
      openMenu(row);
      return;
    }
    if (event.key === "ArrowDown") select(index + 1);
    else if (event.key === "ArrowUp") select(index < 0 ? 0 : index - 1);
    else if (event.key === "PageDown") select(index + page);
    else if (event.key === "PageUp") select(index - page);
    else if (event.key === "Home") select(0);
    else if (event.key === "End") select(rows.length - 1);
    else return;
    event.preventDefault();
  };

  if (rows.length === 0 && props.empty !== undefined) return <>{props.empty}</>;

  return (
    <>
      <div
        ref={wrapRef}
        className="panel-body"
        tabIndex={0}
        role="region"
        aria-label={props.label}
        onKeyDown={onKey}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
      >
        <table className="data-table data-table-fixed" aria-rowcount={rows.length + 1}>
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
            {first > 0 && (
              <tr aria-hidden="true" className="spacer-row" style={{ height: first * rowHeight }} />
            )}
            {rows.slice(first, last).map((row, offset) => {
              const id = props.rowId(row);
              return (
                <tr
                  key={id}
                  data-row=""
                  data-row-id={id}
                  aria-rowindex={first + offset + 2}
                  aria-selected={id === props.selectedId}
                  className={props.rowClass?.(row)}
                  onClick={() => props.onSelect(id)}
                  onContextMenu={
                    props.rowMenu === undefined
                      ? undefined
                      : (event) => {
                          event.preventDefault();
                          props.onSelect(id);
                          openMenu(row, { x: event.clientX, y: event.clientY });
                        }
                  }
                >
                  {props.columns.map((c) => (
                    <td
                      key={c.key}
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
            {last < rows.length && (
              <tr
                aria-hidden="true"
                className="spacer-row"
                style={{ height: (rows.length - last) * rowHeight }}
              />
            )}
          </tbody>
        </table>
      </div>
      {menu !== null && (
        <ContextMenu
          label={`Actions for the selected row of ${props.label}`}
          items={menu.items}
          at={menu.at}
          onClose={(refocus) => {
            setMenu(null);
            if (refocus) wrapRef.current?.focus();
          }}
        />
      )}
    </>
  );
}
