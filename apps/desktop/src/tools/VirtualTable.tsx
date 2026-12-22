// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import type { Column } from "../ui/DataTable";
import { ContextMenu, type MenuItem, type MenuPoint } from "../ui/Menu";
import { rememberColumns, rowHeightFor, usePreferences } from "../ui/preferences";
import { ColumnChooser } from "./ColumnChooser";
import { fitColumns } from "./columnLayout";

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
  /**
   * Keeps the operator's column order, hidden columns and widths under this
   * id, fits the columns to the table's width by priority, and offers a
   * column chooser.
   */
  layoutId?: string;
}) {
  const { rows, onNearEnd, layoutId } = props;
  const prefs = usePreferences();
  // Row height follows the density setting, the same value as --row-height.
  const rowHeight = rowHeightFor(prefs.density);
  const wrapRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  // The list itself comes and goes (an empty result shows a message instead),
  // so what is measured follows the element, not the first render.
  const [wrap, setWrap] = useState<HTMLDivElement | null>(null);
  const attach = useCallback((el: HTMLDivElement | null) => {
    wrapRef.current = el;
    setWrap(el);
    // A new list starts at its top, whatever the last one was scrolled to.
    if (el !== null) setScrollTop(el.scrollTop);
  }, []);
  const [height, setHeight] = useState(600);
  const [width, setWidth] = useState<number | null>(null);
  const [drag, setDrag] = useState<{ key: string; startX: number; startW: number; w: number } | null>(null);
  const [menu, setMenu] = useState<{ items: MenuItem[]; at: MenuPoint } | null>(null);

  useLayoutEffect(() => {
    const el = wrap;
    if (el === null) return;
    const measure = () => {
      if (el.clientHeight > 0) setHeight(el.clientHeight);
      if (el.clientWidth > 0) setWidth(el.clientWidth);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [wrap]);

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

  const layoutPrefs = layoutId === undefined ? undefined : prefs.columns[layoutId];
  const fitted = layoutId === undefined ? null : fitColumns(props.columns, layoutPrefs, width);
  type Shown = Column<T> & { px?: number | null };
  const columns: Shown[] = fitted === null ? props.columns : fitted.shown;
  const widthOf = (c: Shown): string | undefined => {
    if (drag !== null && drag.key === c.key) return `${drag.w}px`;
    if (c.px !== undefined) return c.px === null ? undefined : `${c.px}px`;
    return c.width;
  };

  const finishDrag = () => {
    if (drag === null || layoutId === undefined) return;
    const current = layoutPrefs ?? { order: [], hidden: [], widths: {} };
    rememberColumns(layoutId, { ...current, widths: { ...current.widths, [drag.key]: drag.w } });
    setDrag(null);
  };

  if (rows.length === 0 && props.empty !== undefined) return <>{props.empty}</>;

  return (
    <div className="vtable">
      {fitted !== null && layoutId !== undefined && (
        <ColumnChooser
          layoutId={layoutId}
          tableLabel={props.label}
          columns={props.columns}
          squeezed={fitted.squeezed.map((c) => c.key)}
        />
      )}
      <div
        ref={attach}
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
              {columns.map((c) => (
                <th key={c.key} className={c.numeric ? "num" : undefined} style={{ width: widthOf(c) }}>
                  {c.header}
                  {fitted !== null && c.flex !== true && (
                    // Mouse only; the column chooser sets the same width from the keyboard.
                    <span
                      className="col-resize"
                      aria-hidden="true"
                      onPointerDown={(e) => {
                        e.preventDefault();
                        e.currentTarget.setPointerCapture(e.pointerId);
                        const th = e.currentTarget.parentElement as HTMLElement;
                        const w = th.getBoundingClientRect().width;
                        setDrag({ key: c.key, startX: e.clientX, startW: w, w: Math.round(w) });
                      }}
                      onPointerMove={(e) => {
                        if (drag === null || drag.key !== c.key) return;
                        const w = Math.round(Math.max(c.minWidth ?? 40, Math.min(1200, drag.startW + e.clientX - drag.startX)));
                        setDrag({ ...drag, w });
                      }}
                      onPointerUp={finishDrag}
                      onPointerCancel={() => setDrag(null)}
                    />
                  )}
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
                  {columns.map((c) => (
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
    </div>
  );
}
