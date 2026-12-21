// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The column chooser of a table with a column layout: show or hide each
// column, move it, set its width, or put the table back to its defaults. The
// same widths can be dragged in the header; this is the keyboard's way.
import { useEffect, useRef, useState } from "react";
import { Icon } from "../ui/Icon";
import { COLUMN_WIDTH_MAX, COLUMN_WIDTH_MIN, rememberColumns, usePreferences, type ColumnPrefs } from "../ui/preferences";
import { byLabel, useFocusNext } from "../ui/useFocusNext";
import { canHide, defaultWidth, moveColumn, orderedColumns, type LayoutColumn } from "./columnLayout";

export function ColumnChooser<C extends LayoutColumn & { header: string }>(props: {
  layoutId: string;
  tableLabel: string;
  columns: readonly C[];
  /** Columns left out only because the table is too narrow. */
  squeezed: readonly string[];
}) {
  const { layoutId, columns } = props;
  const prefs = usePreferences().columns[layoutId];
  const [open, setOpen] = useState(false);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const { root, focusNext } = useFocusNext<HTMLDivElement>();
  const current: ColumnPrefs = prefs ?? { order: [], hidden: [], widths: {} };
  const ordered = orderedColumns(columns, prefs);
  const hidden = new Set(current.hidden);

  useEffect(() => {
    if (!open) return;
    boxRef.current?.querySelector<HTMLElement>("input:not(:disabled), button")?.focus();
    const away = (event: PointerEvent) => {
      const target = event.target as Node;
      if (!boxRef.current?.contains(target) && !buttonRef.current?.contains(target)) setOpen(false);
    };
    document.addEventListener("pointerdown", away);
    return () => document.removeEventListener("pointerdown", away);
  }, [open]);

  const keep = (next: Partial<ColumnPrefs>) => rememberColumns(layoutId, { ...current, ...next });

  const close = () => {
    setOpen(false);
    buttonRef.current?.focus();
  };

  return (
    <div className="column-chooser" ref={root}>
      <button
        ref={buttonRef}
        type="button"
        className="btn btn-ghost btn-sm column-chooser-button"
        aria-expanded={open}
        aria-label={`Choose the columns of ${props.tableLabel}`}
        title="Columns"
        onClick={() => setOpen((v) => !v)}
      >
        <Icon name="list" size={14} />
      </button>
      {open && (
        <div
          ref={boxRef}
          className="column-chooser-box"
          role="dialog"
          aria-label={`Columns of ${props.tableLabel}`}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              close();
            }
          }}
        >
          <ul>
            {ordered.map((c, i) => {
              const fixed = !canHide(c);
              const squeezed = props.squeezed.includes(c.key);
              return (
                <li key={c.key}>
                  <label className="checkbox-label">
                    <input
                      type="checkbox"
                      checked={fixed || !hidden.has(c.key)}
                      disabled={fixed}
                      onChange={(e) =>
                        keep({
                          hidden: e.target.checked
                            ? current.hidden.filter((k) => k !== c.key)
                            : [...current.hidden, c.key],
                        })
                      }
                    />
                    <span>
                      Show {c.header}
                      {fixed && <span className="muted"> (always)</span>}
                      {squeezed && !hidden.has(c.key) && <span className="muted"> (no room at this width)</span>}
                    </span>
                  </label>
                  <span className="grow" />
                  {c.flex !== true && (
                    <input
                      className="text-input column-width"
                      type="number"
                      inputMode="numeric"
                      min={c.minWidth ?? COLUMN_WIDTH_MIN}
                      max={COLUMN_WIDTH_MAX}
                      step={10}
                      aria-label={`${c.header} width in pixels`}
                      value={current.widths[c.key] ?? defaultWidth(c)}
                      onChange={(e) => {
                        const n = Number(e.target.value);
                        if (!Number.isFinite(n) || e.target.value === "") return;
                        keep({ widths: { ...current.widths, [c.key]: n } });
                      }}
                    />
                  )}
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Move ${c.header} left`}
                    disabled={i === 0}
                    onClick={() => {
                      focusNext(byLabel(`Move ${c.header} left`), byLabel(`Move ${c.header} right`));
                      keep({ order: moveColumn(columns, prefs, c.key, -1) });
                    }}
                  >
                    Left
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Move ${c.header} right`}
                    disabled={i === ordered.length - 1}
                    onClick={() => {
                      focusNext(byLabel(`Move ${c.header} right`), byLabel(`Move ${c.header} left`));
                      keep({ order: moveColumn(columns, prefs, c.key, 1) });
                    }}
                  >
                    Right
                  </button>
                </li>
              );
            })}
          </ul>
          <div className="column-chooser-foot">
            <button
              type="button"
              className="btn btn-sm"
              disabled={prefs === undefined}
              onClick={() => keep({ order: [], hidden: [], widths: {} })}
            >
              Default columns
            </button>
            <button type="button" className="btn btn-sm" onClick={close}>
              Done
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
