// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// How a table's columns fit its width: the operator's order, hidden columns
// and widths (kept in preferences), then, when the table is still too narrow,
// the columns with the highest priority number give way until it fits. The
// flexible column (History's Path) and essential columns never give way, so a
// narrow window loses Comment and Tags before it loses the path.
import type { ColumnPrefs } from "../ui/preferences";
import { COLUMN_WIDTH_MAX, COLUMN_WIDTH_MIN } from "../ui/preferences";

export interface LayoutColumn {
  key: string;
  width?: string;
  priority?: number;
  flex?: boolean;
  minWidth?: number;
  essential?: boolean;
}

export interface FittedColumns<C extends LayoutColumn> {
  /** In order, with their width in pixels (the flexible column has none). */
  shown: Array<C & { px: number | null }>;
  /** Left out because the operator hid them. */
  hidden: C[];
  /** Left out only because the table is too narrow. */
  squeezed: C[];
}

/** The default width of a column in pixels. */
export function defaultWidth(c: LayoutColumn): number {
  const px = c.width !== undefined ? /^(\d+)px$/.exec(c.width)?.[1] : undefined;
  return px !== undefined ? Number(px) : (c.minWidth ?? 120);
}

/** True when the operator may hide the column. */
export function canHide(c: LayoutColumn): boolean {
  return c.essential !== true && c.flex !== true;
}

/**
 * Every column in the operator's order. A column the saved order does not
 * name (one added in a later version) keeps its default place after them.
 */
export function orderedColumns<C extends LayoutColumn>(columns: readonly C[], prefs: ColumnPrefs | undefined): C[] {
  const rank = new Map((prefs?.order ?? []).map((k, i) => [k, i]));
  const named = columns.filter((c) => rank.has(c.key)).sort((a, b) => (rank.get(a.key) ?? 0) - (rank.get(b.key) ?? 0));
  return [...named, ...columns.filter((c) => !rank.has(c.key))];
}

export function fitColumns<C extends LayoutColumn>(
  columns: readonly C[],
  prefs: ColumnPrefs | undefined,
  available: number | null,
): FittedColumns<C> {
  const ordered = orderedColumns(columns, prefs);
  const userHidden = new Set((prefs?.hidden ?? []).filter((k) => {
    const c = columns.find((x) => x.key === k);
    return c !== undefined && canHide(c);
  }));
  const width = (c: C): number => {
    const kept = prefs?.widths[c.key];
    const w = kept ?? defaultWidth(c);
    return Math.min(COLUMN_WIDTH_MAX, Math.max(c.minWidth ?? COLUMN_WIDTH_MIN, w));
  };
  let visible = ordered.filter((c) => !userHidden.has(c.key));
  const squeezed: C[] = [];
  if (available !== null && available > 0) {
    const need = (list: C[]) =>
      list.reduce((sum, c) => sum + (c.flex === true ? (c.minWidth ?? 200) : width(c)), 0);
    while (need(visible) > available) {
      const candidates = visible.filter((c) => c.flex !== true && c.essential !== true && (c.priority ?? 1) > 1);
      if (candidates.length === 0) break;
      // The highest number gives way first; on a tie, the one furthest right.
      const out = candidates.reduce((worst, c) =>
        (c.priority ?? 1) > (worst.priority ?? 1) ||
        ((c.priority ?? 1) === (worst.priority ?? 1) && visible.indexOf(c) > visible.indexOf(worst))
          ? c
          : worst,
      );
      squeezed.push(out);
      visible = visible.filter((c) => c !== out);
    }
  }
  return {
    shown: visible.map((c) => ({ ...c, px: c.flex === true ? null : width(c) })),
    hidden: ordered.filter((c) => userHidden.has(c.key)),
    squeezed: ordered.filter((c) => squeezed.includes(c)),
  };
}

/** The order with one column moved one place left (-1) or right (+1). */
export function moveColumn(columns: readonly LayoutColumn[], prefs: ColumnPrefs | undefined, key: string, by: -1 | 1): string[] {
  const all = orderedColumns(columns, prefs).map((c) => c.key);
  const at = all.indexOf(key);
  const to = at + by;
  if (at < 0 || to < 0 || to >= all.length) return all;
  const other = all[to];
  if (other === undefined) return all;
  all[to] = key;
  all[at] = other;
  return all;
}
