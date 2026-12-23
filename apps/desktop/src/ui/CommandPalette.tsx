// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from "react";
import { Icon, type IconName } from "./Icon";
import { visibleName } from "../tools/text";

export interface PaletteItem {
  id: string;
  label: string;
  icon: IconName;
  /** Heading the item is listed under, such as "Tools" or "Actions". */
  section?: string;
  /** Shown at the right, such as a shortcut. */
  hint?: string;
  /** Extra words that find the item. */
  keywords?: string;
  disabled?: boolean;
  /** Why a disabled item cannot be picked; shown in place of the hint. */
  disabledReason?: string;
}

/** How long typing must pause before `search` is asked. */
const SEARCH_PAUSE_MS = 150;

/** Lower is better; null means no match. */
function rank(item: PaletteItem, words: string[]): number | null {
  if (words.length === 0) return 0;
  const label = item.label.toLowerCase();
  const all = `${label} ${(item.keywords ?? "").toLowerCase()} ${(item.section ?? "").toLowerCase()}`;
  if (!words.every((w) => all.includes(w))) return null;
  const first = words[0] ?? "";
  if (label.startsWith(first)) return 0;
  if (label.split(/[\s:,]+/).some((part) => part.startsWith(first))) return 1;
  if (label.includes(first)) return 2;
  return 3;
}

/**
 * Ctrl+K: reach any tool, action, project or setting by typing. A dialog with
 * a combobox and a grouped listbox. Items that can't be used now are listed
 * with the reason and can't be picked, so the palette never offers a tool
 * that isn't ready.
 */
export function CommandPalette(props: {
  items: PaletteItem[];
  onPick: (id: string) => void;
  onClose: () => void;
  /** Items made from the query itself, such as a history search; listed last. */
  extra?: (query: string) => PaletteItem[];
  /**
   * Items looked up for the query, such as matching history, listed after
   * `extra`. Asked once typing pauses; an answer for an older query is dropped.
   * Keep the function stable (useCallback), or every render asks again.
   */
  search?: (query: string) => Promise<PaletteItem[]>;
}) {
  const [q, setQ] = useState("");
  const [found, setFound] = useState<{ query: string; items: PaletteItem[] }>({ query: "", items: [] });
  const [i, setI] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const ranked = props.items
    .map((item, order) => ({ item, order, score: rank(item, words) }))
    .filter((r): r is { item: PaletteItem; order: number; score: number } => r.score !== null);
  // With a query, best match first; without one, in the order given.
  if (words.length > 0) ranked.sort((a, b) => a.score - b.score || a.order - b.order);
  const { search } = props;
  const query = q.trim();
  useEffect(() => {
    if (search === undefined || query.length === 0) return;
    let live = true;
    const timer = window.setTimeout(() => {
      search(query).then(
        (items) => {
          if (live) setFound({ query, items });
        },
        () => {
          if (live) setFound({ query, items: [] });
        },
      );
    }, SEARCH_PAUSE_MS);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [search, query]);
  const looked = found.query === query && query.length > 0 ? found.items : [];
  const shown = [...ranked.map((r) => r.item), ...(props.extra?.(query) ?? []), ...looked];
  const selectable = shown.map((it, idx) => (it.disabled === true ? -1 : idx)).filter((x) => x >= 0);

  // Remember who had focus so closing the dialog puts it back (WAI-ARIA dialog practice).
  const opener = useRef<Element | null>(null);
  useEffect(() => {
    opener.current = document.activeElement;
    inputRef.current?.focus();
    return () => {
      if (opener.current instanceof HTMLElement && opener.current.isConnected) opener.current.focus();
    };
  }, []);
  const active = selectable.includes(i) ? i : (selectable[0] ?? -1);
  const activeItem = active >= 0 ? shown[active] : undefined;

  useEffect(() => {
    if (activeItem === undefined) return;
    const el = document.getElementById(`pal-${activeItem.id}`);
    if (el instanceof HTMLElement && typeof el.scrollIntoView === "function") el.scrollIntoView({ block: "nearest" });
  }, [activeItem]);

  const step = (delta: number) => {
    if (selectable.length === 0) return;
    const at = selectable.indexOf(active);
    const next = selectable[Math.min(selectable.length - 1, Math.max(0, at + delta))];
    if (next !== undefined) setI(next);
  };

  // Group consecutive items by section, keeping the ranked order inside each.
  const sections: Array<{ name: string; entries: Array<{ item: PaletteItem; idx: number }> }> = [];
  shown.forEach((item, idx) => {
    const name = item.section ?? "Go to";
    let group = sections.find((s) => s.name === name);
    if (group === undefined) {
      group = { name, entries: [] };
      sections.push(group);
    }
    group.entries.push({ item, idx });
  });

  return (
    <div
      className="palette-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) props.onClose();
      }}
    >
      <div className="palette" role="dialog" aria-modal="true" aria-label="Go to">
        <input
          ref={inputRef}
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-list"
          aria-activedescendant={activeItem ? `pal-${activeItem.id}` : undefined}
          aria-label="Go to"
          aria-autocomplete="list"
          placeholder="Go to a tool, action, project or setting…"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setI(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") props.onClose();
            else if (e.key === "ArrowDown") {
              e.preventDefault();
              step(1);
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              step(-1);
            } else if (e.key === "PageDown" || e.key === "PageUp") {
              e.preventDefault();
              step(e.key === "PageDown" ? 8 : -8);
            } else if (e.key === "Enter" && activeItem) {
              e.preventDefault();
              props.onPick(activeItem.id);
            } else if (e.key === "Tab") {
              // The input is the dialog's only control.
              e.preventDefault();
            }
          }}
        />
        <ul id="palette-list" role="listbox" aria-label="Results">
          {sections.map((section, sectionIdx) => (
            <li key={section.name} role="presentation">
              <div className="palette-section" id={`pal-sec-${sectionIdx}`} role="presentation">
                {section.name}
              </div>
              <ul role="group" aria-labelledby={`pal-sec-${sectionIdx}`}>
                {section.entries.map(({ item: it, idx }) => (
                  <li
                    key={it.id}
                    id={`pal-${it.id}`}
                    role="option"
                    aria-selected={idx === active}
                    aria-disabled={it.disabled === true ? true : undefined}
                    onMouseMove={() => {
                      if (it.disabled !== true && idx !== active) setI(idx);
                    }}
                    onClick={() => {
                      if (it.disabled !== true) props.onPick(it.id);
                    }}
                  >
                    <Icon name={it.icon} />
                    <span className="grow">{visibleName(it.label)}</span>
                    {it.disabled === true && it.disabledReason !== undefined ? (
                      <span className="muted">{it.disabledReason}</span>
                    ) : (
                      it.hint !== undefined && <span className="kbd">{it.hint}</span>
                    )}
                  </li>
                ))}
              </ul>
            </li>
          ))}
          {shown.length === 0 && (
            <li role="presentation" className="muted palette-empty">
              Nothing matches “{q.trim()}”.
            </li>
          )}
        </ul>
      </div>
    </div>
  );
}
