// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useEffect, useRef, useState } from "react";
import { Icon, type IconName } from "./Icon";

export interface PaletteItem {
  id: string;
  label: string;
  icon: IconName;
  hint?: string;
  disabled?: boolean;
}

/** Ctrl+K: jump anywhere by typing. Keyboard-first for experts, a search box for everyone else. */
export function CommandPalette(props: {
  items: PaletteItem[];
  onPick: (id: string) => void;
  onClose: () => void;
}) {
  const [q, setQ] = useState("");
  const [i, setI] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const shown = props.items.filter(
    (it) => !it.disabled && it.label.toLowerCase().includes(q.trim().toLowerCase()),
  );
  // Remember who had focus so closing the dialog puts it back (WAI-ARIA dialog practice).
  const opener = useRef<Element | null>(null);
  useEffect(() => {
    opener.current = document.activeElement;
    inputRef.current?.focus();
    return () => {
      if (opener.current instanceof HTMLElement && opener.current.isConnected) opener.current.focus();
    };
  }, []);
  const active = Math.min(i, Math.max(0, shown.length - 1));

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
          aria-activedescendant={shown[active] ? `pal-${shown[active].id}` : undefined}
          aria-label="Go to"
          aria-autocomplete="list"
          placeholder="Go to…"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setI(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") props.onClose();
            else if (e.key === "ArrowDown") {
              e.preventDefault();
              setI(Math.min(shown.length - 1, active + 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setI(Math.max(0, active - 1));
            } else if (e.key === "Enter" && shown[active]) {
              props.onPick(shown[active].id);
            }
          }}
        />
        <ul id="palette-list" role="listbox" aria-label="Destinations">
          {shown.map((it, idx) => (
            <li
              key={it.id}
              id={`pal-${it.id}`}
              role="option"
              aria-selected={idx === active}
              onMouseMove={() => setI(idx)}
              onClick={() => props.onPick(it.id)}
            >
              <Icon name={it.icon} />
              <span className="grow">{it.label}</span>
              {it.hint !== undefined && <span className="muted">{it.hint}</span>}
            </li>
          ))}
          {shown.length === 0 && <li aria-disabled="true" className="muted">No match</li>}
        </ul>
      </div>
    </div>
  );
}
