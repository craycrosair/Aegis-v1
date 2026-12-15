// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// A menu button in the WAI-ARIA menu-button pattern: Enter, Space or Down opens
// it on the first item, Up on the last; arrows, Home, End and a typed letter
// move; Enter runs an item; Escape and Tab close it and focus goes back to the
// button.
import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Icon } from "./Icon";

export interface MenuItem {
  id: string;
  label: string;
  /** Shown beside the label, such as a shortcut. */
  hint?: string;
  disabled?: boolean;
  /** Why it is disabled, read out with the item. */
  disabledReason?: string;
  onSelect: () => void;
}

export function MenuButton(props: {
  label: string;
  items: MenuItem[];
  /** Content of the button; the label is used when absent. */
  children?: ReactNode;
  className?: string;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLUListElement>(null);
  const itemRefs = useRef<Array<HTMLLIElement | null>>([]);
  const menuId = useId();

  const enabled = props.items
    .map((item, i) => (item.disabled === true ? -1 : i))
    .filter((i) => i >= 0);

  useEffect(() => {
    if (open) itemRefs.current[active]?.focus();
  }, [open, active]);

  useEffect(() => {
    if (!open) return;
    const onDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (!menuRef.current?.contains(target) && !buttonRef.current?.contains(target)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  const openAt = (index: number | undefined) => {
    if (index === undefined) return;
    setActive(index);
    setOpen(true);
  };

  const close = (refocus: boolean) => {
    setOpen(false);
    if (refocus) buttonRef.current?.focus();
  };

  const run = (item: MenuItem) => {
    if (item.disabled === true) return;
    close(true);
    item.onSelect();
  };

  const move = (delta: number) => {
    const at = enabled.indexOf(active);
    const next = enabled[(at + delta + enabled.length) % enabled.length];
    if (next !== undefined) setActive(next);
  };

  const onButtonKey = (event: KeyboardEvent) => {
    if (event.key === "ArrowDown" || event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      openAt(enabled[0]);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      openAt(enabled[enabled.length - 1]);
    }
  };

  const onMenuKey = (event: KeyboardEvent) => {
    if (event.key === "ArrowDown") move(1);
    else if (event.key === "ArrowUp") move(-1);
    else if (event.key === "Home" && enabled[0] !== undefined) setActive(enabled[0]);
    else if (event.key === "End" && enabled.length > 0) setActive(enabled[enabled.length - 1] ?? 0);
    else if (event.key === "Escape") close(true);
    else if (event.key === "Tab") {
      setOpen(false);
      return;
    } else if (event.key === "Enter" || event.key === " ") {
      const item = props.items[active];
      if (item) run(item);
    } else if (event.key.length === 1 && /\S/.test(event.key)) {
      const letter = event.key.toLowerCase();
      const start = enabled.indexOf(active);
      const order = [...enabled.slice(start + 1), ...enabled.slice(0, start + 1)];
      const hit = order.find((i) => props.items[i]?.label.toLowerCase().startsWith(letter));
      if (hit !== undefined) setActive(hit);
    } else return;
    event.preventDefault();
  };

  return (
    <div className="menu-wrap">
      <button
        ref={buttonRef}
        type="button"
        className={props.className ?? "btn btn-sm"}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        disabled={props.disabled === true || enabled.length === 0}
        onClick={() => (open ? close(false) : openAt(enabled[0]))}
        onKeyDown={onButtonKey}
      >
        {props.children ?? props.label}
        <Icon name="chevronDown" size={12} />
      </button>
      {open && (
        <ul ref={menuRef} id={menuId} role="menu" aria-label={props.label} className="menu" onKeyDown={onMenuKey}>
          {props.items.map((item, i) => (
            <li
              key={item.id}
              ref={(el) => {
                itemRefs.current[i] = el;
              }}
              role="menuitem"
              tabIndex={-1}
              aria-disabled={item.disabled === true ? true : undefined}
              aria-description={item.disabled === true ? item.disabledReason : undefined}
              className={i === active ? "menu-item is-active" : "menu-item"}
              onMouseMove={() => {
                if (item.disabled !== true && i !== active) setActive(i);
              }}
              onClick={() => run(item)}
            >
              <span className="grow">{item.label}</span>
              {item.hint !== undefined && <span className="kbd">{item.hint}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
