// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Menus in the WAI-ARIA menu pattern. MenuButton opens from its button: Enter,
// Space or Down open it on the first item, Up on the last. ContextMenu opens at
// a point, for a table row's Shift+F10, Menu key or right-click. In both,
// arrows, Home, End and a typed letter move; Enter or Space runs an item;
// Escape closes and returns focus to where it came from; Tab closes.
import {
  useEffect,
  useId,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { Icon } from "./Icon";
import { visibleText } from "../tools/text";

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

function enabledIndexes(items: MenuItem[]): number[] {
  return items.map((item, i) => (item.disabled === true ? -1 : i)).filter((i) => i >= 0);
}

/**
 * The open list of a menu. Takes focus on its active item; `onClose(true)`
 * means focus should go back to the opener (Escape, or an item ran).
 */
function MenuList(props: {
  id?: string;
  label: string;
  items: MenuItem[];
  initial: number;
  onClose: (refocus: boolean) => void;
  /** Elements whose clicks do not count as clicking outside. */
  inside?: () => Array<Node | null>;
  className?: string;
  style?: CSSProperties;
}) {
  const { items, onClose, inside } = props;
  const [active, setActive] = useState(props.initial);
  const menuRef = useRef<HTMLUListElement>(null);
  const itemRefs = useRef<Array<HTMLLIElement | null>>([]);
  const enabled = enabledIndexes(items);

  useEffect(() => {
    itemRefs.current[active]?.focus();
  }, [active]);

  useEffect(() => {
    const onDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (menuRef.current?.contains(target)) return;
      if ((inside?.() ?? []).some((el) => el?.contains(target))) return;
      onClose(false);
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [onClose, inside]);

  const run = (item: MenuItem) => {
    if (item.disabled === true) return;
    onClose(true);
    item.onSelect();
  };

  const move = (delta: number) => {
    const at = enabled.indexOf(active);
    const next = enabled[(at + delta + enabled.length) % enabled.length];
    if (next !== undefined) setActive(next);
  };

  const onKey = (event: KeyboardEvent) => {
    if (event.key === "ArrowDown") move(1);
    else if (event.key === "ArrowUp") move(-1);
    else if (event.key === "Home" && enabled[0] !== undefined) setActive(enabled[0]);
    else if (event.key === "End" && enabled.length > 0) setActive(enabled[enabled.length - 1] ?? 0);
    else if (event.key === "Escape") onClose(true);
    else if (event.key === "Tab") {
      onClose(false);
      return;
    } else if (event.key === "Enter" || event.key === " ") {
      const item = items[active];
      if (item) run(item);
    } else if (event.key.length === 1 && /\S/.test(event.key)) {
      const letter = event.key.toLowerCase();
      const start = enabled.indexOf(active);
      const order = [...enabled.slice(start + 1), ...enabled.slice(0, start + 1)];
      const hit = order.find((i) => items[i]?.label.toLowerCase().startsWith(letter));
      if (hit !== undefined) setActive(hit);
    } else return;
    // Keys used by the menu stay in the menu (a table behind it must not move).
    event.preventDefault();
    event.stopPropagation();
  };

  return (
    <ul
      ref={menuRef}
      id={props.id}
      role="menu"
      aria-label={props.label}
      className={props.className ?? "menu"}
      style={props.style}
      onKeyDown={onKey}
    >
      {items.map((item, i) => (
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
          <span className="grow">{visibleText(item.label)}</span>
          {item.hint !== undefined && <span className="kbd">{item.hint}</span>}
        </li>
      ))}
    </ul>
  );
}

export function MenuButton(props: {
  label: string;
  items: MenuItem[];
  /** Content of the button; the label is used when absent. */
  children?: ReactNode;
  className?: string;
  disabled?: boolean;
}) {
  const [openAt, setOpenAt] = useState<number | null>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuId = useId();
  const enabled = enabledIndexes(props.items);
  const open = openAt !== null;

  const show = (index: number | undefined) => {
    if (index !== undefined) setOpenAt(index);
  };

  const onButtonKey = (event: KeyboardEvent) => {
    if (event.key === "ArrowDown" || event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      show(enabled[0]);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      show(enabled[enabled.length - 1]);
    }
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
        onClick={() => (open ? setOpenAt(null) : show(enabled[0]))}
        onKeyDown={onButtonKey}
      >
        {props.children ?? props.label}
        <Icon name="chevronDown" size={12} />
      </button>
      {openAt !== null && (
        <MenuList
          id={menuId}
          label={props.label}
          items={props.items}
          initial={openAt}
          inside={() => [buttonRef.current]}
          onClose={(refocus) => {
            setOpenAt(null);
            if (refocus) buttonRef.current?.focus();
          }}
        />
      )}
    </div>
  );
}

/** Where a context menu opens, in viewport pixels. */
export interface MenuPoint {
  x: number;
  y: number;
}

/**
 * A menu at a point on the screen, kept inside the window. Closing it, by
 * Escape, an item or a click elsewhere, calls `onClose`; `refocus` is true when
 * focus should go back to what opened it.
 */
export function ContextMenu(props: {
  label: string;
  items: MenuItem[];
  at: MenuPoint;
  onClose: (refocus: boolean) => void;
}) {
  const enabled = enabledIndexes(props.items);
  // The menu is at most 240px wide; flip it left or up when it would leave the
  // window. Its height is one control per item plus padding.
  const width = 240;
  const height = props.items.length * 32 + 16;
  const x = Math.max(4, Math.min(props.at.x, window.innerWidth - width - 4));
  const y = props.at.y + height > window.innerHeight ? Math.max(4, props.at.y - height) : props.at.y;
  if (enabled[0] === undefined) return null;
  return (
    <MenuList
      label={props.label}
      items={props.items}
      initial={enabled[0]}
      onClose={props.onClose}
      className="menu menu-context"
      style={{ left: x, top: y }}
    />
  );
}
