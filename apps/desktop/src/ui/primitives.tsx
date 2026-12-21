// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { AeloMascot } from "../aelo/AeloMascot";
import type { AeloMood } from "../aelo/mascot";
import { Icon, type IconName } from "./Icon";
import { BREAKPOINTS, useElementWidth } from "./layout";
import { rememberSplit, usePreferences } from "./preferences";

/**
 * A short explanation next to the controls it explains. Part of the Guidance
 * layer: hidden when guidance is off, and never the only way to learn
 * something a control needs.
 */
export function Hint({ title, children }: { title?: string; children: ReactNode }) {
  const { guidance } = usePreferences();
  if (!guidance) return null;
  return (
    <div className="hint" role="group" aria-label="Guidance">
      <Icon name="info" />
      <div>
        {title !== undefined && <strong>{title} </strong>}
        {children}
      </div>
    </div>
  );
}

export function EmptyState(props: {
  icon: IconName;
  title: string;
  children: ReactNode;
  actions?: ReactNode;
  /** Heading level; pick the one that follows the heading above it. */
  level?: 2 | 3;
  /**
   * Aelo in place of the icon, for the few screens that wait on the world
   * (traffic, findings) rather than on a form the operator fills in.
   */
  aelo?: AeloMood;
}) {
  const Heading = props.level === 2 ? "h2" : "h3";
  return (
    <div className="empty">
      {props.aelo !== undefined ? (
        <div className="empty-aelo">
          <AeloMascot mood={props.aelo} size={56} />
        </div>
      ) : (
        <div className="empty-mark">
          <Icon name={props.icon} size={22} />
        </div>
      )}
      <Heading>{props.title}</Heading>
      <p>{props.children}</p>
      {props.actions !== undefined && <div className="empty-actions">{props.actions}</div>}
    </div>
  );
}

export interface TabDef {
  id: string;
  label: string;
}

/** Tabs with the arrow-key behaviour of the WAI-ARIA tabs pattern. */
export function Tabs(props: {
  tabs: TabDef[];
  active: string;
  onChange: (id: string) => void;
  label: string;
}) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const onKey = (event: KeyboardEvent, index: number) => {
    const last = props.tabs.length - 1;
    let next: number;
    if (event.key === "ArrowRight") next = index === last ? 0 : index + 1;
    else if (event.key === "ArrowLeft") next = index === 0 ? last : index - 1;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = last;
    else return;
    event.preventDefault();
    const target = props.tabs[next];
    if (target === undefined) return;
    props.onChange(target.id);
    refs.current[next]?.focus();
  };
  return (
    <div className="tabs" role="tablist" aria-label={props.label}>
      {props.tabs.map((tab, i) => (
        <button
          key={tab.id}
          ref={(el) => {
            refs.current[i] = el;
          }}
          type="button"
          role="tab"
          className="tab"
          id={`tab-${tab.id}`}
          aria-selected={props.active === tab.id}
          aria-controls={props.active === tab.id ? `panel-${tab.id}` : undefined}
          tabIndex={props.active === tab.id ? 0 : -1}
          onClick={() => props.onChange(tab.id)}
          onKeyDown={(e) => onKey(e, i)}
        >
          {tab.label}
        </button>
      ))}
    </div>
  );
}

/**
 * Two panes with a draggable, keyboard-operable divider. The size is a CSS
 * variable set through the DOM, so the strict style-src CSP is not involved.
 */
export function SplitPane(props: {
  /**
   * "auto" stands the panes side by side once the split is at least `rowFrom`
   * pixels wide, and stacks them below that (ui/layout.ts).
   */
  direction: "row" | "column" | "auto";
  /** Width from which an "auto" split stands side by side. */
  rowFrom?: number;
  initial?: number;
  min?: number;
  max?: number;
  label: string;
  /** Keeps the position in preferences under this id (per direction). */
  id?: string;
  a: ReactNode;
  /** Null collapses the split: the first pane takes all the room, with no splitter. */
  b: ReactNode | null;
}) {
  const { min = 15 } = props;
  const max = props.max ?? 100 - min;
  const initial = props.initial ?? 50;
  const prefs = usePreferences();
  const [rootRef, width] = useElementWidth<HTMLDivElement>();
  const direction: "row" | "column" =
    props.direction === "auto"
      ? width !== null && width >= (props.rowFrom ?? BREAKPOINTS.compact)
        ? "row"
        : "column"
      : props.direction;
  const key = props.id === undefined ? null : `${props.id}.${direction}`;
  const stored = key === null ? undefined : prefs.splits[key];
  const [local, setLocal] = useState<number | null>(null);
  const pct = Math.min(max, Math.max(min, local ?? stored ?? initial));
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    rootRef.current?.style.setProperty("--split-size", `${pct}%`);
  }, [pct, rootRef]);

  const apply = (value: number, keep: boolean) => {
    const clamped = Math.round(Math.min(max, Math.max(min, value)) * 10) / 10;
    if (keep && key !== null) {
      // Kept in preferences, so a Reset layout elsewhere moves it back.
      rememberSplit(key, clamped);
      setLocal(null);
    } else {
      setLocal(clamped);
    }
  };

  const fromPointer = (clientX: number, clientY: number) => {
    const rect = rootRef.current?.getBoundingClientRect();
    if (!rect || rect.width === 0 || rect.height === 0) return;
    apply(
      direction === "row"
        ? ((clientX - rect.left) / rect.width) * 100
        : ((clientY - rect.top) / rect.height) * 100,
      false,
    );
  };

  const onKey = (event: KeyboardEvent) => {
    const back = direction === "row" ? "ArrowLeft" : "ArrowUp";
    const fwd = direction === "row" ? "ArrowRight" : "ArrowDown";
    const step = event.shiftKey ? 10 : 2;
    if (event.key === back) apply(pct - step, true);
    else if (event.key === fwd) apply(pct + step, true);
    else if (event.key === "Home") apply(min, true);
    else if (event.key === "End") apply(max, true);
    else if (event.key === "Enter") apply(initial, true);
    else return;
    event.preventDefault();
  };

  if (props.b === null) {
    return (
      <div ref={rootRef} className="split split-single" data-dir={direction}>
        <div className="split-a">{props.a}</div>
      </div>
    );
  }

  return (
    <div ref={rootRef} className="split" data-dir={direction}>
      <div className="split-a">{props.a}</div>
      <div
        className="splitter"
        role="separator"
        tabIndex={0}
        aria-label={props.label}
        aria-orientation={direction === "row" ? "vertical" : "horizontal"}
        aria-valuemin={min}
        aria-valuemax={max}
        aria-valuenow={Math.round(pct)}
        aria-valuetext={`${Math.round(pct)} percent`}
        aria-keyshortcuts="ArrowLeft ArrowRight ArrowUp ArrowDown Shift+ArrowLeft Shift+ArrowRight Home End Enter"
        title="Drag, or use the arrow keys. Enter or a double-click restores the default."
        data-active={dragging}
        onKeyDown={onKey}
        onDoubleClick={() => apply(initial, true)}
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture(e.pointerId);
          setDragging(true);
        }}
        onPointerMove={(e) => {
          if (dragging) fromPointer(e.clientX, e.clientY);
        }}
        onPointerUp={() => {
          setDragging(false);
          if (key !== null) {
            rememberSplit(key, pct);
            setLocal(null);
          }
        }}
        onPointerCancel={() => setDragging(false)}
      />
      <div className="split-b">{props.b}</div>
    </div>
  );
}
