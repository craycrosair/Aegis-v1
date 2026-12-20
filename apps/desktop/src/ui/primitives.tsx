// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { KiroMascot } from "../kiro/KiroMascot";
import type { KiroMood } from "../kiro/mascot";
import { Icon, type IconName } from "./Icon";
import { usePreferences } from "./preferences";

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
   * Kiro in place of the icon, for the few screens that wait on the world
   * (traffic, findings) rather than on a form the operator fills in.
   */
  kiro?: KiroMood;
}) {
  const Heading = props.level === 2 ? "h2" : "h3";
  return (
    <div className="empty">
      {props.kiro !== undefined ? (
        <div className="empty-kiro">
          <KiroMascot mood={props.kiro} size={56} />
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
  direction: "row" | "column";
  initial?: number;
  min?: number;
  label: string;
  a: ReactNode;
  b: ReactNode;
}) {
  const { direction, min = 15 } = props;
  const rootRef = useRef<HTMLDivElement>(null);
  const [pct, setPct] = useState(props.initial ?? 50);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    rootRef.current?.style.setProperty("--split-size", `${pct}%`);
    // Only the first paint: later changes go through apply().
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const apply = (value: number) => {
    const clamped = Math.min(100 - min, Math.max(min, value));
    setPct(clamped);
    rootRef.current?.style.setProperty("--split-size", `${clamped}%`);
  };

  const fromPointer = (clientX: number, clientY: number) => {
    const rect = rootRef.current?.getBoundingClientRect();
    if (!rect) return;
    apply(
      direction === "row"
        ? ((clientX - rect.left) / rect.width) * 100
        : ((clientY - rect.top) / rect.height) * 100,
    );
  };

  const onKey = (event: KeyboardEvent) => {
    const back = direction === "row" ? "ArrowLeft" : "ArrowUp";
    const fwd = direction === "row" ? "ArrowRight" : "ArrowDown";
    if (event.key === back) apply(pct - 2);
    else if (event.key === fwd) apply(pct + 2);
    else if (event.key === "Home") apply(min);
    else if (event.key === "End") apply(100 - min);
    else return;
    event.preventDefault();
  };

  return (
    <div
      ref={rootRef}
      className="split"
      data-dir={direction}
    >
      <div className="split-a">{props.a}</div>
      <div
        className="splitter"
        role="separator"
        tabIndex={0}
        aria-label={props.label}
        aria-orientation={direction === "row" ? "vertical" : "horizontal"}
        aria-valuemin={min}
        aria-valuemax={100 - min}
        aria-valuenow={Math.round(pct)}
        data-active={dragging}
        onKeyDown={onKey}
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture(e.pointerId);
          setDragging(true);
        }}
        onPointerMove={(e) => {
          if (dragging) fromPointer(e.clientX, e.clientY);
        }}
        onPointerUp={() => setDragging(false)}
        onPointerCancel={() => setDragging(false)}
      />
      <div className="split-b">{props.b}</div>
    </div>
  );
}
