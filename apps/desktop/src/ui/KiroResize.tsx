// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// The Kiro panel's left edge: drag it, or focus it and use the arrow keys, to
// change the panel's width. The width is remembered on this machine.
import { useRef, type KeyboardEvent, type PointerEvent } from "react";
import { KIRO_WIDTH_MAX, KIRO_WIDTH_MIN, setPreference, usePreferences } from "./preferences";

const STEP = 16;

export function KiroResize() {
  const { kiroWidth } = usePreferences();
  const dragging = useRef(false);

  const widthAt = (clientX: number) =>
    Math.round(Math.min(KIRO_WIDTH_MAX, Math.max(KIRO_WIDTH_MIN, window.innerWidth - clientX)));

  const onKey = (event: KeyboardEvent) => {
    let next: number;
    if (event.key === "ArrowLeft") next = kiroWidth + STEP;
    else if (event.key === "ArrowRight") next = kiroWidth - STEP;
    else if (event.key === "Home") next = KIRO_WIDTH_MIN;
    else if (event.key === "End") next = KIRO_WIDTH_MAX;
    else return;
    event.preventDefault();
    setPreference("kiroWidth", next);
  };

  const onPointerDown = (event: PointerEvent<HTMLDivElement>) => {
    if (event.button !== 0) return;
    dragging.current = true;
    event.currentTarget.setPointerCapture?.(event.pointerId);
    event.preventDefault();
  };

  const onPointerMove = (event: PointerEvent<HTMLDivElement>) => {
    if (!dragging.current) return;
    // Live feedback without writing storage on every move.
    document.documentElement.style.setProperty("--kiro-panel-width", `${widthAt(event.clientX)}px`);
  };

  const onPointerUp = (event: PointerEvent<HTMLDivElement>) => {
    if (!dragging.current) return;
    dragging.current = false;
    setPreference("kiroWidth", widthAt(event.clientX));
  };

  return (
    <div
      className="kiro-resize"
      role="separator"
      aria-orientation="vertical"
      aria-label="Kiro panel width"
      aria-valuemin={KIRO_WIDTH_MIN}
      aria-valuemax={KIRO_WIDTH_MAX}
      aria-valuenow={kiroWidth}
      aria-valuetext={`${kiroWidth} pixels`}
      tabIndex={0}
      onKeyDown={onKey}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerUp}
    />
  );
}
