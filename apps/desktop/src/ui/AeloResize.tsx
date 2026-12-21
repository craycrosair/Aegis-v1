// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The Aelo panel's left edge: drag it, or focus it and use the arrow keys, to
// change the panel's width. The width is remembered on this machine.
import { useRef, type KeyboardEvent, type PointerEvent } from "react";
import { AELO_WIDTH_MAX, AELO_WIDTH_MIN, setPreference, usePreferences } from "./preferences";

const STEP = 16;

export function AeloResize() {
  const { aeloWidth } = usePreferences();
  const dragging = useRef(false);

  const widthAt = (clientX: number) =>
    Math.round(Math.min(AELO_WIDTH_MAX, Math.max(AELO_WIDTH_MIN, window.innerWidth - clientX)));

  const onKey = (event: KeyboardEvent) => {
    let next: number;
    if (event.key === "ArrowLeft") next = aeloWidth + STEP;
    else if (event.key === "ArrowRight") next = aeloWidth - STEP;
    else if (event.key === "Home") next = AELO_WIDTH_MIN;
    else if (event.key === "End") next = AELO_WIDTH_MAX;
    else return;
    event.preventDefault();
    setPreference("aeloWidth", next);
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
    document.documentElement.style.setProperty("--aelo-panel-width", `${widthAt(event.clientX)}px`);
  };

  const onPointerUp = (event: PointerEvent<HTMLDivElement>) => {
    if (!dragging.current) return;
    dragging.current = false;
    setPreference("aeloWidth", widthAt(event.clientX));
  };

  return (
    <div
      className="aelo-resize"
      role="separator"
      aria-orientation="vertical"
      aria-label="Aelo panel width"
      aria-valuemin={AELO_WIDTH_MIN}
      aria-valuemax={AELO_WIDTH_MAX}
      aria-valuenow={aeloWidth}
      aria-valuetext={`${aeloWidth} pixels`}
      tabIndex={0}
      onKeyDown={onKey}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerUp}
    />
  );
}
