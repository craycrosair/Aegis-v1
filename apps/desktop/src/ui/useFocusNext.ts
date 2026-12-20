// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// When a keyboard action replaces the control that had focus (Start proxy
// becomes Stop proxy, a moved rule changes rows), focus would fall back to
// the page and the operator would lose their place. A screen asks for the
// control that should take focus after its next render; the first match that
// is there and enabled gets it.
import { useEffect, useRef } from "react";

/** A selector for the control with this accessible name in `aria-label`. */
export function byLabel(name: string): string {
  return `[aria-label="${CSS.escape(name)}"]`;
}

export function useFocusNext<T extends HTMLElement>() {
  const root = useRef<T>(null);
  const wanted = useRef<string[] | null>(null);

  useEffect(() => {
    const selectors = wanted.current;
    if (selectors === null) return;
    wanted.current = null;
    const scope = root.current;
    if (scope === null) return;
    for (const selector of selectors) {
      const el = scope.querySelector<HTMLElement>(selector);
      if (el !== null && !(el as HTMLButtonElement).disabled) {
        el.focus();
        return;
      }
    }
  });

  /** Ask for focus on the first of these, in order, after the next render. */
  const focusNext = (...selectors: string[]) => {
    wanted.current = selectors;
  };
  return { root, focusNext };
}
