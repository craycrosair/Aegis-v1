// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// What the operator is looking at, kept for Kiro. Tools report what they show;
// the panel reads it when a message is sent. Nothing here leaves the window
// unless the operator sends a message.
import { createContext, useContext, useEffect, useMemo, useRef, type ReactNode } from "react";

export interface ToolFocus {
  exchange_id: number | null;
  request_text: string | null;
  target: string | null;
}

const EMPTY: ToolFocus = { exchange_id: null, request_text: null, target: null };

interface FocusStore {
  read: () => ToolFocus;
  report: (focus: Partial<ToolFocus>) => void;
}

const FocusContext = createContext<FocusStore | null>(null);

export function KiroFocusProvider({ children }: { children: ReactNode }) {
  const current = useRef<ToolFocus>(EMPTY);
  const store = useMemo<FocusStore>(
    () => ({
      read: () => current.current,
      report: (focus) => {
        current.current = { ...current.current, ...focus };
      },
    }),
    [],
  );
  return <FocusContext.Provider value={store}>{children}</FocusContext.Provider>;
}

/** The latest focus; a fixed function, safe to call at any time. */
export function useReadFocus(): () => ToolFocus {
  const store = useContext(FocusContext);
  return store?.read ?? (() => EMPTY);
}

/**
 * Reports what a tool shows while it is mounted. The fields it set are
 * cleared when it unmounts, so Kiro never sees a stale selection.
 */
export function useReportFocus(focus: Partial<ToolFocus>): void {
  const store = useContext(FocusContext);
  const { exchange_id, request_text, target } = focus;
  useEffect(() => {
    if (store === null) return;
    const partial: Partial<ToolFocus> = {};
    if (exchange_id !== undefined) partial.exchange_id = exchange_id;
    if (request_text !== undefined) partial.request_text = request_text;
    if (target !== undefined) partial.target = target;
    store.report(partial);
    return () => {
      const cleared: Partial<ToolFocus> = {};
      for (const key of Object.keys(partial) as Array<keyof ToolFocus>) cleared[key] = null;
      store.report(cleared);
    };
  }, [store, exchange_id, request_text, target]);
}
