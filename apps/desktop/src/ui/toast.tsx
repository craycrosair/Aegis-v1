// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Short notices about something that just happened away from the operator's
// focus, such as a Send to that failed after the tool closed. A success leaves
// by itself; an error stays until it is dismissed, so it cannot be missed.
import { useEffect, useSyncExternalStore } from "react";
import { visibleText } from "../tools/text";
import { Icon } from "./Icon";

export type ToastTone = "ok" | "error" | "info";

export interface Toast {
  id: number;
  tone: ToastTone;
  message: string;
}

/** How long a success or info notice stays on screen. */
export const TOAST_TIMEOUT_MS = 5000;
const MAX_TOASTS = 4;

let toasts: Toast[] = [];
let nextId = 1;
const listeners = new Set<() => void>();

function emit() {
  for (const listener of listeners) listener();
}

export function notify(tone: ToastTone, message: string): number {
  const id = nextId++;
  toasts = [...toasts, { id, tone, message }].slice(-MAX_TOASTS);
  emit();
  return id;
}

export function dismissToast(id: number): void {
  const before = toasts.length;
  toasts = toasts.filter((t) => t.id !== id);
  if (toasts.length !== before) emit();
}

/** For tests. */
export function clearToasts(): void {
  toasts = [];
  emit();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

const snapshot = () => toasts;

function ToastItem({ toast }: { toast: Toast }) {
  useEffect(() => {
    if (toast.tone === "error") return;
    const timer = window.setTimeout(() => dismissToast(toast.id), TOAST_TIMEOUT_MS);
    return () => window.clearTimeout(timer);
  }, [toast.id, toast.tone]);
  return (
    <li className={`toast toast-${toast.tone}`}>
      <Icon name={toast.tone === "error" ? "alert" : toast.tone === "ok" ? "check" : "info"} />
      <span className="grow">{visibleText(toast.message)}</span>
      <button
        type="button"
        className="btn btn-ghost btn-sm btn-icon"
        aria-label="Dismiss notice"
        onClick={() => dismissToast(toast.id)}
      >
        <Icon name="close" size={14} />
      </button>
    </li>
  );
}

/**
 * Two live regions, so errors are announced at once and other notices wait
 * for a pause. Both stay in the page while empty, which screen readers need
 * to announce what is added later.
 */
export function ToastRegion() {
  const list = useSyncExternalStore(subscribe, snapshot, snapshot);
  const errors = list.filter((t) => t.tone === "error");
  const others = list.filter((t) => t.tone !== "error");
  return (
    <div className="toast-region">
      <ul aria-live="assertive" aria-label="Errors" className="toast-list">
        {errors.map((t) => (
          <ToastItem key={t.id} toast={t} />
        ))}
      </ul>
      <ul aria-live="polite" aria-label="Notices" className="toast-list">
        {others.map((t) => (
          <ToastItem key={t.id} toast={t} />
        ))}
      </ul>
    </div>
  );
}
