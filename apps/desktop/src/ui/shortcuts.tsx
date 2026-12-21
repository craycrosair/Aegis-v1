// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The one list of global shortcuts. The shell's key handler, the shortcut
// sheet and the palette's hints all read it, so a shortcut can't be shown
// in one place and work differently in another.
import { useEffect, useRef } from "react";

export type ShortcutId =
  | "palette"
  | "kiro"
  | "tool"
  | "settings"
  | "back"
  | "sheet"
  | "textsize"
  | "close"
  | "rowmenu"
  | "run"
  | "change"
  | "quit";

export interface Shortcut {
  id: ShortcutId;
  keys: string[];
  label: string;
  group: "Navigation" | "Panels" | "Tools" | "Tables" | "Help";
  /** Works while typing in a text field. */
  inFields?: boolean;
}

export const SHORTCUTS: Shortcut[] = [
  { id: "palette", keys: ["Ctrl K"], label: "Open the command palette", group: "Navigation", inFields: true },
  { id: "tool", keys: ["Ctrl 1", "…", "Ctrl 9"], label: "Go to the tool in that place on the tool bar", group: "Navigation" },
  { id: "settings", keys: ["Ctrl ,"], label: "Open Settings", group: "Navigation" },
  { id: "back", keys: ["Alt ←"], label: "Go back to the previous tool", group: "Navigation" },
  { id: "kiro", keys: ["Ctrl L"], label: "Open or close Kiro", group: "Panels", inFields: true },
  { id: "close", keys: ["Esc"], label: "Close the open dialog, menu or panel", group: "Panels", inFields: true },
  { id: "run", keys: ["Ctrl Enter"], label: "Run the open tool's main action: send, forward, start, save or apply (Repeater, Intercept, Intruder, Crawl, Sequencer, WebSocket replay, Match and replace, Organizer, Decoder)", group: "Tools", inFields: true },
  { id: "change", keys: ["N", "P"], label: "Next or previous change, with the Comparer differences focused", group: "Tools" },
  { id: "rowmenu", keys: ["Shift F10", "Menu"], label: "Actions for the selected row (HTTP history, Logger)", group: "Tables" },
  { id: "textsize", keys: ["Ctrl +", "Ctrl -", "Ctrl 0"], label: "Larger text, smaller text, or back to 100%", group: "Panels", inFields: true },
  { id: "sheet", keys: ["Ctrl /", "F1"], label: "Show keyboard shortcuts", group: "Help", inFields: true },
  { id: "quit", keys: ["Ctrl Q"], label: "Quit Aegis: stops the proxy and passes on anything held in Intercept", group: "Navigation", inFields: true },
];

export function shortcutKeys(id: ShortcutId): string {
  const s = SHORTCUTS.find((x) => x.id === id);
  return s ? s.keys.join(" ") : "";
}

/** True when focus is in a place where plain keys type text. */
export function isTextField(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === "TEXTAREA" || tag === "SELECT") return true;
  if (tag !== "INPUT") return false;
  const type = (target as HTMLInputElement).type;
  return !["button", "checkbox", "radio", "submit", "reset", "range", "color", "file"].includes(type);
}

export type ShortcutAction =
  | { id: "palette" | "kiro" | "settings" | "back" | "sheet" | "quit" | "bigger" | "smaller" | "actualSize" }
  | { id: "tool"; index: number };

/** Maps a key press to a shortcut, or null when it is not one. */
export function matchShortcut(event: {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  target: EventTarget | null;
}): ShortcutAction | null {
  const mod = event.ctrlKey || event.metaKey;
  const inField = isTextField(event.target);
  if (event.key === "F1" && !mod && !event.altKey) return { id: "sheet" };
  if (event.altKey && !mod && !event.shiftKey && event.key === "ArrowLeft") {
    return inField ? null : { id: "back" };
  }
  if (!mod || event.altKey) return null;
  const key = event.key.toLowerCase();
  if (!event.shiftKey && key === "k") return { id: "palette" };
  if (!event.shiftKey && key === "l") return { id: "kiro" };
  if (!event.shiftKey && key === "q") return { id: "quit" };
  if (key === "/" || key === "?") return { id: "sheet" };
  // Text size, as in a browser; Ctrl + is Ctrl Shift = on many layouts.
  if (key === "=" || key === "+") return { id: "bigger" };
  if (!event.shiftKey && (key === "-" || key === "_")) return { id: "smaller" };
  if (!event.shiftKey && key === "0") return { id: "actualSize" };
  if (inField || event.shiftKey) return null;
  if (key === ",") return { id: "settings" };
  if (/^[1-9]$/.test(key)) return { id: "tool", index: Number(key) - 1 };
  return null;
}

/** The keyboard shortcut sheet: a modal dialog that lists every shortcut. */
export function ShortcutSheet({ onClose }: { onClose: () => void }) {
  const closeRef = useRef<HTMLButtonElement>(null);
  const opener = useRef<Element | null>(null);
  useEffect(() => {
    opener.current = document.activeElement;
    closeRef.current?.focus();
    return () => {
      if (opener.current instanceof HTMLElement && opener.current.isConnected) opener.current.focus();
    };
  }, []);
  const groups = ["Navigation", "Panels", "Tools", "Tables", "Help"] as const;
  return (
    <div
      className="palette-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="sheet"
        role="dialog"
        aria-modal="true"
        aria-labelledby="shortcut-sheet-title"
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.stopPropagation();
            onClose();
          } else if (e.key === "Tab") {
            // One control: keep focus inside the dialog.
            e.preventDefault();
            closeRef.current?.focus();
          }
        }}
      >
        <div className="sheet-head">
          <h2 id="shortcut-sheet-title">Keyboard shortcuts</h2>
          <button ref={closeRef} type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>
        <p className="muted">
          Letter and number shortcuts wait while you type in a field. Ctrl K, Ctrl L, Ctrl / and Esc
          work everywhere. Tables move with the arrow keys.
        </p>
        {groups.map((group) => (
          <section key={group} aria-labelledby={`sc-${group}`}>
            <h3 id={`sc-${group}`}>{group}</h3>
            <dl className="sheet-list">
              {SHORTCUTS.filter((s) => s.group === group).map((s) => (
                <div key={s.id} className="sheet-row">
                  <dt>
                    {s.keys.map((k) =>
                      k === "…" ? (
                        <span key={k}> to </span>
                      ) : (
                        <kbd key={k} className="kbd">
                          {k}
                        </kbd>
                      ),
                    )}
                  </dt>
                  <dd>{s.label}</dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </div>
  );
}
