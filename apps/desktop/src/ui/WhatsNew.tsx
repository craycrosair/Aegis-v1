// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// "What's new", shown once after an upgrade. Each line names a change that
// docs/releases/<version>/VALIDATION.md marks releasable, or a fix from the
// owner's test that is in the release, in plain words. A fresh install sees
// nothing: there is nothing new to someone who never used the last version.
import { useEffect, useRef } from "react";
import { STORAGE_KEY } from "./preferences";

/** Where the last release whose notes were shown is kept, as "major.minor.patch" (0.12.0 kept "major.minor"). */
export const WHATS_NEW_KEY = "aegis.whatsnew.v1";

export interface WhatsNewItem {
  title: string;
  text: string;
}

export const WHATS_NEW: { release: string; items: WhatsNewItem[]; fixed: string } = {
  release: "0.12.1",
  items: [
    {
      title: "Plain ws:// WebSockets are recorded",
      text: "A browser opens a ws:// WebSocket through a tunnel that Aegis used to pass on unread. Its messages now show in History and can be held in Intercept, as wss:// ones already were.",
    },
    {
      title: "Your agents start in Aelo",
      text: "Where the agent sandbox could not set up its own network for a normal user, Aelo could not start Claude Code or Gemini CLI. It now can. Check the sandbox from Aelo's options under Your agents.",
    },
    {
      title: "Repeater follows redirects",
      text: "Follow redirect sends the next request again. Each hop is checked against the scope and paced like any other send.",
    },
    {
      title: "Fixed issues can close",
      text: "A rescan closes an issue only when its answers show the problem is gone, and says why when they cannot. SQL error and path traversal issues are yours to close. Mark as fixed records your own check; a new finding opens the issue again.",
    },
    {
      title: "Tunnels show their host once",
      text: "CONNECT rows no longer show their host twice in History, the site map, HAR or Burp XML. Projects from 0.12.0 are repaired when they open.",
    },
    {
      title: "Aelo's panel",
      text: "Scrolling a long chat stays inside the panel, requests that wait for your approval are pinned under the conversation, and answers are formatted. The chat is kept only while Aegis is open.",
    },
    {
      title: "Agents see only their project",
      text: "An agent you start in Aelo reads only the project it was started in and changes no sharing. Allow cloud models now covers your own agents too.",
    },
  ],
  fixed:
    "Also fixed, from a review of 22 December: active scans of requests recorded over HTTP/2, held messages kept when an HTTP/2 server closes, a scan or attack that could not be stopped, Intruder markers in multi-line bodies, Repeater edits kept during a send, the preview box height, and the proxy starting again when you come back to a project.",
};

/** A version as major, minor and patch; a missing patch, as 0.12.0 stored it, reads as 0. */
function parts(version: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)(?:\.(\d+))?/.exec(version);
  return m === null ? null : [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)];
}

function atLeast(a: string, b: string): boolean {
  const x = parts(a);
  const y = parts(b);
  if (x === null || y === null) return false;
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return (x[i] ?? 0) > (y[i] ?? 0);
  }
  return true;
}

function store(): Storage | null {
  try {
    return typeof window !== "undefined" ? window.localStorage : null;
  } catch {
    return null;
  }
}

/**
 * Whether to show the notes to the app at `appVersion`. Only for the release
 * they describe, only once, and only to someone who used Aegis before: their
 * saved preferences or projects show that. A fresh install is marked as having
 * seen them, so a later start does not show them either.
 */
export function shouldShowWhatsNew(appVersion: string, hasProjects: boolean): boolean {
  // Only the release these notes are for: not before it, nor after it.
  if (!atLeast(appVersion, WHATS_NEW.release) || !atLeast(WHATS_NEW.release, appVersion)) return false;
  const s = store();
  if (s === null) return false;
  const seen = s.getItem(WHATS_NEW_KEY);
  if (seen !== null && atLeast(seen, WHATS_NEW.release)) return false;
  const usedBefore = hasProjects || s.getItem(STORAGE_KEY) !== null;
  if (!usedBefore) {
    markWhatsNewSeen();
    return false;
  }
  return true;
}

export function markWhatsNewSeen(): void {
  try {
    store()?.setItem(WHATS_NEW_KEY, WHATS_NEW.release);
  } catch {
    // Storage full or blocked: the notes may show again next start, which is harmless.
  }
}

export function WhatsNewSheet({ onClose }: { onClose: () => void }) {
  const sheetRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const opener = useRef<Element | null>(null);
  useEffect(() => {
    opener.current = document.activeElement;
    // The notes themselves, not Got it: that button is at their end, and in a
    // low window focusing it would open them scrolled past their start. From
    // here the arrow keys and Page Down read on, and Tab goes to Got it.
    sheetRef.current?.focus();
    return () => {
      if (opener.current instanceof HTMLElement && opener.current.isConnected) opener.current.focus();
    };
  }, []);
  return (
    <div
      className="palette-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={sheetRef}
        tabIndex={-1}
        className="sheet whats-new"
        role="dialog"
        aria-modal="true"
        aria-labelledby="whats-new-title"
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.stopPropagation();
            onClose();
          } else if (e.key === "Tab") {
            // The notes and one control: keep focus inside the dialog.
            e.preventDefault();
            (document.activeElement === closeRef.current ? sheetRef : closeRef).current?.focus();
          }
        }}
      >
        <div className="sheet-head">
          <h2 id="whats-new-title">New in Aegis {WHATS_NEW.release}</h2>
        </div>
        <ul className="whats-new-list">
          {WHATS_NEW.items.map((item) => (
            <li key={item.title}>
              <strong>{item.title}</strong>
              <p>{item.text}</p>
            </li>
          ))}
        </ul>
        <p className="muted whats-new-fixed">{WHATS_NEW.fixed}</p>
        <div className="whats-new-actions">
          <button ref={closeRef} type="button" className="btn btn-primary" onClick={onClose}>
            Got it
          </button>
        </div>
      </div>
    </div>
  );
}
