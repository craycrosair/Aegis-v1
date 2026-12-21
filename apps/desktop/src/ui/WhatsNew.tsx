// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// "What's new", shown once after an upgrade. Each line names a change that
// docs/releases/<version>/VALIDATION.md marks releasable, or a fix from the
// owner's test that is in the release, in plain words. A fresh install sees
// nothing: there is nothing new to someone who never used the last version.
import { useEffect, useRef } from "react";
import { STORAGE_KEY } from "./preferences";

/** Where the last release whose notes were shown is kept, as "major.minor". */
export const WHATS_NEW_KEY = "aegis.whatsnew.v1";

export interface WhatsNewItem {
  title: string;
  text: string;
}

export const WHATS_NEW: { release: string; items: WhatsNewItem[]; fixed: string } = {
  release: "0.12",
  items: [
    {
      title: "Chat with your own agents in Aelo",
      text: "Pick Claude Code or Gemini CLI in Aelo's picker and it answers in the panel, signed in with its own account, in a sandbox. It sees the project only through Aegis, with secrets hidden, and nothing it proposes runs until you approve it. Antigravity and Codex are listed as not yet verified with Aegis.",
    },
    {
      title: "Secrets stay out of Aelo and agents",
      text: "Passwords, tokens, cookies and keys in request and response bodies reach Aelo and agents as references, not values. Detection is by pattern and can miss a secret with an ordinary name; Aelo's options show what they would see.",
    },
    {
      title: "Scan this host",
      text: "Select an in-scope host in the Target site map and choose Scan this host: the Scanner crawls it within scope, then audits exactly what the crawl found. A running scan shows how far it has got, and you can pause or stop it.",
    },
    {
      title: "One finding per issue and place",
      text: "Scanner lists each problem once, with every sighting under it. Dismiss and reopen issues; a clean re-test marks one Not found in last scan, never fixed. New passive checks find a password in a URL, private addresses in responses and signed-in pages a cache may keep.",
    },
    {
      title: "Upstream proxies",
      text: "Send a project's traffic through an HTTP, HTTPS or SOCKS5 proxy you choose, by host, in Settings > Upstream proxies. Aegis checks the scope itself first, and passwords stay in the desktop keyring.",
    },
    {
      title: "Collaborator",
      text: "The poll address can be written as aegis-oob prints it, with its own port beside your lab's, and callbacks are polled the whole time a project is open.",
    },
    {
      title: "Safer archive import",
      text: "An imported project's match-and-replace, upstream and session rules and its Collaborator setting arrive turned off, and Aegis lists what came with it before it opens.",
    },
    {
      title: "Text size",
      text: "Settings > General, or Ctrl + and Ctrl -, scales the whole window up to 200%. Ctrl 0 puts it back.",
    },
  ],
  fixed:
    "Also fixed from the 0.11.0 test: save and open dialogs for HAR, Burp XML, scanner reports and traffic import; History keeps its Path column at every width; Enter types a new line in Intruder and Sequencer; time held in Intercept no longer counts as the server's time; the Dashboard counts traffic as History does.",
};

function minor(version: string): [number, number] | null {
  const m = /^(\d+)\.(\d+)/.exec(version);
  return m === null ? null : [Number(m[1]), Number(m[2])];
}

function atLeast(a: string, b: string): boolean {
  const x = minor(a);
  const y = minor(b);
  if (x === null || y === null) return false;
  return x[0] > y[0] || (x[0] === y[0] && x[1] >= y[1]);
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
  const closeRef = useRef<HTMLButtonElement>(null);
  const opener = useRef<Element | null>(null);
  useEffect(() => {
    opener.current = document.activeElement;
    closeRef.current?.focus();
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
        className="sheet whats-new"
        role="dialog"
        aria-modal="true"
        aria-labelledby="whats-new-title"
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
