// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { keyboardProblems } from "../test/keyboardAudit";
import { STORAGE_KEY } from "./preferences";
import { WHATS_NEW, WHATS_NEW_KEY, WhatsNewSheet, markWhatsNewSeen, shouldShowWhatsNew } from "./WhatsNew";

beforeEach(() => window.localStorage.clear());
afterEach(cleanup);

describe("What's new", () => {
  it("shows once to someone upgrading, and never to a fresh install", () => {
    // Upgrading: preferences saved by the last version.
    window.localStorage.setItem(STORAGE_KEY, "{}");
    expect(shouldShowWhatsNew("0.12.0", false)).toBe(true);
    markWhatsNewSeen();
    expect(window.localStorage.getItem(WHATS_NEW_KEY)).toBe(WHATS_NEW.release);
    expect(shouldShowWhatsNew("0.12.3", false)).toBe(false);

    // A fresh install: nothing saved, no projects. Marked as seen, so a later start stays quiet too.
    window.localStorage.clear();
    expect(shouldShowWhatsNew("0.12.0", false)).toBe(false);
    window.localStorage.setItem(STORAGE_KEY, "{}");
    expect(shouldShowWhatsNew("0.12.0", false)).toBe(false);

    // Projects alone show an earlier version was used.
    window.localStorage.clear();
    expect(shouldShowWhatsNew("0.12.1", true)).toBe(true);
  });

  it("is only for the release it describes", () => {
    window.localStorage.setItem(STORAGE_KEY, "{}");
    expect(shouldShowWhatsNew("0.11.0", true)).toBe(false);
    expect(shouldShowWhatsNew("0.13.0", true)).toBe(false);
    expect(shouldShowWhatsNew("not a version", true)).toBe(false);
  });

  it("is a dialog that names each change, closes with Got it or Escape and keeps focus inside", () => {
    const onClose = vi.fn();
    render(<WhatsNewSheet onClose={onClose} />);
    const dialog = screen.getByRole("dialog", { name: `New in Aegis ${WHATS_NEW.release}` });
    for (const item of WHATS_NEW.items) expect(screen.getByText(item.title)).toBeTruthy();
    const ok = screen.getByRole("button", { name: "Got it" });
    expect(document.activeElement).toBe(ok);
    fireEvent.keyDown(dialog, { key: "Tab" });
    expect(document.activeElement).toBe(ok);
    fireEvent.keyDown(dialog, { key: "Escape" });
    fireEvent.click(ok);
    expect(onClose).toHaveBeenCalledTimes(2);
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("names nothing that is not in the release", () => {
    // Work still under review for 0.12.0 stays out until VALIDATION.md marks it releasable.
    const all = [...WHATS_NEW.items.map((i) => `${i.title} ${i.text}`), WHATS_NEW.fixed].join(" ");
    for (const pending of ["archive", "progress", "Claude Code", "agent picker", "passive check"]) {
      expect(all.toLowerCase()).not.toContain(pending.toLowerCase());
    }
  });
});
