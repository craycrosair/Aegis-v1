// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { windowTheme, windowZoom } from "./api";

type Theme = "night" | "day";

function themeOf(root: HTMLElement): Theme {
  return root.dataset.theme === "day" ? "day" : "night";
}

/**
 * Keeps the native window's background in step with the page's theme, so a
 * resize or a slow first paint never shows a band of the other theme. Follows
 * `data-theme` on the root element (set by ui/preferences.ts) rather than the
 * preferences themselves, so it also follows the system theme. Returns a
 * function that stops following.
 */
export function followWindowTheme(
  root: HTMLElement = document.documentElement,
  paint: (theme: Theme) => Promise<void> = windowTheme,
): () => void {
  let last: Theme | null = null;
  const apply = () => {
    const theme = themeOf(root);
    if (theme === last) return;
    last = theme;
    // Outside the app window (a browser preview) there is no window to paint.
    paint(theme).catch(() => undefined);
  };
  apply();
  const observer = new MutationObserver(apply);
  observer.observe(root, { attributes: true, attributeFilter: ["data-theme"] });
  return () => observer.disconnect();
}

/**
 * Keeps the window's page zoom at the text size the operator chose (Settings,
 * Ctrl + and Ctrl -), following `data-text-size` on the root element, which
 * ui/preferences.ts writes in percent. Returns a function that stops following.
 */
export function followTextSize(
  root: HTMLElement = document.documentElement,
  zoom: (factor: number) => Promise<void> = windowZoom,
): () => void {
  let last: number | null = null;
  const apply = () => {
    const percent = Number(root.dataset.textSize ?? "100");
    const factor = Number.isFinite(percent) && percent > 0 ? percent / 100 : 1;
    if (factor === last) return;
    last = factor;
    zoom(factor).catch(() => undefined);
  };
  apply();
  const observer = new MutationObserver(apply);
  observer.observe(root, { attributes: true, attributeFilter: ["data-text-size"] });
  return () => observer.disconnect();
}
