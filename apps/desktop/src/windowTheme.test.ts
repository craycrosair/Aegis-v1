// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from "vitest";
import { followTextSize, followWindowTheme } from "./windowTheme";

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("followWindowTheme", () => {
  it("paints the window once per theme change and stops when asked", async () => {
    const root = document.createElement("div");
    root.dataset.theme = "night";
    const paint = vi.fn(() => Promise.resolve());
    const stop = followWindowTheme(root, paint);
    expect(paint).toHaveBeenLastCalledWith("night");

    root.dataset.theme = "day";
    await settle();
    expect(paint).toHaveBeenLastCalledWith("day");

    // Density changes and repeats of the same theme cost nothing.
    root.dataset.density = "comfortable";
    root.dataset.theme = "day";
    await settle();
    expect(paint).toHaveBeenCalledTimes(2);

    stop();
    root.dataset.theme = "night";
    await settle();
    expect(paint).toHaveBeenCalledTimes(2);
  });

  it("ignores a window that cannot be painted", async () => {
    const root = document.createElement("div");
    const paint = vi.fn(() => Promise.reject(new Error("no window")));
    const stop = followWindowTheme(root, paint);
    await settle();
    expect(paint).toHaveBeenCalledWith("night");
    stop();
  });
});

describe("followTextSize", () => {
  it("zooms the window to the chosen text size, once per change", async () => {
    const root = document.createElement("div");
    const zoom = vi.fn(() => Promise.resolve());
    const stop = followTextSize(root, zoom);
    expect(zoom).toHaveBeenLastCalledWith(1);

    root.dataset.textSize = "200";
    await settle();
    expect(zoom).toHaveBeenLastCalledWith(2);

    root.dataset.theme = "day";
    root.dataset.textSize = "200";
    await settle();
    expect(zoom).toHaveBeenCalledTimes(2);

    stop();
    root.dataset.textSize = "125";
    await settle();
    expect(zoom).toHaveBeenCalledTimes(2);
  });
});
