// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
  },
  build: {
    target: "safari15",
  },
  test: {
    environment: "jsdom",
    // design/contrast.test.ts and design/tokens-only.test.ts read the
    // stylesheets as text.
    css: { include: [/\.css(\?|$)/] },
  },
});
