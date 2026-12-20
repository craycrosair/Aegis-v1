// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Startup } from "./startup/Startup";
import "./styles.css";
import "./ui/components.css";
import { startPreferences } from "./ui/preferences";
import { followWindowTheme } from "./windowTheme";

const rootElement = document.getElementById("root");
if (!rootElement) {
  throw new Error("Root element #root not found");
}

// Theme and density go on the root before the first paint.
startPreferences();
followWindowTheme();

createRoot(rootElement).render(
  <StrictMode>
    <Startup />
  </StrictMode>,
);
