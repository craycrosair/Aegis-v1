// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Startup } from "./startup/Startup";
import "./styles.css";
import "./ui/components.css";
import { startPreferences } from "./ui/preferences";

const rootElement = document.getElementById("root");
if (!rootElement) {
  throw new Error("Root element #root not found");
}

// Theme and density go on the root before the first paint.
startPreferences();

createRoot(rootElement).render(
  <StrictMode>
    <Startup />
  </StrictMode>,
);
