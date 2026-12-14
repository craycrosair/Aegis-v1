// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Startup } from "./startup/Startup";
import "./styles.css";

const rootElement = document.getElementById("root");
if (!rootElement) {
  throw new Error("Root element #root not found");
}

createRoot(rootElement).render(
  <StrictMode>
    <Startup />
  </StrictMode>,
);
