// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Ctrl+Enter (Cmd+Enter on a Mac keyboard) runs the open tool's main action
// from anywhere inside it, so a request can be sent or an attack started
// without leaving the field being edited. Repeater and Intercept handle it in
// their editors; the other tools put this handler on their root.
import type { KeyboardEvent } from "react";

export function primaryActionKey(run: () => void, enabled = true) {
  return (event: KeyboardEvent) => {
    if (!enabled || event.defaultPrevented) return;
    if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key === "Enter") {
      event.preventDefault();
      run();
    }
  };
}
