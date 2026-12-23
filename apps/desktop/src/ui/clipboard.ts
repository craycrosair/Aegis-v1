// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { formatError } from "../App";
import { visibleText } from "../tools/text";
import { notify } from "./toast";

/**
 * Puts text on the clipboard and says in a toast whether it worked. A label
 * names long text (a command, a config block) instead of repeating it. Text
 * that is repeated can be a host, so every hidden character in it shows.
 */
export function copyToClipboard(text: string, label?: string): Promise<void> {
  const clipboard = navigator.clipboard as Clipboard | undefined;
  if (clipboard === undefined) {
    notify("error", "The clipboard is not available here. Select the text and copy it.");
    return Promise.resolve();
  }
  return clipboard.writeText(text).then(
    () => {
      notify("ok", label === undefined ? `Copied ${visibleText(text)}` : `Copied ${label}.`);
    },
    (err: unknown) => {
      notify("error", `Could not copy: ${formatError(err)}`);
    },
  );
}
