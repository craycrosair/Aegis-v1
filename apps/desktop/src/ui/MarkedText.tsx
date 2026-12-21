// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Text with its hidden characters (bidirectional overrides, zero-width and
// control characters) drawn as visible `\u{…}` codes, the escape Aelo's cards
// and the Scanner use. Display only: what is copied from the data, sent or
// saved is the text itself.
import type { ReactNode } from "react";
import { hiddenCode, hiddenParts } from "../tools/text";

/** The text as nodes, each hidden character a marked code; a plain string when there is none. */
export function markHidden(text: string): ReactNode {
  const parts = hiddenParts(text);
  if (parts.every((p) => !p.hidden)) return text;
  return parts.map((p, i) =>
    p.hidden ? (
      <span key={i} className="np-char" title={`Non-printing character U+${hiddenCode(p.text).slice(3, -1)}`}>
        {hiddenCode(p.text)}
      </span>
    ) : (
      p.text
    ),
  );
}
