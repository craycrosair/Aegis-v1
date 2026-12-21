// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import type { HistorySource } from "../bindings/HistorySource";
import type { HistoryRow } from "../bindings/HistoryRow";

/**
 * What HTTP history lists: traffic the proxy captured and traffic imported
 * into the project (HAR, Burp XML). Requests Aegis sends itself (Repeater,
 * Intruder, the scanner and the other tools) are in Logger. The Dashboard
 * and the command palette ask for the same sources, so their counts match.
 */
export const HISTORY_SOURCES: HistorySource[] = ["proxy", "import"];

/** The flag shown for an imported exchange, or "". */
export function importedFlag(row: Pick<HistoryRow, "source">): string {
  return row.source === "import" ? "imported" : "";
}
