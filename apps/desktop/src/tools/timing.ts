// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import type { HistoryRow } from "../bindings/HistoryRow";

/**
 * The server's own time for an exchange: the total less what it waited in
 * Intercept for the operator (F-09). Null when it never completed.
 */
export function serverMs(row: Pick<HistoryRow, "duration_ms" | "hold_ms">): number | null {
  if (row.duration_ms === null) return null;
  return Math.max(0, row.duration_ms - (row.hold_ms ?? 0));
}

/** A hold as people read it: "850 ms", "12 s", "2 min 40 s". */
export function formatHold(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  const seconds = Math.round(ms / 1000);
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return rest === 0 ? `${minutes} min` : `${minutes} min ${rest} s`;
}

/** The flag shown for a held exchange, or "" when it was not held. */
export function holdFlag(row: Pick<HistoryRow, "hold_ms">): string {
  return row.hold_ms === null ? "" : `held ${formatHold(row.hold_ms)}`;
}

/** The flag shown for an exchange carried by an upstream proxy, or "" (ADR-0044). */
export function upstreamFlag(row: Pick<HistoryRow, "upstream">): string {
  return row.upstream === null ? "" : `via ${row.upstream}`;
}
