// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Comparer: a longest-common-subsequence diff over lines or words.

export type DiffUnit = "lines" | "words";

export interface DiffPart {
  kind: "same" | "added" | "removed";
  text: string;
}

export interface DiffResult {
  parts: DiffPart[];
  added: number;
  removed: number;
  same: number;
}

/** Above this many cells the table would use too much memory; the caller is told. */
export const MAX_CELLS = 16_000_000;

export class TooLargeError extends Error {}

export function tokenize(text: string, unit: DiffUnit): string[] {
  if (text === "") return [];
  if (unit === "lines") return text.replace(/\r\n/g, "\n").split("\n");
  // Words keep the whitespace between them as tokens of their own.
  return text.match(/\s+|[^\s]+/g) ?? [];
}

export function diff(a: string, b: string, unit: DiffUnit): DiffResult {
  const x = tokenize(a, unit);
  const y = tokenize(b, unit);
  // Trim the common head and tail first: most compared messages differ in a few places.
  let start = 0;
  while (start < x.length && start < y.length && x[start] === y[start]) start += 1;
  let endX = x.length;
  let endY = y.length;
  while (endX > start && endY > start && x[endX - 1] === y[endY - 1]) {
    endX -= 1;
    endY -= 1;
  }
  const midX = x.slice(start, endX);
  const midY = y.slice(start, endY);
  const n = midX.length;
  const m = midY.length;
  if ((n + 1) * (m + 1) > MAX_CELLS) {
    throw new TooLargeError(
      `These differ in too many ${unit} to compare here (${n} and ${m} after the common parts).`,
    );
  }
  // lcs[i][j]: common length of midX[i..] and midY[j..].
  const width = m + 1;
  const lcs = new Uint32Array((n + 1) * width);
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      lcs[i * width + j] =
        midX[i] === midY[j]
          ? (lcs[(i + 1) * width + j + 1] ?? 0) + 1
          : Math.max(lcs[(i + 1) * width + j] ?? 0, lcs[i * width + j + 1] ?? 0);
    }
  }
  const parts: DiffPart[] = [];
  const push = (kind: DiffPart["kind"], text: string) => {
    const last = parts[parts.length - 1];
    if (unit === "words" && last !== undefined && last.kind === kind) last.text += text;
    else parts.push({ kind, text });
  };
  for (const t of x.slice(0, start)) push("same", t);
  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && midX[i] === midY[j]) {
      push("same", midX[i] ?? "");
      i += 1;
      j += 1;
    } else if (j < m && (i === n || (lcs[i * width + j + 1] ?? 0) >= (lcs[(i + 1) * width + j] ?? 0))) {
      push("added", midY[j] ?? "");
      j += 1;
    } else {
      push("removed", midX[i] ?? "");
      i += 1;
    }
  }
  for (const t of x.slice(endX)) push("same", t);
  const count = (kind: DiffPart["kind"]) =>
    unit === "lines"
      ? parts.filter((p) => p.kind === kind).length
      : parts.filter((p) => p.kind === kind && p.text.trim() !== "").length;
  return { parts, added: count("added"), removed: count("removed"), same: count("same") };
}
