// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Helpers shared by the Proxy, Intercept, History and Repeater screens.

/**
 * A textarea hands back line feeds only. When the original message used CRLF
 * in its body, restore CRLF there, so editing a header does not silently
 * rewrite a multipart or form body. The head is left alone: the backend turns
 * bare line feeds in a head into CRLF itself.
 */
export function restoreLineEndings(edited: string, original: string): string {
  const originalBody = bodyOf(original);
  if (originalBody === null || !originalBody.includes("\r\n")) return edited;
  const split = splitHead(edited);
  if (split === null || split.body.includes("\r")) return edited;
  return split.head + split.separator + split.body.replace(/\n/g, "\r\n");
}

function splitHead(text: string): { head: string; separator: string; body: string } | null {
  const crlf = text.indexOf("\r\n\r\n");
  const lf = text.indexOf("\n\n");
  if (crlf === -1 && lf === -1) return null;
  if (crlf !== -1 && (lf === -1 || crlf < lf)) {
    return { head: text.slice(0, crlf), separator: "\r\n\r\n", body: text.slice(crlf + 4) };
  }
  return { head: text.slice(0, lf), separator: "\n\n", body: text.slice(lf + 2) };
}

function bodyOf(text: string): string | null {
  return splitHead(text)?.body ?? null;
}

/** Headers of a message head (start line dropped), in order, duplicates kept. */
export function headerLines(head: string): Array<{ name: string; value: string }> {
  const lines = head.split(/\r?\n/);
  const out: Array<{ name: string; value: string }> = [];
  for (const line of lines.slice(1)) {
    if (line === "") continue;
    const colon = line.indexOf(":");
    if (colon <= 0) {
      out.push({ name: "", value: line });
    } else {
      out.push({ name: line.slice(0, colon), value: line.slice(colon + 1).trim() });
    }
  }
  return out;
}

export function startLine(head: string): string {
  const end = head.search(/\r?\n/);
  return end === -1 ? head : head.slice(0, end);
}

const UNITS = ["B", "KB", "MB", "GB"];

export function formatBytes(n: number | null): string {
  if (n === null) return "";
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return unit === 0 ? `${value} B` : `${value.toFixed(value < 10 ? 1 : 0)} ${UNITS[unit]}`;
}

/** Local wall-clock time with milliseconds, for history rows. */
export function formatTime(ms: number): string {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (v: number, w = 2) => String(v).padStart(w, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

/** Parses a whole port number from 1 to 65535, or returns null. */
export function parsePort(text: string): number | null {
  const trimmed = text.trim();
  if (!/^\d{1,5}$/.test(trimmed)) return null;
  const n = Number(trimmed);
  return n >= 1 && n <= 65535 ? n : null;
}
