// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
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

/**
 * Where a position in a text area lies in the text it was given: the area
 * shows and counts every line end as one character, the text may hold CRLF.
 */
export function sourceOffset(source: string, shown: number): number {
  let at = 0;
  for (let n = 0; n < shown && at < source.length; n += 1) {
    at += source[at] === "\r" && source[at + 1] === "\n" ? 2 : 1;
  }
  return at;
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

/**
 * Characters that change how text reads without being seen: C0 and C1
 * controls (apart from tab and line breaks), bidirectional overrides and
 * isolates, zero-width characters, and characters most fonts draw as nothing
 * (soft hyphen, Hangul fillers, variation selectors). Attacker-written text, such as a
 * callback's detail or a WebSocket message, could use them to make one value
 * look like another (review F-8).
 */
const HIDDEN =
  // eslint-disable-next-line no-control-regex, no-misleading-character-class -- matching control and combining characters one by one is the point
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/gu;

/** Shows hidden characters as visible `\u{…}` escapes, keeping the rest. */
export function visibleText(text: string): string {
  return text.replace(HIDDEN, hiddenCode);
}

/** Scripts whose everyday spelling uses a joiner between two of their letters. */
const JOINING = [
  "Arabic", "Syriac", "Thaana", "Nko", "Mongolian", "Devanagari", "Bengali", "Gurmukhi", "Gujarati", "Oriya",
  "Tamil", "Telugu", "Kannada", "Malayalam", "Sinhala", "Khmer", "Myanmar", "Tibetan",
].map((script) => new RegExp(`\\p{Script=${script}}`, "u"));
/** The viramas a joiner at a word's end gives another shape: Hindi, Bengali and, as an older chillu, Malayalam. */
const VIRAMA = /[\u094d\u09cd\u0d4d]/;
const LETTER = /\p{L}/u;
const MARK = /\p{M}/u;
const EMOJI = /\p{Extended_Pictographic}/u;
const SKIN_TONE = /\p{Emoji_Modifier}/u;
/** Emoji drawn as emoji without a selector after them. */
const EMOJI_BY_ITSELF = /\p{Emoji_Presentation}/u;
/** The flags that are written with tags: England, Scotland and Wales. */
const TAGGED_FLAGS = new Set(["gbeng", "gbsct", "gbwls"]);
/** The tags of such a flag, with their end. */
const MAX_FLAG_TAGS = 6;
const BLACK_FLAG = "\u{1f3f4}";
const TAG_BASE = 0xe0000;
const TAG_END = "\u{e007f}";

const isHidden = (c: string) => c.match(HIDDEN) !== null;
const isTag = (c: string | undefined) => c !== undefined && c >= "\u{e0020}" && c <= TAG_END;

/**
 * The emoji that joiners make, from the engine's own Unicode data. A web view
 * too old to know them gives null, and any two emoji may then be joined.
 */
const JOINED_EMOJI = ((): RegExp | null => {
  try {
    return new RegExp("^\\p{RGI_Emoji_ZWJ_Sequence}$", "v");
  } catch {
    return null;
  }
})();
/** More than the longest of them holds. */
const MAX_JOINED = 6;

/** The letter at `from` or past the marks beside it, going `by`. */
function letterBeside(chars: string[], from: number, by: 1 | -1): string {
  let at = from;
  while (MARK.test(chars[at] ?? "") && !isHidden(chars[at] ?? "")) at += by;
  const c = chars[at] ?? "";
  return LETTER.test(c) ? c : "";
}

/** Whether the joiner at `i` is inside an emoji that is made of several. */
function joinsEmoji(chars: string[], i: number): boolean {
  // One part, as it is written in full, and where the next one would start.
  const part = (at: number): { text: string; end: number } | null => {
    const base = chars[at] ?? "";
    if (!EMOJI.test(base)) return null;
    const next = chars[at + 1] ?? "";
    if (SKIN_TONE.test(next)) return { text: base + next, end: at + 2 };
    return { text: EMOJI_BY_ITSELF.test(base) ? base : `${base}\ufe0f`, end: at + (next === "\ufe0f" ? 2 : 1) };
  };
  const startOfPartBefore = (joiner: number) => {
    const last = chars[joiner - 1] ?? "";
    return last === "\ufe0f" || SKIN_TONE.test(last) ? joiner - 2 : joiner - 1;
  };
  let start = startOfPartBefore(i);
  for (let n = 0; n < MAX_JOINED && chars[start - 1] === "\u200d"; n += 1) start = startOfPartBefore(start - 1);
  const texts: string[] = [];
  for (let at = start; texts.length <= MAX_JOINED; ) {
    const found = part(at);
    if (found === null) break;
    texts.push(found.text);
    at = found.end;
    if (chars[at] !== "\u200d") {
      // The joiner itself has to be one of those walked over.
      return at > i && texts.length > 1 && (JOINED_EMOJI === null || JOINED_EMOJI.test(texts.join("\u200d")));
    }
    at += 1;
  }
  return false;
}

/** Whether the hidden character at `i` is part of how a word or an emoji is written. */
function belongs(chars: string[], i: number): boolean {
  const c = chars[i] ?? "";
  const before = chars[i - 1] ?? "";
  const after = chars[i + 1] ?? "";
  if (c === "\u200c" || c === "\u200d") {
    // Letters of one script on both sides; either may carry marks, such as
    // the virama of a half form.
    const letter = letterBeside(chars, i - 1, -1);
    const next = letterBeside(chars, i + 1, 1);
    if (letter !== "" && next !== "") return JOINING.some((script) => script.test(letter) && script.test(next));
    if (c === "\u200c") return false;
    const wordEnds = !LETTER.test(after) && !MARK.test(after) && !isHidden(after);
    if (letter !== "" && VIRAMA.test(before) && wordEnds) return true;
    return joinsEmoji(chars, i);
  }
  if (c === "\ufe0e" || c === "\ufe0f") return EMOJI.test(before) || (/^[\d#*]$/.test(before) && after === "\u20e3");
  if (c >= "\u180b" && c <= "\u180f") return LETTER.test(before) && /\p{Script=Mongolian}/u.test(before);
  if (isTag(c)) {
    // Only a whole flag: tags can spell any text, and nothing of it would show.
    let from = i;
    while (i - from < MAX_FLAG_TAGS && isTag(chars[from - 1])) from -= 1;
    let to = i;
    while (to - i < MAX_FLAG_TAGS && chars[to] !== TAG_END && isTag(chars[to + 1])) to += 1;
    const spelled = chars.slice(from, to).map((t) => String.fromCharCode((t.codePointAt(0) ?? 0) - TAG_BASE));
    return chars[from - 1] === BLACK_FLAG && chars[to] === TAG_END && TAGGED_FLAGS.has(spelled.join(""));
  }
  return false;
}

/**
 * `visibleText` for a name in a list: a project, a model, an environment, a
 * note. The same characters show as escapes, except where they are part of the
 * spelling: joiners between letters of Persian, Hindi and other scripts that
 * use them, and what holds an emoji, a keycap or a flag together. Two such names
 * can still look alike, since a joiner does not change every pair of letters, so what an operator approves or sends, and every host, path and raw
 * message, goes through `visibleText`.
 */
export function visibleName(name: string): string {
  if (countHidden(name) === 0) return name;
  const chars = [...name];
  return chars.map((c, i) => (isHidden(c) && !belongs(chars, i) ? hiddenCode(c) : c)).join("");
}

/** The escape `visibleText` writes for one hidden character, such as `\u{202E}`. */
export function hiddenCode(c: string): string {
  return `\\u{${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0") ?? ""}}`;
}

/** How many hidden characters the text holds. */
export function countHidden(text: string): number {
  return text.match(HIDDEN)?.length ?? 0;
}

/** The text cut into runs of ordinary text and single hidden characters, in order. */
export function hiddenParts(text: string): { text: string; hidden: boolean }[] {
  const parts: { text: string; hidden: boolean }[] = [];
  let at = 0;
  for (const m of text.matchAll(HIDDEN)) {
    const i = m.index;
    if (i > at) parts.push({ text: text.slice(at, i), hidden: false });
    parts.push({ text: m[0], hidden: true });
    at = i + m[0].length;
  }
  if (at < text.length) parts.push({ text: text.slice(at), hidden: false });
  return parts;
}

/** A host with its port, unless it is the scheme's usual one or not known. */
export function hostPort(host: string, port: number | null, scheme: string | null): string {
  const name = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  if (port === null || (scheme === "https" && port === 443) || (scheme === "http" && port === 80)) return name;
  return `${name}:${port}`;
}
