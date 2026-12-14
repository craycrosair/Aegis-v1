// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Decoder transforms. Pure functions over text; nothing is sent anywhere.
// Text is treated as UTF-8 wherever bytes are involved.

export type Transform =
  | "url-encode"
  | "url-encode-all"
  | "url-decode"
  | "base64-encode"
  | "base64-decode"
  | "base64url-encode"
  | "base64url-decode"
  | "html-encode"
  | "html-decode"
  | "hex-encode"
  | "hex-decode"
  | "unicode-escape"
  | "unicode-unescape"
  | "sha1"
  | "sha256"
  | "sha512";

export interface TransformDef {
  id: Transform;
  label: string;
  group: "Encode" | "Decode" | "Hash";
}

export const TRANSFORMS: TransformDef[] = [
  { id: "url-encode", label: "URL (reserved characters)", group: "Encode" },
  { id: "url-encode-all", label: "URL (every byte)", group: "Encode" },
  { id: "base64-encode", label: "Base64", group: "Encode" },
  { id: "base64url-encode", label: "Base64URL", group: "Encode" },
  { id: "html-encode", label: "HTML entities", group: "Encode" },
  { id: "hex-encode", label: "Hex", group: "Encode" },
  { id: "unicode-escape", label: "Unicode escapes (\\uXXXX)", group: "Encode" },
  { id: "url-decode", label: "URL", group: "Decode" },
  { id: "base64-decode", label: "Base64", group: "Decode" },
  { id: "base64url-decode", label: "Base64URL", group: "Decode" },
  { id: "html-decode", label: "HTML entities", group: "Decode" },
  { id: "hex-decode", label: "Hex", group: "Decode" },
  { id: "unicode-unescape", label: "Unicode escapes", group: "Decode" },
  { id: "sha1", label: "SHA-1", group: "Hash" },
  { id: "sha256", label: "SHA-256", group: "Hash" },
  { id: "sha512", label: "SHA-512", group: "Hash" },
];

export class DecodeError extends Error {}

const encoder = new TextEncoder();

function utf8(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new DecodeError("The decoded bytes are not valid UTF-8 text.");
  }
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function base64FromBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function bytesFromBase64(text: string): Uint8Array {
  const clean = text.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) {
    throw new DecodeError("This is not valid Base64.");
  }
  const padded = clean.padEnd(clean.length + ((4 - (clean.length % 4)) % 4), "=");
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new DecodeError("This is not valid Base64.");
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

const HTML_NAMED: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  copy: "©",
  reg: "®",
};

function htmlEncode(text: string): string {
  return text.replace(/[&<>"']/g, (c) => {
    switch (c) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      default:
        return "&#x27;";
    }
  });
}

function htmlDecode(text: string): string {
  return text.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (whole, ref: string) => {
    if (ref.startsWith("#x") || ref.startsWith("#X")) {
      const cp = Number.parseInt(ref.slice(2), 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : whole;
    }
    if (ref.startsWith("#")) {
      const cp = Number.parseInt(ref.slice(1), 10);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : whole;
    }
    return HTML_NAMED[ref.toLowerCase()] ?? whole;
  });
}

function unicodeEscape(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    out += code < 0x80 ? text[i] : `\\u${code.toString(16).padStart(4, "0")}`;
  }
  return out;
}

function unicodeUnescape(text: string): string {
  return text
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (whole, hex: string) => {
      const cp = Number.parseInt(hex, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : whole;
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
}

async function digest(algorithm: "SHA-1" | "SHA-256" | "SHA-512", text: string): Promise<string> {
  const hash = await crypto.subtle.digest(algorithm, encoder.encode(text));
  return toHex(new Uint8Array(hash));
}

/** Applies one transform. Throws `DecodeError` when the input cannot be decoded. */
export async function apply(transform: Transform, text: string): Promise<string> {
  switch (transform) {
    case "url-encode":
      return encodeURIComponent(text);
    case "url-encode-all":
      return Array.from(encoder.encode(text), (b) => `%${b.toString(16).toUpperCase().padStart(2, "0")}`).join("");
    case "url-decode":
      try {
        return decodeURIComponent(text.replace(/\+/g, "%20"));
      } catch {
        throw new DecodeError("This is not valid URL encoding.");
      }
    case "base64-encode":
      return base64FromBytes(encoder.encode(text));
    case "base64-decode":
      return utf8(bytesFromBase64(text));
    case "base64url-encode":
      return base64FromBytes(encoder.encode(text)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    case "base64url-decode": {
      const clean = text.replace(/\s+/g, "");
      if (!/^[A-Za-z0-9_-]*={0,2}$/.test(clean)) throw new DecodeError("This is not valid Base64URL.");
      return utf8(bytesFromBase64(clean.replace(/-/g, "+").replace(/_/g, "/")));
    }
    case "html-encode":
      return htmlEncode(text);
    case "html-decode":
      return htmlDecode(text);
    case "hex-encode":
      return toHex(encoder.encode(text));
    case "hex-decode": {
      const clean = text.replace(/\s+|0x/g, "");
      if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
        throw new DecodeError("This is not valid hex: use pairs of 0-9 and a-f.");
      }
      const out = new Uint8Array(clean.length / 2);
      for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
      return utf8(out);
    }
    case "unicode-escape":
      return unicodeEscape(text);
    case "unicode-unescape":
      return unicodeUnescape(text);
    case "sha1":
      return digest("SHA-1", text);
    case "sha256":
      return digest("SHA-256", text);
    case "sha512":
      return digest("SHA-512", text);
  }
}

/**
 * Smart decode: tries the decoders whose pattern the text matches, in order,
 * and returns the first that succeeds and changes the text.
 */
export async function smartDecode(text: string): Promise<{ transform: Transform; result: string } | null> {
  const t = text.trim();
  if (t === "") return null;
  const candidates: Transform[] = [];
  if (/%[0-9a-fA-F]{2}/.test(t)) candidates.push("url-decode");
  if (/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/.test(t)) candidates.push("html-decode");
  if (/\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}/.test(t)) candidates.push("unicode-unescape");
  if (t.length >= 4 && t.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(t)) candidates.push("hex-decode");
  if (t.length >= 4 && /^[A-Za-z0-9+/]+={0,2}$/.test(t)) candidates.push("base64-decode");
  if (t.length >= 4 && /^[A-Za-z0-9_-]+$/.test(t)) candidates.push("base64url-decode");
  for (const transform of candidates) {
    try {
      const result = await apply(transform, t);
      if (result !== t) return { transform, result };
    } catch (err) {
      if (!(err instanceof DecodeError)) throw err;
    }
  }
  return null;
}
