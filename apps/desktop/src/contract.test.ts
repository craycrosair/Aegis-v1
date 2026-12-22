// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The names the interface sends and the names the engine reads, compared as
// they are written. Every other test replaces `./api`, so a command that wants
// `exchangeId` while the interface sends `exchange_id` passes them all and
// fails in the window ("missing required key").
import { describe, expect, it } from "vitest";
import apiSource from "./api.ts?raw";
import invokeSource from "./invoke.ts?raw";

const rust = import.meta.glob("../src-tauri/src/*.rs", { query: "?raw", import: "default", eager: true }) as Record<
  string,
  string
>;

/** The text between the bracket at `open` and the one that closes it. */
function inside(text: string, open: number): string {
  const pairs: Record<string, string> = { "(": ")", "{": "}", "[": "]", "<": ">" };
  const stack: string[] = [];
  for (let i = open; i < text.length; i += 1) {
    const c = text[i] ?? "";
    if (c === "-" && text[i + 1] === ">") i += 1;
    else if (c === "=" && text[i + 1] === ">") i += 1;
    else if (pairs[c] !== undefined) stack.push(pairs[c]);
    else if (c === stack[stack.length - 1]) {
      stack.pop();
      if (stack.length === 0) return text.slice(open + 1, i);
    }
  }
  throw new Error(`unclosed bracket at ${open}`);
}

/** Splits at the commas that are not inside brackets. */
function parts(text: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i] ?? "";
    if ("({[<".includes(c)) depth += 1;
    else if (")}]>".includes(c)) depth -= 1;
    else if (c === "," && depth === 0) {
      out.push(text.slice(from, i));
      from = i + 1;
    }
  }
  out.push(text.slice(from));
  return out.map((p) => p.trim()).filter((p) => p !== "");
}

const camel = (name: string) => name.replace(/_([a-z0-9])/g, (_, c: string) => c.toUpperCase());

interface Wanted {
  required: string[];
  optional: string[];
  /** What follows the arguments: the answer's type, then the body. */
  rest: string;
}

/** Each command and the argument names Tauri reads for it. */
function commands(): Map<string, Wanted> {
  const found = new Map<string, Wanted>();
  for (const source of Object.values(rust)) {
    const code = source.replace(/\/\/.*$/gm, "");
    for (const m of code.matchAll(/#\[tauri::command(\([^)]*\))?\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)(?:<[^>]*>)?\s*\(/g)) {
      const [whole, options, name] = m;
      if (name === undefined) continue;
      const asWritten = /rename_all\s*=\s*"snake_case"/.test(options ?? "");
      const args = inside(code, m.index + whole.length - 1);
      const after = code.slice(m.index + whole.length + args.length + 1);
      const end = after.search(/^}/m);
      const wanted: Wanted = { required: [], optional: [], rest: after.slice(0, end) };
      for (const arg of parts(args)) {
        const [left, ...right] = arg.split(":");
        const type = right.join(":").trim();
        const argName = (left ?? "").replace(/^mut\s+/, "").trim();
        // What Tauri hands in itself.
        if (/^(tauri::)?(State|AppHandle|Window|WebviewWindow|Webview)\b/.test(type)) continue;
        const key = asWritten ? argName : camel(argName);
        (type.startsWith("Option<") ? wanted.optional : wanted.required).push(key);
      }
      found.set(name, wanted);
    }
  }
  return found;
}

/** Each `invoke` in api.ts: the command and the argument names it sends. */
function calls(): Array<{ command: string; sent: string[] }> {
  const code = apiSource.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  return [...code.matchAll(/\binvoke(?:<[^(]*>)?\(/g)].map((m) => {
    const [first, second] = parts(inside(code, m.index + m[0].length - 1));
    const command = /^"(\w+)"$/.exec(first ?? "")?.[1];
    if (command === undefined) throw new Error(`a command that is not a plain name: ${first}`);
    if (second === undefined) return { command, sent: [] };
    if (!second.startsWith("{")) throw new Error(`${command}: arguments that are not written out`);
    return { command, sent: parts(inside(second, 0)).map((p) => (p.split(":")[0] ?? "").trim()) };
  });
}

describe("the interface and the engine's commands", () => {
  const wanted = commands();

  it("reads both sides", () => {
    // A parser that finds nothing would pass every check below.
    expect(wanted.size).toBeGreaterThan(120);
    expect(calls().length).toBeGreaterThan(120);
    expect(wanted.get("repeater_send")).toMatchObject({ required: ["id", "tab"], optional: [] });
    // The one call that is not in api.ts.
    expect(wanted.get("page_error")).toMatchObject({ required: ["command", "kind"], optional: [] });
    expect(invokeSource).toContain('call("page_error", { command, kind: kindOf(err) })');
  });

  it("agree on every argument's name", () => {
    const wrong = calls().flatMap(({ command, sent }) => {
      const want = wanted.get(command);
      if (want === undefined) return [`${command}: no such command`];
      const known = [...want.required, ...want.optional];
      return [
        ...want.required.filter((n) => !sent.includes(n)).map((n) => `${command}: ${n} is not sent`),
        ...sent.filter((n) => !known.includes(n)).map((n) => `${command}: ${n} is not read`),
      ];
    });
    expect(wrong).toEqual([]);
  });

  it("log every command that fails, under its own name", () => {
    // The theme and the text size, which touch nothing but the window.
    const notLogged = ["window_theme", "window_zoom"];
    const silent = [...wanted]
      .filter(([, { rest }]) => /^\s*->\s*Result\s*</.test(rest) && /\bErr\(|\?;|\?\s|_err\(|\.await\b/.test(rest))
      // `run` logs for the command it is written in; the saves and the import
      // write their own line; the rest say their name.
      .filter(([name, { rest }]) => !/\brun\(|\btracing::(warn|error)!/.test(rest) && !rest.includes(`.noted("${name}")`))
      .map(([name]) => name);
    expect(silent).toEqual(notLogged);
  });
});
