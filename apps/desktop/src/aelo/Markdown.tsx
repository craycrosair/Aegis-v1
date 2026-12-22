// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The small part of Markdown that models write, drawn as React elements. What
// a model or an agent says is untrusted, and it can repeat text from a target,
// so nothing in it becomes markup or leaves the window: HTML is shown as text,
// a link shows its address beside its words and is not one to press, and an
// image is named, never loaded. Every piece of text goes through visibleText.
import { Component, memo, type ReactNode } from "react";
import { visibleText } from "../tools/text";

/** Lists and quotes inside each other, and emphasis inside emphasis, stop nesting here. */
const MAX_DEPTH = 6;
/** An answer is formatted again each time it grows; one longer than this is shown as plain text. */
const MAX_FORMATTED = 200_000;

type Item = { text: string; children: Block[] };

export type Block =
  | { kind: "code"; text: string }
  | { kind: "head"; text: string }
  | { kind: "text"; text: string }
  | { kind: "rule" }
  | { kind: "quote"; children: Block[] }
  | { kind: "list"; start: number | null; items: Item[] }
  | { kind: "table"; head: string[]; rows: string[][] };

const FENCE = /^ {0,3}(`{3,}|~{3,})([^`]*)$/;
const HEAD = /^ {0,3}#{1,6}[ \t]+(\S.*)$/;
const RULE = /^ {0,3}(?:-[ \t]*-[ \t]*-[- \t]*|\*[ \t]*\*[ \t]*\*[* \t]*|_[ \t]*_[ \t]*_[_ \t]*)$/;
const ITEM = /^( *)([-*+]|\d{1,9}[.)])[ \t]+(\S.*)$/;
const TABLE_LINE = /^ {0,3}\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/;

/** The cells of one table row; `\|` is a bar inside a cell. */
function cells(line: string): string[] {
  const out: string[] = [""];
  for (let i = 0; i < line.length; i++) {
    const c = line.charAt(i);
    if (c === "\\" && line.charAt(i + 1) === "|") {
      out[out.length - 1] += "|";
      i++;
    } else if (c === "|") out.push("");
    else out[out.length - 1] += c;
  }
  if (out[0]?.trim() === "") out.shift();
  if (out.length > 0 && out[out.length - 1]?.trim() === "") out.pop();
  return out.map((c) => c.trim());
}

/** A heading without the `##` that may close it. Worked out from the end, so a long line stays quick. */
function headText(line: string): string {
  const text = line.trimEnd();
  let end = text.length;
  while (end > 0 && text.charAt(end - 1) === "#") end--;
  return end < text.length && /\s/.test(text.charAt(end - 1)) ? text.slice(0, end).trimEnd() : text;
}

const indentOf = (line: string): number => line.length - line.trimStart().length;

/** Cuts text into the blocks it is made of. */
export function parseBlocks(source: string, depth = 0): Block[] {
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  const blocks: Block[] = [];
  let para: string[] = [];
  const flush = () => {
    const text = para.join("\n").trim();
    if (text !== "") blocks.push({ kind: "text", text });
    para = [];
  };
  const nested = (inner: string[]): Block[] => {
    const text = inner.join("\n");
    if (depth + 1 < MAX_DEPTH) return parseBlocks(text, depth + 1);
    return text.trim() === "" ? [] : [{ kind: "text", text: text.trim() }];
  };

  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? "";
    const fence = FENCE.exec(line);
    if (fence !== null) {
      const mark = fence[1] ?? "```";
      const end = new RegExp(`^ {0,3}${mark.charAt(0)}{${mark.length},}[ \\t]*$`);
      const code: string[] = [];
      i++;
      // A fence that is never closed runs to the end.
      while (i < lines.length && !end.test(lines[i] ?? "")) code.push(lines[i++] ?? "");
      i++;
      flush();
      if (code.some((l) => l.trim() !== "")) blocks.push({ kind: "code", text: code.join("\n") });
      continue;
    }
    const head = HEAD.exec(line);
    if (head !== null) {
      flush();
      blocks.push({ kind: "head", text: headText(head[1] ?? "") });
      i++;
      continue;
    }
    if (RULE.test(line)) {
      flush();
      blocks.push({ kind: "rule" });
      i++;
      continue;
    }
    if (/^ {0,3}>/.test(line)) {
      flush();
      const inner: string[] = [];
      while (i < lines.length && /^ {0,3}>/.test(lines[i] ?? "")) {
        inner.push((lines[i++] ?? "").replace(/^ {0,3}> ?/, ""));
      }
      blocks.push({ kind: "quote", children: nested(inner) });
      continue;
    }
    if (line.includes("|") && TABLE_LINE.test(lines[i + 1] ?? "") && (lines[i + 1] ?? "").includes("-")) {
      const columns = cells(line);
      if (columns.length > 0 && cells(lines[i + 1] ?? "").length === columns.length) {
        flush();
        i += 2;
        const rows: string[][] = [];
        while (i < lines.length && (lines[i] ?? "").includes("|")) {
          const row = cells(lines[i++] ?? "");
          rows.push(columns.map((_, c) => row[c] ?? ""));
        }
        blocks.push({ kind: "table", head: columns, rows });
        continue;
      }
    }
    const first = ITEM.exec(line);
    if (first !== null) {
      flush();
      const base = (first[1] ?? "").length;
      const ordered = /^\d/.test(first[2] ?? "");
      const items: Item[] = [];
      while (i < lines.length) {
        const m = ITEM.exec(lines[i] ?? "");
        if (m === null || (m[1] ?? "").length > base + 1 || (m[1] ?? "").length < base) break;
        if (/^\d/.test(m[2] ?? "") !== ordered || RULE.test(lines[i] ?? "")) break;
        i++;
        // Its own later lines are the ones set further in, blank lines between them included.
        const inner: string[] = [];
        while (i < lines.length) {
          const next = lines[i] ?? "";
          if (next.trim() === "") {
            let j = i + 1;
            while (j < lines.length && (lines[j] ?? "").trim() === "") j++;
            if (j >= lines.length || indentOf(lines[j] ?? "") <= base + 1) break;
            while (i < j) inner.push(lines[i++] ?? "");
            continue;
          } else if (indentOf(next) <= base + 1) break;
          inner.push(next);
          i++;
        }
        // A loop: an answer can hold more lines than a call takes arguments.
        let cut = Infinity;
        for (const l of inner) if (l.trim() !== "") cut = Math.min(cut, indentOf(l));
        items.push({
          text: m[3] ?? "",
          children: inner.length === 0 ? [] : nested(inner.map((l) => l.slice(Math.min(cut, indentOf(l))))),
        });
        // One blank line between items keeps the list together.
        if ((lines[i] ?? "").trim() === "" && ITEM.test(lines[i + 1] ?? "") && indentOf(lines[i + 1] ?? "") === base) i++;
      }
      blocks.push({ kind: "list", start: ordered ? Number.parseInt(first[2] ?? "1", 10) : null, items });
      continue;
    }
    if (line.trim() === "") flush();
    else para.push(line);
    i++;
  }
  flush();
  return blocks;
}

const isWord = (c: string): boolean => /[\p{L}\p{N}_]/u.test(c);

/** Emphasis, code, links and images in a run of text. */
function inline(text: string, depth = 0): ReactNode[] {
  const out: ReactNode[] = [];
  let plain = "";
  const put = (node: ReactNode) => {
    if (plain !== "") out.push(visibleText(plain));
    plain = "";
    out.push(node);
  };
  // A mark with no closing partner from here on has none later either.
  const missing = new Set<string>();
  const find = (mark: string, from: number): number => {
    if (missing.has(mark)) return -1;
    const at = text.indexOf(mark, from);
    if (at < 0) missing.add(mark);
    return at;
  };

  let i = 0;
  while (i < text.length) {
    const c = text.charAt(i);
    if (c === "\\" && /[\\`*_{}[\]()#+\-.!|>~]/.test(text.charAt(i + 1))) {
      plain += text.charAt(i + 1);
      i += 2;
      continue;
    }
    if (c === "`") {
      let run = 1;
      while (text.charAt(i + run) === "`") run++;
      const mark = "`".repeat(run);
      const end = find(mark, i + run);
      if (end > i) {
        put(
          <code key={out.length} className="aelo-md-code">
            {visibleText(text.slice(i + run, end).replace(/^ (.+) $/, "$1"))}
          </code>,
        );
        i = end + run;
      } else {
        plain += mark;
        i += run;
      }
      continue;
    }
    if (c === "[" || (c === "!" && text.charAt(i + 1) === "[")) {
      const image = c === "!";
      const from = i + (image ? 2 : 1);
      const mid = find("](", from);
      const end = mid < 0 ? -1 : find(")", mid + 2);
      const label = mid < 0 ? "" : text.slice(from, mid);
      if (end >= 0 && !label.includes("\n") && !label.includes("[")) {
        const address = text.slice(mid + 2, end).trim();
        if (image) {
          put(
            <span key={out.length} className="aelo-md-image">
              [Image, not loaded: {visibleText(label === "" ? address : label)}]
            </span>,
          );
        } else {
          put(
            <span key={out.length}>
              {depth < MAX_DEPTH ? inline(label, depth + 1) : visibleText(label)}
              {address !== "" && address !== label && (
                <>
                  {" "}
                  (<span className="aelo-md-address">{visibleText(address)}</span>)
                </>
              )}
            </span>,
          );
        }
        i = end + 1;
        continue;
      }
    }
    if ((c === "*" || c === "_") && depth < MAX_DEPTH) {
      const mark = text.charAt(i + 1) === c ? c + c : c;
      const after = text.charAt(i + mark.length);
      const opens = after !== "" && !/\s/.test(after) && !(c === "_" && i > 0 && isWord(text.charAt(i - 1)));
      let end = opens ? find(mark, i + mark.length + 1) : -1;
      // `**` never closes a single mark, and a space before it closes nothing.
      while (
        end >= 0 &&
        (/\s/.test(text.charAt(end - 1)) ||
          (mark.length === 1 && text.charAt(end + 1) === c) ||
          (c === "_" && isWord(text.charAt(end + mark.length))))
      ) {
        let next = end + 1;
        while (text.charAt(next) === c) next++;
        end = find(mark, next);
      }
      if (end >= 0) {
        const inner = inline(text.slice(i + mark.length, end), depth + 1);
        put(mark.length === 2 ? <strong key={out.length}>{inner}</strong> : <em key={out.length}>{inner}</em>);
        i = end + mark.length;
      } else {
        plain += mark;
        i += mark.length;
      }
      continue;
    }
    plain += c;
    i++;
  }
  if (plain !== "") out.push(visibleText(plain));
  return out;
}

function Blocks({ blocks }: { blocks: Block[] }) {
  return (
    <>
      {blocks.map((b, i) => {
        switch (b.kind) {
          case "code":
            return (
              <pre key={i} className="aelo-code" tabIndex={0} aria-label="Code">
                <code>{visibleText(b.text)}</code>
              </pre>
            );
          case "head":
            return (
              <p key={i} className="aelo-text aelo-md-head">
                {inline(b.text)}
              </p>
            );
          case "text":
            return (
              <p key={i} className="aelo-text">
                {inline(b.text)}
              </p>
            );
          case "rule":
            return <hr key={i} className="aelo-md-rule" />;
          case "quote":
            return (
              <blockquote key={i} className="aelo-md-quote">
                <Blocks blocks={b.children} />
              </blockquote>
            );
          case "list": {
            const items = b.items.map((item, n) => (
              <li key={n}>
                {inline(item.text)}
                {item.children.length > 0 && <Blocks blocks={item.children} />}
              </li>
            ));
            return b.start === null ? (
              <ul key={i} className="aelo-md-list">
                {items}
              </ul>
            ) : (
              <ol key={i} className="aelo-md-list" start={b.start}>
                {items}
              </ol>
            );
          }
          case "table":
            return (
              <div key={i} className="aelo-md-table" tabIndex={0} role="region" aria-label="Table">
                <table>
                  <thead>
                    <tr>
                      {b.head.map((cell, n) => (
                        <th key={n} scope="col">
                          {inline(cell)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {b.rows.map((row, r) => (
                      <tr key={r}>
                        {row.map((cell, n) => (
                          <td key={n}>{inline(cell)}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
        }
      })}
    </>
  );
}

function Plain({ text }: { text: string }) {
  return <p className="aelo-text">{visibleText(text)}</p>;
}

function Formatted({ text }: { text: string }) {
  return <Blocks blocks={parseBlocks(text)} />;
}

/**
 * Shows an answer as plain text when formatting it fails, so nothing a model or
 * an agent says can take the window down with it.
 */
class PlainOnError extends Component<{ text: string; children: ReactNode }, { text: string; failed: boolean }> {
  override state = { text: this.props.text, failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  /** An answer that grew gets another try. */
  static getDerivedStateFromProps(
    props: { text: string },
    state: { text: string },
  ): { text: string; failed: boolean } | null {
    return props.text === state.text ? null : { text: props.text, failed: false };
  }

  override render(): ReactNode {
    return this.state.failed ? <Plain text={this.props.text} /> : this.props.children;
  }
}

/** What Aelo or an agent said, formatted. */
export const Markdown = memo(function Markdown({ text }: { text: string }) {
  if (text.length > MAX_FORMATTED) return <Plain text={text} />;
  return (
    <PlainOnError text={text}>
      <Formatted text={text} />
    </PlainOnError>
  );
});
