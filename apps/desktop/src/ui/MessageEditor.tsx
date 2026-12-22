// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The one editor for HTTP messages: Repeater, Intercept, Intruder's positions
// and Sequencer's base request all use it. Raw is the editable text; Pretty
// and Hex are read-only views of the same text. At least `minLines` lines
// tall, resizable, with find (Ctrl+F), wrap, a size count and an edited mark.
// Enter is an ordinary newline; Ctrl+Enter runs the tool's main action.
// Everything is shown as text, never as markup. Hidden characters (bidi
// overrides, zero-width and control characters) show as `\u{…}` codes
// while the text is not being edited, so text that reads one way cannot pass
// for another; the bytes are never changed.
import { useCallback, useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { countHidden } from "../tools/text";
import { Icon } from "./Icon";
import { markHidden } from "./MarkedText";

/** Pretty and Hex stop here, so a large body cannot stall the window. */
export const VIEW_LIMIT_BYTES = 256 * 1024;
export const HEX_LIMIT_BYTES = 64 * 1024;

type View = "raw" | "pretty" | "hex";

/** The message with a JSON body re-indented, or null when there is nothing to format. */
export function prettyMessage(text: string): string | null {
  const split = /\r?\n\r?\n/.exec(text);
  const head = split === null ? "" : text.slice(0, split.index);
  const body = split === null ? text : text.slice(split.index + split[0].length);
  const trimmed = body.trim();
  if (!(trimmed.startsWith("{") || trimmed.startsWith("["))) return null;
  try {
    const pretty = JSON.stringify(JSON.parse(trimmed), null, 2);
    return split === null ? pretty : `${head}\n\n${pretty}`;
  } catch {
    return null;
  }
}

/** Offset, hex bytes and printable characters, 16 bytes a line. */
export function hexDump(bytes: Uint8Array): string {
  const lines: string[] = [];
  for (let at = 0; at < bytes.length; at += 16) {
    const chunk = bytes.subarray(at, at + 16);
    const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, "0")).join(" ");
    const text = Array.from(chunk, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${at.toString(16).padStart(8, "0")}  ${hex.padEnd(47, " ")}  ${text}`);
  }
  return lines.join("\n");
}

/** Every start offset of `needle` in `text`, case-insensitive. */
export function findAll(text: string, needle: string): number[] {
  if (needle === "") return [];
  const hay = text.toLowerCase();
  const n = needle.toLowerCase();
  const out: number[] = [];
  for (let at = hay.indexOf(n); at !== -1 && out.length < 10_000; at = hay.indexOf(n, at + Math.max(1, n.length))) {
    out.push(at);
  }
  return out;
}

export function MessageEditor(props: {
  /** The editor's name, such as "Request text". */
  label: string;
  value: string;
  onChange?: (text: string) => void;
  readOnly?: boolean;
  /** Ctrl+Enter from the text runs this. */
  onRun?: () => void;
  /** Shows "Edited" in the status line. */
  dirty?: boolean;
  /** At least this many lines tall (default 10). */
  minLines?: number;
  /** Fill the panel it sits in instead of a fixed height. */
  fill?: boolean;
  /** Called with the text area, for tools that read its selection. */
  textareaRef?: (el: HTMLTextAreaElement | null) => void;
  id?: string;
  describedBy?: string;
}) {
  const ids = useId();
  const textId = props.id ?? `${ids}-text`;
  const [view, setView] = useState<View>("raw");
  const [wrap, setWrap] = useState(false);
  const [finding, setFinding] = useState(false);
  const [needle, setNeedle] = useState("");
  const [hit, setHit] = useState(0);
  // Whether the match at `hit` is selected yet; Enter shows it first, then the next.
  const [shownHit, setShownHit] = useState(false);
  // Hidden characters as codes (on by default); they show while the text is not being edited.
  const [showCodes, setShowCodes] = useState(true);
  const [editing, setEditing] = useState(false);
  const ownRef = useRef<HTMLTextAreaElement | null>(null);
  const findRef = useRef<HTMLInputElement>(null);
  const { value } = props;
  const bytes = useMemo(() => new TextEncoder().encode(value), [value]);
  const lines = value === "" ? 0 : value.split("\n").length;
  // As the text area counts it: every line end is one character.
  const shownText = useMemo(() => value.replace(/\r\n?/g, "\n"), [value]);
  const matches = useMemo(() => findAll(shownText, needle), [shownText, needle]);
  const hidden = useMemo(() => countHidden(value), [value]);
  const marked = view === "raw" && showCodes && hidden > 0 && !editing && !finding;

  // Leaving the coded view to edit puts the caret back in the text.
  useEffect(() => {
    if (editing && document.activeElement !== ownRef.current) ownRef.current?.focus();
  }, [editing]);

  const { textareaRef } = props;
  const setRefs = useCallback(
    (el: HTMLTextAreaElement | null) => {
      ownRef.current = el;
      textareaRef?.(el);
    },
    [textareaRef],
  );

  const show = (i: number) => {
    if (matches.length === 0) return;
    const at = ((i % matches.length) + matches.length) % matches.length;
    setHit(at);
    setShownHit(true);
    const start = matches[at] ?? 0;
    const el = ownRef.current;
    if (el === null) return;
    el.setSelectionRange(start, start + needle.length);
    // Scroll the match into view: the share of the text before it, in lines.
    const before = shownText.slice(0, start).split("\n").length - 1;
    const lineHeight = el.scrollHeight / Math.max(1, lines);
    el.scrollTop = Math.max(0, before * lineHeight - el.clientHeight / 2);
  };

  const openFind = () => {
    setView("raw");
    setFinding(true);
    // After the field renders.
    setTimeout(() => findRef.current?.select(), 0);
  };

  const onTextKey = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    const mod = event.ctrlKey || event.metaKey;
    if (mod && !event.altKey && event.key === "Enter" && props.onRun !== undefined) {
      event.preventDefault();
      props.onRun();
    } else if (mod && !event.shiftKey && (event.key === "f" || event.key === "F")) {
      event.preventDefault();
      openFind();
    }
  };

  const onFindKey = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Enter") {
      event.preventDefault();
      if (event.shiftKey) show(hit - 1);
      else show(shownHit ? hit + 1 : hit);
    } else if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      setFinding(false);
      ownRef.current?.focus();
    }
  };

  const pretty = view === "pretty" ? (bytes.length > VIEW_LIMIT_BYTES ? undefined : prettyMessage(value)) : null;
  const minLines = props.minLines ?? 10;

  return (
    <div className={props.fill ? "msg-editor msg-editor-fill" : "msg-editor"} data-wrap={wrap}>
      <div className="msg-editor-bar">
        <div className="segmented" role="group" aria-label={`${props.label}: view`}>
          {(["raw", "pretty", "hex"] as View[]).map((v) => (
            <button key={v} type="button" aria-pressed={view === v} onClick={() => setView(v)}>
              {v === "raw" ? "Raw" : v === "pretty" ? "Pretty" : "Hex"}
            </button>
          ))}
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          aria-pressed={wrap}
          aria-label={`${props.label}: wrap long lines`}
          onClick={() => setWrap((w) => !w)}
        >
          Wrap
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          aria-label={`Find in ${props.label}`}
          aria-keyshortcuts="Control+F"
          aria-expanded={finding}
          onClick={() => (finding ? setFinding(false) : openFind())}
        >
          <Icon name="search" size={13} />
        </button>
        <button
          type="button"
          className={`btn btn-ghost btn-sm${hidden > 0 ? " msg-editor-np" : ""}`}
          aria-pressed={showCodes}
          aria-label={
            hidden === 0
              ? `${props.label}: show non-printing characters as codes`
              : `${props.label}: ${hidden} non-printing, show them as codes`
          }
          title="Show bidirectional, zero-width and control characters as \u{…} codes. The text sent is unchanged."
          onClick={() => setShowCodes((on) => !on)}
        >
          {hidden === 0 ? "¶" : `¶ ${hidden} non-printing`}
        </button>
        <span className="grow" />
        <span className="msg-editor-status muted" aria-live="off">
          {lines} {lines === 1 ? "line" : "lines"} · {bytes.length.toLocaleString()} bytes
          {props.dirty === true && <span className="msg-editor-dirty"> · Edited</span>}
        </span>
      </div>
      {finding && (
        <div className="msg-editor-find" role="search" aria-label={`Find in ${props.label}`}>
          <input
            ref={findRef}
            className="text-input"
            type="search"
            aria-label="Find"
            value={needle}
            onChange={(e) => {
              setNeedle(e.target.value);
              setHit(0);
              setShownHit(false);
            }}
            onKeyDown={onFindKey}
          />
          <span className="muted msg-editor-count" role="status">
            {needle === "" ? "" : matches.length === 0 ? "No match" : `${Math.min(hit + 1, matches.length)} of ${matches.length}`}
          </span>
          <button type="button" className="btn btn-sm" disabled={matches.length === 0} onClick={() => show(hit - 1)}>
            Previous
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={matches.length === 0}
            onClick={() => show(shownHit ? hit + 1 : hit)}
          >
            Next
          </button>
        </div>
      )}
      <label className="sr-only" htmlFor={textId}>
        {props.label}
      </label>
      {marked && (
        <pre
          className="msg-editor-view msg-editor-marked mono"
          tabIndex={0}
          aria-label={`${props.label}, non-printing characters shown as codes`}
          data-lines={minLines}
          onFocus={() => {
            if (props.readOnly !== true) setEditing(true);
          }}
        >
          {markHidden(value)}
        </pre>
      )}
      {view === "raw" ? (
        <textarea
          hidden={marked}
          id={textId}
          ref={setRefs}
          className="text-area msg-editor-text mono"
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          wrap={wrap ? "soft" : "off"}
          readOnly={props.readOnly}
          rows={minLines}
          aria-describedby={props.describedBy}
          value={value}
          onChange={(e) => props.onChange?.(e.target.value)}
          onKeyDown={onTextKey}
          onFocus={() => setEditing(true)}
          onBlur={() => setEditing(false)}
        />
      ) : (
        <pre
          className="msg-editor-view mono"
          tabIndex={0}
          aria-label={`${props.label}, ${view === "pretty" ? "pretty" : "hex"} view`}
          data-lines={minLines}
        >
          {view === "pretty"
            ? pretty === undefined
              ? `Too large to format here (over ${VIEW_LIMIT_BYTES / 1024} KB). Raw shows all of it.`
              : pretty === null
                ? "Nothing to format: the body is not JSON. Raw shows it as it is."
                : showCodes
                  ? markHidden(pretty)
                  : pretty
            : `${hexDump(bytes.subarray(0, HEX_LIMIT_BYTES))}${
                bytes.length > HEX_LIMIT_BYTES
                  ? `\n\nShowing the first ${HEX_LIMIT_BYTES / 1024} KB of ${bytes.length.toLocaleString()} bytes.`
                  : ""
              }`}
        </pre>
      )}
    </div>
  );
}
