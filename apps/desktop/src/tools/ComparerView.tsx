// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Comparer: two items, compared by lines or by words. Items come from HTTP
// history ("Send to Comparer") or are pasted. The real text is compared; what
// differs only in a character that is not seen shows its code.
import { useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { diff, TooLargeError, type DiffPart, type DiffResult, type DiffUnit } from "./diff";
import type { ComparerItem } from "./HistoryView";
import { visibleText } from "./text";
import "./workbench.css";

function ItemBox(props: {
  title: string;
  label: string;
  text: string;
  onChange: (text: string) => void;
}) {
  const id = useId();
  return (
    <div className="comparer-item">
      <div className="comparer-item-head">
        <label htmlFor={id} className="form-label">
          {props.title}
        </label>
        {props.label !== "" && <span className="muted mono comparer-source">{visibleText(props.label)}</span>}
      </div>
      <textarea
        id={id}
        className="text-input mono comparer-text"
        spellCheck={false}
        value={props.text}
        placeholder="Paste text, or use Send to Comparer in HTTP history"
        onChange={(e) => props.onChange(e.target.value)}
      />
    </div>
  );
}

export interface ComparerItems {
  a: ComparerItem;
  b: ComparerItem;
}

export const EMPTY_COMPARER: ComparerItems = { a: { label: "", text: "" }, b: { label: "", text: "" } };

/** An item sent from history fills the first empty slot, else replaces item 2. */
export function takeIntoComparer(items: ComparerItems, item: ComparerItem): ComparerItems {
  return items.a.text === "" ? { ...items, a: item } : { ...items, b: item };
}

/**
 * Numbers each run of changed parts (a removal and the addition that replaces
 * it count as one change), so N and P step from change to change.
 */
export function changeRuns(parts: DiffPart[]): Array<number | null> {
  let run = -1;
  let inRun = false;
  return parts.map((p) => {
    if (p.kind === "same") {
      inRun = false;
      return null;
    }
    if (!inRun) {
      run += 1;
      inRun = true;
    }
    return run;
  });
}

/** The items live with the app, so they stay while other tools are open. */
export function ComparerView(props: { items: ComparerItems; onChange: (items: ComparerItems) => void }) {
  const { a, b } = props.items;
  const setA = (item: ComparerItem) => props.onChange({ a: item, b });
  const setB = (item: ComparerItem) => props.onChange({ a, b: item });
  const [unit, setUnit] = useState<DiffUnit>("lines");
  const [onlyChanges, setOnlyChanges] = useState(false);
  const [current, setCurrent] = useState<number | null>(null);
  const viewRef = useRef<HTMLDivElement>(null);

  const result = useMemo<{ ok: DiffResult } | { error: string } | null>(() => {
    if (a.text === "" && b.text === "") return null;
    try {
      return { ok: diff(a.text, b.text, unit) };
    } catch (err: unknown) {
      if (err instanceof TooLargeError) return { error: err.message };
      throw err;
    }
  }, [a.text, b.text, unit]);

  const runs = useMemo(() => (result !== null && "ok" in result ? changeRuns(result.ok.parts) : []), [result]);
  const changes = runs.reduce<number>((n, r) => (r === null ? n : Math.max(n, r + 1)), 0);
  // A change picked before the text changed may no longer exist.
  const at = current !== null && current < changes ? current : null;

  const go = (by: 1 | -1) => {
    if (changes === 0) return;
    const next = at === null ? (by === 1 ? 0 : changes - 1) : (at + by + changes) % changes;
    setCurrent(next);
    viewRef.current
      ?.querySelector(`[data-change="${next}"]`)
      ?.scrollIntoView?.({ block: "center" });
  };

  const onDiffKey = (event: KeyboardEvent) => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key === "n" || event.key === "j") go(1);
    else if (event.key === "p" || event.key === "k") go(-1);
    else return;
    event.preventDefault();
  };

  // Only the first part of a run is a stop, so a scroll lands on its start.
  const changeAttrs = (i: number, kind: string): { "data-change"?: number; className: string } => {
    const run = runs[i];
    if (run === null || run === undefined) return { className: kind };
    const first = i === 0 || runs[i - 1] !== run;
    return {
      ...(first ? { "data-change": run } : {}),
      className: run === at ? `${kind} is-current` : kind,
    };
  };

  return (
    <div className="view-container view-container-wide workbench">
      <header className="view-header">
        <div>
          <h1>Comparer</h1>
          <p className="view-sub">See what differs between two requests, responses or any text.</p>
        </div>
      </header>

      <div className="comparer-inputs">
        <ItemBox title="Item 1" label={a.label} text={a.text} onChange={(text) => setA({ label: "", text })} />
        <ItemBox title="Item 2" label={b.label} text={b.text} onChange={(text) => setB({ label: "", text })} />
      </div>

      <div className="comparer-bar">
        <div className="segmented" role="group" aria-label="Compare by">
          <button type="button" aria-pressed={unit === "lines"} onClick={() => setUnit("lines")}>
            Lines
          </button>
          <button type="button" aria-pressed={unit === "words"} onClick={() => setUnit("words")}>
            Words
          </button>
        </div>
        <label className="checkbox-label">
          <input type="checkbox" checked={onlyChanges} onChange={(e) => setOnlyChanges(e.target.checked)} />
          Changes only
        </label>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => {
            props.onChange({ a: b, b: a });
          }}
        >
          Swap
        </button>
        <button
          type="button"
          className="btn btn-sm btn-ghost"
          onClick={() => {
            props.onChange(EMPTY_COMPARER);
          }}
        >
          Clear both
        </button>
        {changes > 0 && (
          <div className="comparer-nav" role="group" aria-label="Go to a change">
            <button type="button" className="btn btn-sm" aria-keyshortcuts="P" onClick={() => go(-1)}>
              Previous change
            </button>
            <button type="button" className="btn btn-sm" aria-keyshortcuts="N" onClick={() => go(1)}>
              Next change
            </button>
            <span className="muted comparer-at" aria-live="polite">
              {at === null ? `${changes} change${changes === 1 ? "" : "s"}` : `Change ${at + 1} of ${changes}`}
            </span>
          </div>
        )}
        <span className="grow" />
        {result !== null && "ok" in result && (
          <span className="comparer-summary" role="status">
            {result.ok.added === 0 && result.ok.removed === 0 ? (
              "The items are identical."
            ) : (
              <>
                <span className="diff-count diff-count-removed">−{result.ok.removed}</span>
                <span className="diff-count diff-count-added">+{result.ok.added}</span>
                <span className="muted">{unit === "lines" ? "lines" : "changed passages"}</span>
              </>
            )}
          </span>
        )}
      </div>

      {result !== null && "error" in result && (
        <div className="notice notice-error" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{result.error}</span>
        </div>
      )}

      {result === null && (
        <p className="muted comparer-hint">
          The differences appear here, line by line or word by word, as soon as either item has text.
        </p>
      )}

      {result !== null && "ok" in result && (
        <div
          ref={viewRef}
          className={`diff-view mono diff-${unit}`}
          aria-label="Differences"
          aria-keyshortcuts="N P"
          role="region"
          tabIndex={0}
          onKeyDown={onDiffKey}
        >
          {unit === "lines" ? (
            <table className="diff-table">
              <tbody>
                {result.ok.parts.map((p, i) =>
                  onlyChanges && p.kind === "same" ? null : (
                    <tr key={i} {...changeAttrs(i, `diff-${p.kind}`)}>
                      <td className="diff-mark" aria-hidden="true">
                        {p.kind === "added" ? "+" : p.kind === "removed" ? "−" : ""}
                      </td>
                      <td className="diff-line">
                        <span className="sr-only">{p.kind === "added" ? "Only in item 2: " : p.kind === "removed" ? "Only in item 1: " : ""}</span>
                        {p.text === "" ? " " : visibleText(p.text)}
                      </td>
                    </tr>
                  ),
                )}
              </tbody>
            </table>
          ) : (
            <p className="diff-words">
              {result.ok.parts.map((p, i) =>
                p.kind === "same" ? (
                  onlyChanges ? null : <span key={i}>{visibleText(p.text)}</span>
                ) : p.kind === "added" ? (
                  <ins key={i} {...changeAttrs(i, "diff-added")}>
                    {visibleText(p.text)}
                  </ins>
                ) : (
                  <del key={i} {...changeAttrs(i, "diff-removed")}>
                    {visibleText(p.text)}
                  </del>
                ),
              )}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
