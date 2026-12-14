// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Comparer: two items, compared by lines or by words. Items come from HTTP
// history ("Send to Comparer") or are pasted.
import { useId, useMemo, useState } from "react";
import { diff, TooLargeError, type DiffResult, type DiffUnit } from "./diff";
import type { ComparerItem } from "./HistoryView";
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
        {props.label !== "" && <span className="muted mono comparer-source">{props.label}</span>}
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

/** The items live with the app, so they stay while other tools are open. */
export function ComparerView(props: { items: ComparerItems; onChange: (items: ComparerItems) => void }) {
  const { a, b } = props.items;
  const setA = (item: ComparerItem) => props.onChange({ a: item, b });
  const setB = (item: ComparerItem) => props.onChange({ a, b: item });
  const [unit, setUnit] = useState<DiffUnit>("lines");
  const [onlyChanges, setOnlyChanges] = useState(false);

  const result = useMemo<{ ok: DiffResult } | { error: string } | null>(() => {
    if (a.text === "" && b.text === "") return null;
    try {
      return { ok: diff(a.text, b.text, unit) };
    } catch (err: unknown) {
      if (err instanceof TooLargeError) return { error: err.message };
      throw err;
    }
  }, [a.text, b.text, unit]);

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

      {result !== null && "ok" in result && (
        <div className={`diff-view mono diff-${unit}`} aria-label="Differences" role="region" tabIndex={0}>
          {unit === "lines" ? (
            <table className="diff-table">
              <tbody>
                {result.ok.parts.map((p, i) =>
                  onlyChanges && p.kind === "same" ? null : (
                    <tr key={i} className={`diff-${p.kind}`}>
                      <td className="diff-mark" aria-hidden="true">
                        {p.kind === "added" ? "+" : p.kind === "removed" ? "−" : ""}
                      </td>
                      <td className="diff-line">
                        <span className="sr-only">{p.kind === "added" ? "Only in item 2: " : p.kind === "removed" ? "Only in item 1: " : ""}</span>
                        {p.text === "" ? " " : p.text}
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
                  onlyChanges ? null : <span key={i}>{p.text}</span>
                ) : p.kind === "added" ? (
                  <ins key={i} className="diff-added">
                    {p.text}
                  </ins>
                ) : (
                  <del key={i} className="diff-removed">
                    {p.text}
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
