// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import { useKept } from "./kept";
import { matchRules, matchRulesSet, matchRulesTest } from "../api";
import type { HeldDirection } from "../bindings/HeldDirection";
import type { MatchRule } from "../bindings/MatchRule";
import type { MatchTarget } from "../bindings/MatchTarget";
import type { ProjectId } from "../bindings/ProjectId";
import { primaryActionKey } from "../ui/primaryAction";
import { EmptyState } from "../ui/primitives";
import { byLabel, useFocusNext } from "../ui/useFocusNext";
import "./workbench.css";

/** The engine refuses more; the form stops here first. */
export const MAX_MATCH_RULES = 100;
export const MAX_COMMENT_CHARS = 200;

export const TARGET_WORDS: Record<MatchTarget, string> = {
  request_head: "Request header",
  request_body: "Request body",
  response_head: "Response header",
  response_body: "Response body",
};

const TARGETS: MatchTarget[] = [
  "request_head",
  "request_body",
  "response_head",
  "response_body",
];

export function blankRule(): MatchRule {
  return {
    enabled: true,
    target: "request_head",
    regex: false,
    pattern: "",
    replacement: "",
    comment: "",
  };
}

/** Swaps rule `i` with its neighbour; rules apply top to bottom. */
export function moveRule(
  rules: MatchRule[],
  i: number,
  by: -1 | 1,
): MatchRule[] {
  const j = i + by;
  if (j < 0 || j >= rules.length) return rules;
  return rules.map((r, k) =>
    k === i ? rules[j] : k === j ? rules[i] : r,
  ) as MatchRule[];
}

/** What the form can say before asking the engine, which checks the rest. */
export function ruleProblem(rule: MatchRule, position: number): string | null {
  const isHead =
    rule.target === "request_head" || rule.target === "response_head";
  if (rule.pattern === "" && !isHead)
    return `Rule ${position}: a body rule needs something to match.`;
  if (rule.pattern === "" && rule.replacement.trim() === "")
    return `Rule ${position}: with nothing to match, the rule adds its replacement as a header line, so give one.`;
  if (isHead && /[\r\n\0]/.test(rule.replacement))
    return `Rule ${position}: a header replacement must stay on one line.`;
  if (rule.comment.length > MAX_COMMENT_CHARS)
    return `Rule ${position}: the comment is over ${MAX_COMMENT_CHARS} characters.`;
  return null;
}

function same(a: MatchRule[], b: MatchRule[]): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

function RuleRow(props: {
  rule: MatchRule;
  index: number;
  count: number;
  onChange: (rule: MatchRule) => void;
  onMove: (by: -1 | 1) => void;
  onRemove: () => void;
}) {
  const { rule, index: i } = props;
  const n = i + 1;
  const set = (patch: Partial<MatchRule>) =>
    props.onChange({ ...rule, ...patch });
  const isHead =
    rule.target === "request_head" || rule.target === "response_head";
  return (
    <tr className={rule.enabled ? undefined : "muted"}>
      <td>
        <input
          type="checkbox"
          aria-label={`Rule ${n} on`}
          checked={rule.enabled}
          onChange={(e) => set({ enabled: e.target.checked })}
        />
      </td>
      <td>
        <select
          className="text-input"
          aria-label={`Rule ${n} applies to`}
          value={rule.target}
          onChange={(e) => set({ target: e.target.value as MatchTarget })}
        >
          {TARGETS.map((t) => (
            <option key={t} value={t}>
              {TARGET_WORDS[t]}
            </option>
          ))}
        </select>
      </td>
      <td>
        <input
          className="text-input mono"
          aria-label={`Rule ${n} match`}
          value={rule.pattern}
          placeholder={isHead ? "(empty: add a header line)" : ""}
          spellCheck={false}
          autoComplete="off"
          onChange={(e) => set({ pattern: e.target.value })}
        />
      </td>
      <td>
        <input
          className="text-input mono"
          aria-label={`Rule ${n} replace`}
          value={rule.replacement}
          placeholder={
            isHead ? "(empty: remove the line)" : "(empty: remove the match)"
          }
          spellCheck={false}
          autoComplete="off"
          onChange={(e) => set({ replacement: e.target.value })}
        />
      </td>
      <td>
        <input
          type="checkbox"
          aria-label={`Rule ${n} is a regular expression`}
          checked={rule.regex}
          onChange={(e) => set({ regex: e.target.checked })}
        />
      </td>
      <td>
        <input
          className="text-input"
          aria-label={`Rule ${n} comment`}
          value={rule.comment}
          maxLength={MAX_COMMENT_CHARS}
          onChange={(e) => set({ comment: e.target.value })}
        />
      </td>
      <td className="mr-actions">
        <button
          type="button"
          className="btn btn-sm"
          aria-label={`Move rule ${n} up`}
          disabled={i === 0}
          onClick={() => props.onMove(-1)}
        >
          Up
        </button>
        <button
          type="button"
          className="btn btn-sm"
          aria-label={`Move rule ${n} down`}
          disabled={i === props.count - 1}
          onClick={() => props.onMove(1)}
        >
          Down
        </button>
        <button
          type="button"
          className="btn btn-sm"
          aria-label={`Remove rule ${n}`}
          onClick={props.onRemove}
        >
          Remove
        </button>
      </td>
    </tr>
  );
}

const NO_RULES: MatchRule[] = [];

export function MatchReplaceView(props: { projectId: ProjectId }) {
  const { projectId } = props;
  const [saved, setSaved] = useState<MatchRule[] | null>(null);
  // Rules changed and not saved yet stay while other tools are open.
  const [draft, setDraft] = useKept<MatchRule[] | null>(projectId, "match.rules", null);
  const rules = draft ?? saved ?? NO_RULES;
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedNote, setSavedNote] = useState(false);
  const [direction, setDirection] = useState<HeldDirection>("request");
  const [sample, setSample] = useState("");
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{
    changed: string | null;
  } | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const mounted = useRef(true);
  // After a keyboard edit moves rows about, focus stays with the operator's place.
  const { root: rulesRef, focusNext } = useFocusNext<HTMLElement>();

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    matchRules(projectId).then(
      (list) => {
        if (!mounted.current) return;
        setSaved(list);
      },
      (e: unknown) => {
        if (mounted.current) setLoadError(formatError(e));
      },
    );
  }, [projectId]);

  const edit = (next: MatchRule[]) => {
    setDraft(next);
    setSavedNote(false);
    setSaveError(null);
  };

  const save = useCallback(async () => {
    const problem = rules
      .map((r, i) => ruleProblem(r, i + 1))
      .find((p) => p !== null);
    if (problem) {
      setSaveError(problem);
      return;
    }
    setSaving(true);
    setSaveError(null);
    try {
      const list = await matchRulesSet(projectId, rules);
      // What was changed while it was being saved is not saved yet.
      setDraft((now) => (now === draft ? null : now));
      if (!mounted.current) return;
      setSaved(list);
      setSavedNote(true);
    } catch (e) {
      if (mounted.current) setSaveError(formatError(e));
    } finally {
      if (mounted.current) setSaving(false);
    }
  }, [projectId, rules, draft, setDraft]);

  const test = useCallback(async () => {
    setTesting(true);
    setTestError(null);
    setTestResult(null);
    try {
      const result = await matchRulesTest(rules, direction, sample);
      if (mounted.current) setTestResult(result);
    } catch (e) {
      if (mounted.current) setTestError(formatError(e));
    } finally {
      if (mounted.current) setTesting(false);
    }
  }, [rules, direction, sample]);

  if (loadError !== null) {
    return (
      <p className="notice notice-error" role="alert">
        Could not load the rules: {loadError}
      </p>
    );
  }
  if (saved === null) return <p className="muted">Loading rules…</p>;

  const dirty = !same(rules, saved);
  const full = rules.length >= MAX_MATCH_RULES;

  return (
    <div className="mr-view">
      <section
        ref={rulesRef}
        aria-labelledby="mr-title"
        className="mr-rules"
        onKeyDown={(e) => primaryActionKey(() => void save(), dirty && !saving)(e)}
      >
        <header className="view-header">
          <h1 id="mr-title">Match and replace</h1>
          <p className="view-sub">
            The proxy applies these rules, top to bottom, to every request and
            response it passes, before Intercept shows them. Header rules work
            line by line: a rule with nothing to match adds its replacement as a
            new line, and a line replaced with nothing is removed. History keeps
            the message as it was before the rules. Ctrl+Enter saves.
          </p>
        </header>
        {rules.length === 0 ? (
          <EmptyState icon="swap" title="No rules">
            Add a rule to change traffic as it passes, for example to swap a
            header or hide a value.
          </EmptyState>
        ) : (
          <table className="data-table mr-table">
            <thead>
              <tr>
                <th scope="col">On</th>
                <th scope="col">Applies to</th>
                <th scope="col">Match</th>
                <th scope="col">Replace</th>
                <th scope="col">Regex</th>
                <th scope="col">Comment</th>
                <th scope="col">
                  <span className="sr-only">Order and remove</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rules.map((rule, i) => (
                <RuleRow
                  key={i}
                  rule={rule}
                  index={i}
                  count={rules.length}
                  onChange={(r) => edit(rules.map((x, j) => (j === i ? r : x)))}
                  onMove={(by) => {
                    const to = Math.min(rules.length, Math.max(1, i + 1 + by));
                    const way = by < 0 ? "up" : "down";
                    focusNext(byLabel(`Move rule ${to} ${way}`), byLabel(`Move rule ${to} ${way === "up" ? "down" : "up"}`));
                    edit(moveRule(rules, i, by));
                  }}
                  onRemove={() => {
                    // The rule that takes its place, else the one before, else Add rule.
                    focusNext(byLabel(`Remove rule ${i + 1}`), byLabel(`Remove rule ${i}`), "[data-add-rule]");
                    edit(rules.filter((_, j) => j !== i));
                  }}
                />
              ))}
            </tbody>
          </table>
        )}
        <div className="inline-confirm">
          <button
            type="button"
            className="btn"
            data-add-rule=""
            disabled={full}
            onClick={() => {
              focusNext(byLabel(`Rule ${rules.length + 1} applies to`));
              edit([...rules, blankRule()]);
            }}
          >
            Add rule
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!dirty || saving}
            onClick={() => void save()}
          >
            {saving ? "Saving…" : "Save rules"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={!dirty || saving}
            onClick={() => edit(saved)}
          >
            Discard changes
          </button>
          {full && (
            <span className="muted">At most {MAX_MATCH_RULES} rules.</span>
          )}
        </div>
        {saveError !== null && (
          <p className="notice notice-error" role="alert">
            {saveError}
          </p>
        )}
        {savedNote && !dirty && (
          <p role="status" className="muted">
            Saved. A running proxy uses these rules from its next message.
          </p>
        )}
      </section>

      <section
        aria-labelledby="mr-test-title"
        className="section mr-test"
        onKeyDown={(e) => primaryActionKey(() => void test(), !testing && sample !== "")(e)}
      >
        <h2 id="mr-test-title">Try the rules</h2>
        <p className="field-hint">
          Paste a whole request or response to see what the rules on this page,
          saved or not, would make of it. Nothing is sent. Ctrl+Enter tries
          them.
        </p>
        <div className="inline-confirm">
          <label className="form-field">
            <span className="form-label">Message is a</span>
            <select
              className="text-input"
              value={direction}
              onChange={(e) => setDirection(e.target.value as HeldDirection)}
            >
              <option value="request">Request</option>
              <option value="response">Response</option>
            </select>
          </label>
          <button
            type="button"
            className="btn"
            disabled={testing || sample === ""}
            onClick={() => void test()}
          >
            {testing ? "Trying…" : "Try rules"}
          </button>
        </div>
        <textarea
          className="text-input mono mr-sample"
          aria-label="Message to try"
          rows={8}
          spellCheck={false}
          value={sample}
          onChange={(e) => {
            setSample(e.target.value);
            setTestResult(null);
          }}
        />
        {testError !== null && (
          <p className="notice notice-error" role="alert">
            {testError}
          </p>
        )}
        {testResult !== null &&
          (testResult.changed === null ? (
            <p role="status" className="muted">
              No rule changed this message.
            </p>
          ) : (
            <div role="status">
              <p className="form-label">After the rules</p>
              <pre
                className="mono mr-result"
                aria-label="Message after the rules"
              >
                {testResult.changed}
              </pre>
            </div>
          ))}
      </section>
    </div>
  );
}
