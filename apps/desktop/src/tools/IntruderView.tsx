// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { primaryActionKey } from "../ui/primaryAction";
import { useCallback, useMemo, useRef, useState } from "react";
import { formatError } from "../App";
import { intruderCancel, intruderPreview, intruderRun } from "../api";
import type { IntruderAttack } from "../bindings/IntruderAttack";
import type { IntruderConfig } from "../bindings/IntruderConfig";
import type { IntruderReport } from "../bindings/IntruderReport";
import type { PayloadRule } from "../bindings/PayloadRule";
import type { PayloadSet } from "../bindings/PayloadSet";
import type { PayloadSource } from "../bindings/PayloadSource";
import type { ProjectId } from "../bindings/ProjectId";
import type { Scheme } from "../bindings/Scheme";
import { EmptyState } from "../ui/primitives";
import { useKept } from "./kept";
import { formatBytes, restoreLineEndings, sourceOffset, visibleText } from "./text";
import "./workbench.css";
import { MessageEditor } from "../ui/MessageEditor";

/** Engine limits, mirrored so the form can say so before it asks. */
export const MARKER = "§";
export const MAX_POSITIONS = 50;
export const MAX_LIST_ITEMS = 100_000;
export const MAX_RULES_PER_SET = 20;
export const MAX_GREP_TERMS = 20;

/** What a History row seeds the view with when sent to Intruder. */
export interface IntruderSeed {
  scheme: Scheme;
  host: string;
  port: number;
  template: string;
}

const ATTACK_WORDS: Record<IntruderAttack, string> = {
  sniper: "Sniper",
  battering_ram: "Battering ram",
  pitchfork: "Pitchfork",
  cluster_bomb: "Cluster bomb",
};

const ATTACK_HINTS: Record<IntruderAttack, string> = {
  sniper: "One set. Each position is tried in turn while the others stay as written.",
  battering_ram: "One set. The same payload goes into every position at once.",
  pitchfork: "One set per position. The sets advance together; the run ends with the shortest.",
  cluster_bomb: "One set per position. Every combination of payloads is tried.",
};

const RULE_WORDS: Record<PayloadRule["kind"], string> = {
  prefix: "Add prefix",
  suffix: "Add suffix",
  replace: "Match and replace",
  url_encode_all: "URL-encode all",
  url_decode: "URL-decode",
  base64_encode: "Base64-encode",
  base64_decode: "Base64-decode",
  html_encode: "HTML-encode",
  lowercase: "Lowercase",
  uppercase: "Uppercase",
  sha256_hex: "SHA-256 (hex)",
  reverse: "Reverse",
};

/** Counts the payload positions marked in a template. */
export function countPositions(template: string): number {
  let markers = 0;
  for (const ch of template) if (ch === MARKER) markers += 1;
  return Math.floor(markers / 2);
}

/** How many payload sets an attack of this shape uses. */
export function setsNeeded(attack: IntruderAttack, positions: number): number {
  if (positions === 0) return 0;
  return attack === "sniper" || attack === "battering_ram" ? 1 : positions;
}

function emptySet(): PayloadSet {
  return { source: { kind: "list", items: [] }, rules: [], url_encode: true };
}

/** The lines of a list source, as the textarea shows them. */
function listText(source: PayloadSource): string {
  return source.kind === "list" ? source.items.join("\n") : "";
}

function parseList(text: string): string[] {
  return text.split("\n").filter((line, i, all) => line !== "" || i < all.length - 1);
}

/** Checks a config in the words the form shows. Returns null when it can run. */
export function configProblem(cfg: IntruderConfig): string | null {
  if (cfg.host.trim() === "") return "Enter the target host.";
  if (cfg.port < 1 || cfg.port > 65535) return "The port is between 1 and 65535.";
  const positions = countPositions(cfg.template);
  if (positions === 0) return `Mark at least one payload position with ${MARKER} on each side.`;
  if (positions > MAX_POSITIONS) return `An attack marks at most ${MAX_POSITIONS} positions.`;
  const needed = setsNeeded(cfg.attack, positions);
  for (let i = 0; i < needed; i += 1) {
    const set = cfg.sets[i];
    if (set === undefined) return "Give every payload set a source.";
    if (set.source.kind === "list" && set.source.items.length === 0)
      return `Payload set ${i + 1} has no items.`;
    if (set.source.kind === "numbers" && set.source.step === 0)
      return `Payload set ${i + 1} has a step of 0.`;
    if (set.rules.length > MAX_RULES_PER_SET)
      return `A payload set has at most ${MAX_RULES_PER_SET} processing rules.`;
  }
  if (cfg.grep.matches.length > MAX_GREP_TERMS || cfg.grep.extracts.length > MAX_GREP_TERMS)
    return `Grep takes at most ${MAX_GREP_TERMS} terms.`;
  return null;
}

/** The attacked request in a few words, so results name what they are of. */
function attackName(cfg: IntruderConfig): string {
  const line = cfg.template.split("\n", 1)[0]?.trim() ?? "";
  return `${line.slice(0, 200)} on ${cfg.host}:${cfg.port}`;
}

export function IntruderView(props: {
  projectId: ProjectId;
  seed: IntruderSeed | null;
}) {
  const seed = props.seed;
  const [scheme, setScheme] = useState<Scheme>(seed?.scheme ?? "https");
  const [host, setHost] = useState(seed?.host ?? "");
  const [port, setPort] = useState(seed?.port ?? 443);
  const [http2, setHttp2] = useState(false);
  const [template, setTemplate] = useState(seed?.template ?? "");
  const [attack, setAttack] = useState<IntruderAttack>("sniper");
  const [sets, setSets] = useState<PayloadSet[]>([emptySet()]);
  const [matches, setMatches] = useState("");
  const [extracts, setExtracts] = useState("");
  const [matchCase, setMatchCase] = useState(false);
  const [reflected, setReflected] = useState(false);
  const [updateLength, setUpdateLength] = useState(true);

  // The attack belongs to the project, not to this view: it goes on, and can
  // be stopped, whatever is shown meanwhile.
  const [report, setReport] = useKept<{ of: string; result: IntruderReport } | null>(props.projectId, "intruder.report", null);
  const [running, setRunning] = useKept(props.projectId, "intruder.running", false);
  const [error, setError] = useKept<string | null>(props.projectId, "intruder.error", null);
  const [preview, setPreview] = useState<string | null>(null);
  /** The template as it arrived, to restore CRLF line ends in bodies after edits. */
  const [original, setOriginal] = useState(seed?.template ?? "");

  // A request sent here while the view is open replaces the target and the
  // template. An attack that is running, and its Cancel, stay.
  const [applied, setApplied] = useState(seed);
  if (seed !== null && seed !== applied) {
    setApplied(seed);
    setScheme(seed.scheme);
    setHost(seed.host);
    setPort(seed.port);
    setHttp2(false);
    setTemplate(seed.template);
    setOriginal(seed.template);
    setPreview(null);
  }
  const templateRef = useRef<HTMLTextAreaElement | null>(null);
  const setTemplateEl = useCallback((el: HTMLTextAreaElement | null) => {
    templateRef.current = el;
  }, []);

  const positions = useMemo(() => countPositions(template), [template]);
  const needed = setsNeeded(attack, positions);
  const count = Math.max(1, needed);
  // The sets to show and run: the authored list padded to the length the attack needs.
  const shown = useMemo(
    () => Array.from({ length: count }, (_, i) => sets[i] ?? emptySet()),
    [sets, count],
  );

  const editSet = useCallback((i: number, next: PayloadSet) => {
    setSets((prev) => {
      const out = [...prev];
      while (out.length <= i) out.push(emptySet());
      out[i] = next;
      return out;
    });
  }, []);

  const buildConfig = useCallback(
    (): IntruderConfig => ({
      scheme,
      host: host.trim(),
      port,
      http2,
      template,
      attack,
      sets: shown,
      grep: {
        matches: matches.split("\n").map((m) => m.trim()).filter((m) => m !== ""),
        match_case: matchCase,
        extracts: extracts.split("\n").map((e) => e.trim()).filter((e) => e !== ""),
        reflected,
      },
      update_length: updateLength,
    }),
    [scheme, host, port, http2, template, attack, shown, matches, matchCase, extracts, reflected, updateLength],
  );

  const markSelection = useCallback(() => {
    const el = templateRef.current;
    if (el === null) return;
    // The text area counts a CRLF as one character; the template holds two.
    const start = sourceOffset(template, el.selectionStart);
    const end = sourceOffset(template, el.selectionEnd);
    if (start === end) return;
    const next = `${template.slice(0, start)}${MARKER}${template.slice(start, end)}${MARKER}${template.slice(end)}`;
    setTemplate(next);
  }, [template]);

  const onPreview = useCallback(async () => {
    const cfg = buildConfig();
    const problem = configProblem(cfg);
    if (problem !== null) {
      setError(problem);
      setPreview(null);
      return;
    }
    setError(null);
    try {
      const r = await intruderPreview(cfg);
      const base = `${r.total} ${r.total === 1 ? "request" : "requests"} across ${r.positions} ${r.positions === 1 ? "position" : "positions"}.`;
      setPreview(r.truncated ? `${base} One run sends the first ${r.total}; narrow the set to send the rest.` : base);
    } catch (e) {
      setError(formatError(e));
      setPreview(null);
    }
  }, [buildConfig, setError]);

  const onRun = useCallback(async () => {
    if (running) return;
    const cfg = buildConfig();
    const problem = configProblem(cfg);
    if (problem !== null) {
      setError(problem);
      return;
    }
    setError(null);
    setPreview(null);
    setRunning(true);
    try {
      const result = await intruderRun(props.projectId, cfg);
      setReport({ of: attackName(cfg), result });
    } catch (e) {
      setError(formatError(e));
    } finally {
      setRunning(false);
    }
  }, [buildConfig, props.projectId, running, setError, setReport, setRunning]);

  const onCancel = useCallback(() => {
    intruderCancel(props.projectId).catch(() => {});
  }, [props.projectId]);

  return (
    <div className="view-container view-container-wide intruder-view" onKeyDown={primaryActionKey(() => void onRun(), !running)}>
      <header className="view-header">
        <h1>Intruder</h1>
        <p className="view-sub">
          Fire a request many times with payloads in the positions you mark. Every request passes the scope
          gate and is recorded in Logger as Intruder.
        </p>
      </header>

      {/* One column; two at wide widths: the request beside its payloads. */}
      <div className="intruder-columns">
        <div className="intruder-col">
          <section className="access-section">
            <h2>Target</h2>
            <div className="intruder-target">
              <label className="form-field">
                <span className="form-label">Target scheme</span>
                <select className="text-input" value={scheme} onChange={(e) => setScheme(e.target.value as Scheme)}>
                  <option value="https">https</option>
                  <option value="http">http</option>
                </select>
              </label>
              <label className="form-field grow">
                <span className="form-label">Target host</span>
                <input className="text-input" value={host} onChange={(e) => setHost(e.target.value)} />
              </label>
              <label className="form-field">
                <span className="form-label">Target port</span>
                <input
                  className="text-input"
                  type="number"
                  min={1}
                  max={65535}
                  value={port}
                  onChange={(e) => setPort(Number(e.target.value))}
                />
              </label>
              <label className="intruder-check">
                <input type="checkbox" checked={http2} onChange={(e) => setHttp2(e.target.checked)} /> HTTP/2
              </label>
            </div>
          </section>

          <section className="access-section">
            <div className="intruder-row-head">
              <h2>Positions</h2>
              <button type="button" className="btn btn-sm" onClick={markSelection}>
                Mark selection
              </button>
              <span className="muted">
                {positions} {positions === 1 ? "position" : "positions"} marked
              </span>
            </div>
            <MessageEditor
              label="Request template"
              textareaRef={setTemplateEl}
              value={template}
              onChange={(text) => setTemplate(restoreLineEndings(text, original))}
              minLines={12}
            />
            <p className="field-hint">
              Select the text to replace and press Mark selection, or wrap it in {MARKER} by hand. Send a request
              here with Send to Intruder in Proxy history.
            </p>
          </section>

          <section className="access-section">
            <h2>Attack type</h2>
            <select className="text-input" value={attack} onChange={(e) => setAttack(e.target.value as IntruderAttack)}>
              {(Object.keys(ATTACK_WORDS) as IntruderAttack[]).map((a) => (
                <option key={a} value={a}>
                  {ATTACK_WORDS[a]}
                </option>
              ))}
            </select>
            <p className="field-hint">{ATTACK_HINTS[attack]}</p>
          </section>
        </div>
        <div className="intruder-col">
          <section className="access-section">
            <h2>Payload sets</h2>
            {shown.map((set, i) => (
              <SetEditor
                key={i}
                label={needed > 1 ? `Set ${i + 1} (position ${i + 1})` : "Payload set"}
                set={set}
                onChange={(next) => editSet(i, next)}
              />
            ))}
          </section>

          <section className="access-section">
            <h2>Grep</h2>
            <div className="intruder-grep">
              <label className="form-field grow">
                <span className="form-label">Match terms (one per line)</span>
                <textarea className="text-input mono" rows={3} value={matches} onChange={(e) => setMatches(e.target.value)} />
              </label>
              <label className="form-field grow">
                <span className="form-label">Extract patterns (regex, one per line)</span>
                <textarea className="text-input mono" rows={3} value={extracts} onChange={(e) => setExtracts(e.target.value)} />
              </label>
            </div>
            <div className="intruder-grep-opts">
              <label className="intruder-check">
                <input type="checkbox" checked={matchCase} onChange={(e) => setMatchCase(e.target.checked)} /> Case-sensitive match
              </label>
              <label className="intruder-check">
                <input type="checkbox" checked={reflected} onChange={(e) => setReflected(e.target.checked)} /> Flag reflected payloads
              </label>
              <label className="intruder-check">
                <input type="checkbox" checked={updateLength} onChange={(e) => setUpdateLength(e.target.checked)} /> Update Content-Length
              </label>
            </div>
          </section>
        </div>
      </div>

      <div className="intruder-actions">
        <button type="button" className="btn" onClick={onPreview} disabled={running}>
          Preview
        </button>
        {running ? (
          <button type="button" className="btn btn-danger" onClick={onCancel}>
            Cancel
          </button>
        ) : (
          <button type="button" className="btn btn-primary" onClick={onRun}>
            Start attack
          </button>
        )}
        {preview !== null && <span className="muted">{preview}</span>}
        {running && <span className="muted">Running…</span>}
      </div>

      {error !== null && (
        <div className="notice notice-error ws-alert" role="status">
          {error}
        </div>
      )}

      {report !== null && <Results report={report.result} of={report.of} />}
    </div>
  );
}

function SetEditor(props: {
  label: string;
  set: PayloadSet;
  onChange: (set: PayloadSet) => void;
}) {
  const { set } = props;
  const setSource = (source: PayloadSource) => props.onChange({ ...set, source });
  // The list as typed: a trailing new line has no item yet, so the text is
  // kept apart from the items, or Enter at the end would be thrown away.
  const [listDraft, setListDraft] = useState("");
  const items = set.source.kind === "list" ? set.source.items : null;
  const listShown =
    items !== null && parseList(listDraft).join("\n") === items.join("\n") ? listDraft : listText(set.source);
  const num = set.source.kind === "numbers" ? set.source : null;
  return (
    <div className="intruder-set">
      <div className="intruder-row-head">
        <strong>{props.label}</strong>
        <select
          className="text-input"
          value={set.source.kind}
          onChange={(e) => {
            const kind = e.target.value as PayloadSource["kind"];
            if (kind === "list") setSource({ kind: "list", items: [] });
            else if (kind === "numbers") setSource({ kind: "numbers", from: 1, to: 100, step: 1, hex: false, min_digits: 0 });
            else setSource({ kind: "null", count: 10 });
          }}
        >
          <option value="list">List</option>
          <option value="numbers">Numbers</option>
          <option value="null">Null (repeat the base request)</option>
        </select>
      </div>

      {set.source.kind === "list" && (
        <label className="form-field">
          <span className="form-label">Items (one per line)</span>
          <textarea
            className="text-input mono"
            rows={8}
            spellCheck={false}
            value={listShown}
            onChange={(e) => {
              setListDraft(e.target.value);
              setSource({ kind: "list", items: parseList(e.target.value).slice(0, MAX_LIST_ITEMS) });
            }}
          />
        </label>
      )}

      {num !== null && (
        <div className="intruder-numbers">
          <label className="form-field">
            <span className="form-label">From</span>
            <input className="text-input" type="number" value={num.from} onChange={(e) => setSource({ ...num, from: Number(e.target.value) })} />
          </label>
          <label className="form-field">
            <span className="form-label">To</span>
            <input className="text-input" type="number" value={num.to} onChange={(e) => setSource({ ...num, to: Number(e.target.value) })} />
          </label>
          <label className="form-field">
            <span className="form-label">Step</span>
            <input className="text-input" type="number" value={num.step} onChange={(e) => setSource({ ...num, step: Number(e.target.value) })} />
          </label>
          <label className="form-field">
            <span className="form-label">Min digits</span>
            <input className="text-input" type="number" min={0} value={num.min_digits} onChange={(e) => setSource({ ...num, min_digits: Number(e.target.value) })} />
          </label>
          <label className="intruder-check">
            <input type="checkbox" checked={num.hex} onChange={(e) => setSource({ ...num, hex: e.target.checked })} /> Hex
          </label>
        </div>
      )}

      {set.source.kind === "null" && (
        <label className="form-field">
          <span className="form-label">Count</span>
          <input
            className="text-input"
            type="number"
            min={1}
            value={set.source.count}
            onChange={(e) => setSource({ kind: "null", count: Number(e.target.value) })}
          />
        </label>
      )}

      <RuleList rules={set.rules} onChange={(rules) => props.onChange({ ...set, rules })} />
      <label className="intruder-check">
        <input type="checkbox" checked={set.url_encode} onChange={(e) => props.onChange({ ...set, url_encode: e.target.checked })} /> URL-encode
        the characters Burp encodes by default
      </label>
    </div>
  );
}

function RuleList(props: { rules: PayloadRule[]; onChange: (rules: PayloadRule[]) => void }) {
  const add = () => {
    if (props.rules.length >= MAX_RULES_PER_SET) return;
    props.onChange([...props.rules, { kind: "prefix", text: "" }]);
  };
  const setRule = (i: number, rule: PayloadRule) => props.onChange(props.rules.map((r, j) => (j === i ? rule : r)));
  const remove = (i: number) => props.onChange(props.rules.filter((_, j) => j !== i));
  return (
    <div className="intruder-rules">
      <div className="intruder-row-head">
        <span className="form-label">Processing rules</span>
        <button type="button" className="btn btn-sm" onClick={add} disabled={props.rules.length >= MAX_RULES_PER_SET}>
          Add rule
        </button>
      </div>
      {props.rules.map((rule, i) => (
        <div className="intruder-rule" key={i}>
          <select
            className="text-input"
            value={rule.kind}
            onChange={(e) => {
              const kind = e.target.value as PayloadRule["kind"];
              if (kind === "prefix" || kind === "suffix") setRule(i, { kind, text: "" });
              else if (kind === "replace") setRule(i, { kind, pattern: "", replacement: "" });
              else setRule(i, { kind } as PayloadRule);
            }}
          >
            {(Object.keys(RULE_WORDS) as PayloadRule["kind"][]).map((k) => (
              <option key={k} value={k}>
                {RULE_WORDS[k]}
              </option>
            ))}
          </select>
          {(rule.kind === "prefix" || rule.kind === "suffix") && (
            <input className="text-input mono grow" value={rule.text} onChange={(e) => setRule(i, { ...rule, text: e.target.value })} placeholder="Text" aria-label={`Rule ${i + 1} text`} />
          )}
          {rule.kind === "replace" && (
            <>
              <input className="text-input mono grow" value={rule.pattern} onChange={(e) => setRule(i, { ...rule, pattern: e.target.value })} placeholder="Match" aria-label={`Rule ${i + 1} match`} />
              <input className="text-input mono grow" value={rule.replacement} onChange={(e) => setRule(i, { ...rule, replacement: e.target.value })} placeholder="Replacement" aria-label={`Rule ${i + 1} replacement`} />
            </>
          )}
          <button type="button" className="btn btn-sm btn-danger" onClick={() => remove(i)}>
            Remove
          </button>
        </div>
      ))}
    </div>
  );
}

function Results(props: { report: IntruderReport; of: string }) {
  const { report } = props;
  if (report.rows.length === 0) {
    return (
      <EmptyState icon="list" title="No requests were sent" level={3}>
        Check the scope rules and the target, then run again.
      </EmptyState>
    );
  }
  return (
    <section className="access-section access-results">
      <h2>
        Results{report.truncated ? ` (first ${report.total})` : ""}
      </h2>
      <p className="muted mono wrap">{visibleText(props.of)}</p>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">#</th>
              <th scope="col">Payload</th>
              <th scope="col">Status</th>
              <th scope="col">Length</th>
              {report.match_terms.map((t) => (
                <th scope="col" key={`m-${t}`} title={t}>
                  {t}
                </th>
              ))}
              {report.extract_terms.map((t) => (
                <th scope="col" key={`e-${t}`} title={t}>
                  {t}
                </th>
              ))}
              {report.rows.some((r) => r.reflected) && <th scope="col">Reflected</th>}
              <th scope="col">Error</th>
            </tr>
          </thead>
          <tbody>
            {report.rows.map((row) => (
              <tr key={row.index}>
                <td>{row.index}</td>
                <td className="mono wrap">{visibleText(row.payloads.join(" · "))}</td>
                <td>{row.status ?? "—"}</td>
                <td>{row.body_size === null ? "—" : formatBytes(row.body_size)}</td>
                {report.match_terms.map((t, i) => (
                  <td key={`m-${t}`}>{row.matches[i] ? "yes" : ""}</td>
                ))}
                {report.extract_terms.map((t, i) => (
                  <td key={`e-${t}`} className="mono wrap">
                    {row.extracts[i] ?? ""}
                  </td>
                ))}
                {report.rows.some((r) => r.reflected) && <td>{row.reflected ? "yes" : ""}</td>}
                <td className="muted">{visibleText(row.error ?? "")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
