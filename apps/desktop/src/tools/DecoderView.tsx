// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Decoder: a chain of panes. Each pane's text can be encoded, decoded or
// hashed into the pane below it. Everything runs in this window.
import { useId, useRef, useState } from "react";
import { Icon } from "../ui/Icon";
import { primaryActionKey } from "../ui/primaryAction";
import { useFocusNext } from "../ui/useFocusNext";
import { apply, DecodeError, smartDecode, TRANSFORMS, type Transform } from "./codec";
import "./workbench.css";

interface Step {
  key: number;
  text: string;
  /** How this pane was made from the one above it. */
  made: string | null;
  error: string | null;
  /** A pane above cannot be read, so this is an older result. */
  waiting: boolean;
}

const GROUPS = ["Encode", "Decode", "Hash"] as const;

function describe(id: Transform): string {
  const def = TRANSFORMS.find((t) => t.id === id);
  if (def === undefined) return id;
  if (def.group === "Hash") return def.label;
  return `${def.group === "Encode" ? "Encoded" : "Decoded"} as ${def.label}`;
}

function StepPane(props: {
  step: Step;
  index: number;
  last: boolean;
  onText: (text: string) => void;
  onApply: (transform: Transform) => void;
  onSmart: () => void;
  onClear: () => void;
}) {
  const ids = useId();
  const [choice, setChoice] = useState<Transform>("url-decode");
  const { step } = props;
  const usable = step.text !== "" && !step.waiting;
  const bytes = new TextEncoder().encode(step.text).length;
  return (
    <section
      className="decoder-step"
      data-waiting={step.waiting ? "true" : undefined}
      aria-label={`Pane ${props.index + 1}`}
      onKeyDown={primaryActionKey(() => props.onApply(choice), usable)}
    >
      <div className="decoder-step-head">
        <span className="decoder-step-num">{props.index + 1}</span>
        <span className="muted">{step.made ?? "Input"}</span>
        <span className="grow" />
        <span className="muted mono decoder-count">
          {step.text.length} chars · {bytes} bytes
        </span>
      </div>
      <label className="sr-only" htmlFor={`${ids}-text`}>
        Text of pane {props.index + 1}
      </label>
      <textarea
        id={`${ids}-text`}
        data-pane-text={props.index}
        className="text-input mono decoder-text"
        spellCheck={false}
        value={step.text}
        readOnly={step.waiting}
        placeholder={props.index === 0 ? "Paste text to encode, decode or hash" : undefined}
        onChange={(e) => props.onText(e.target.value)}
      />
      {step.waiting && (
        <p className="muted decoder-note">
          Waiting: a pane above cannot be read yet. This is its last result, and it is worked out again once that
          pane is right.
        </p>
      )}
      {step.error !== null && (
        <div className="notice notice-error" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{step.error}</span>
        </div>
      )}
      <div className="decoder-actions">
        <label className="sr-only" htmlFor={`${ids}-op`}>
          Transform for pane {props.index + 1}
        </label>
        <select id={`${ids}-op`} className="select-input" value={choice} onChange={(e) => setChoice(e.target.value as Transform)}>
          {GROUPS.map((g) => (
            <optgroup key={g} label={g}>
              {TRANSFORMS.filter((t) => t.group === g).map((t) => (
                <option key={t.id} value={t.id}>
                  {g === "Hash" ? t.label : `${g} ${t.label}`}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
        <button
          type="button"
          className="btn btn-primary btn-sm"
          aria-label={`Apply to pane ${props.index + 1}`}
          disabled={!usable}
          onClick={() => props.onApply(choice)}
        >
          Apply
          <Icon name="chevronDown" size={12} />
        </button>
        <button
          type="button"
          className="btn btn-sm"
          aria-label={`Smart decode pane ${props.index + 1}`}
          disabled={!usable}
          onClick={props.onSmart}
        >
          Smart decode
        </button>
        {props.index > 0 && (
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            aria-label={`Remove pane ${props.index + 1}`}
            onClick={props.onClear}
          >
            Remove pane
          </button>
        )}
        {!props.last && <span className="muted decoder-note">Changes here redo the panes below.</span>}
      </div>
    </section>
  );
}

export function DecoderView() {
  const nextKey = useRef(1);
  const [steps, setSteps] = useState<Step[]>([{ key: 0, text: "", made: null, error: null, waiting: false }]);
  const [status, setStatus] = useState("");
  // Each pane's transform, so editing a pane redoes the chain below it.
  const chain = useRef<Array<Transform | null>>([null]);

  const seq = useRef(0);
  // A new pane takes focus, so the next transform is one Tab away.
  const { root: chainRef, focusNext } = useFocusNext<HTMLDivElement>();

  const rebuild = async (from: number, base: Step[]) => {
    const mine = ++seq.current;
    setSteps(base);
    const out: Step[] = base.slice(0, from + 1).map((s) => ({ ...s, error: null, waiting: false }));
    for (let i = from + 1; i < chain.current.length; i += 1) {
      const transform = chain.current[i];
      const prev = out[i - 1];
      if (transform === null || transform === undefined || prev === undefined) break;
      try {
        const text = await apply(transform, prev.text);
        out.push({ key: base[i]?.key ?? nextKey.current++, text, made: describe(transform), error: null, waiting: false });
      } catch (err: unknown) {
        out[i - 1] = { ...prev, error: err instanceof DecodeError ? err.message : String(err) };
        // The panes below keep what they last showed, and follow again once this one can be read.
        out.push(...base.slice(i).map((s) => ({ ...s, error: null, waiting: true })));
        break;
      }
    }
    if (mine !== seq.current) return;
    setSteps(out);
  };

  const applyAt = async (index: number, transform: Transform) => {
    const source = steps[index];
    if (source === undefined) return;
    try {
      seq.current += 1;
      const text = await apply(transform, source.text);
      const kept = steps.slice(0, index + 1).map((s, i) => (i === index ? { ...s, error: null } : s));
      chain.current = [...chain.current.slice(0, index + 1), transform];
      focusNext(`[data-pane-text="${index + 1}"]`);
      setSteps([...kept, { key: nextKey.current++, text, made: describe(transform), error: null, waiting: false }]);
      setStatus(`${describe(transform)} in pane ${index + 2}.`);
    } catch (err: unknown) {
      setSteps((list) =>
        list.map((s, i) => (i === index ? { ...s, error: err instanceof DecodeError ? err.message : String(err) } : s)),
      );
    }
  };

  const smartAt = async (index: number) => {
    const source = steps[index];
    if (source === undefined) return;
    const found = await smartDecode(source.text);
    if (found === null) {
      setSteps((list) =>
        list.map((s, i) => (i === index ? { ...s, error: "Smart decode found no encoding it could undo." } : s)),
      );
      return;
    }
    await applyAt(index, found.transform);
  };

  return (
    <div className="view-container view-container-wide workbench">
      <header className="view-header">
        <div>
          <h1>Decoder</h1>
          <p className="view-sub">
            Encode, decode and hash text. Nothing leaves this window. Ctrl+Enter applies a pane's
            transform, and the result opens in a new pane below.
          </p>
        </div>
      </header>
      <p className="sr-only" role="status">
        {status}
      </p>
      <div className="decoder-chain" ref={chainRef}>
        {steps.map((step, i) => (
          <StepPane
            key={step.key}
            step={step}
            index={i}
            last={i === steps.length - 1}
            onText={(text) => {
              const base = steps.map((s, j) => (j === i ? { ...s, text } : s));
              void rebuild(i, base);
            }}
            onApply={(t) => void applyAt(i, t)}
            onSmart={() => void smartAt(i)}
            onClear={() => {
              focusNext(`[data-pane-text="${i - 1}"]`);
              chain.current = chain.current.slice(0, i);
              setSteps(steps.slice(0, i));
            }}
          />
        ))}
      </div>
    </div>
  );
}
