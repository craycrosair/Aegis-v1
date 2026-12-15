// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// The first-engagement checklist of the Guidance layer. Every tick comes from
// the project's real state (a project is open, scope has a rule, the proxy is
// running); nothing is ticked by clicking it.
import { Icon } from "./Icon";
import { setPreference, usePreferences } from "./preferences";

export interface ChecklistStep {
  id: string;
  label: string;
  /** What the step means, for someone new to testing. */
  why: string;
  done: boolean;
  action?: { label: string; onClick: () => void };
}

export function FirstEngagementChecklist({ steps }: { steps: ChecklistStep[] }) {
  const prefs = usePreferences();
  if (!prefs.guidance || prefs.checklistDismissed) return null;
  const done = steps.filter((s) => s.done).length;
  return (
    <section className="section checklist" aria-labelledby="checklist-title">
      <div className="checklist-head">
        <h2 id="checklist-title">First engagement</h2>
        <span className="muted" aria-live="polite">
          {done} of {steps.length} done
        </span>
        <span className="grow" />
        <button
          type="button"
          className="btn btn-sm btn-ghost"
          onClick={() => setPreference("checklistDismissed", true)}
        >
          Hide checklist
        </button>
      </div>
      <ol className="checklist-steps">
        {steps.map((step) => (
          <li key={step.id} className={step.done ? "is-done" : undefined}>
            <span className="checklist-mark" aria-hidden="true">
              {step.done && <Icon name="check" size={14} />}
            </span>
            <span className="grow">
              <b>{step.label}</b>
              <span className="sr-only">{step.done ? ", done." : ", not done yet."}</span>
              <span className="muted"> {step.why}</span>
            </span>
            {!step.done && step.action !== undefined && (
              <button type="button" className="btn btn-sm" onClick={step.action.onClick}>
                {step.action.label}
              </button>
            )}
          </li>
        ))}
      </ol>
      {done === steps.length && (
        <p className="muted">
          Ready to test. Send what you capture to Repeater, Intruder or Scanner from HTTP history.
        </p>
      )}
    </section>
  );
}
