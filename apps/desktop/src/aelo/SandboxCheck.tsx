// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from "react";
import { aiAgentSandboxCheck } from "../api";
import type { SandboxStep } from "../bindings/SandboxStep";
import type { SandboxStepState } from "../bindings/SandboxStepState";
import { formatError } from "../App";
import { visibleText } from "../tools/text";

const STATE_LABEL: Record<SandboxStepState, string> = {
  passed: "Passed",
  failed: "Failed",
  not_run: "Not run",
};

/**
 * Runs the sandbox check for the operator's own agents (ADR-0043): each step
 * really runs, and the engine never changes a system setting. A failed step
 * says what happened and what the operator can do.
 */
export function SandboxCheck() {
  const [steps, setSteps] = useState<SandboxStep[] | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const run = () => {
    setRunning(true);
    setError(null);
    aiAgentSandboxCheck()
      .then((result) => {
        if (mounted.current) setSteps(result);
      })
      .catch((err: unknown) => {
        if (mounted.current) setError(formatError(err));
      })
      .finally(() => {
        if (mounted.current) setRunning(false);
      });
  };

  const allPassed = steps !== null && steps.every((s) => s.state === "passed");
  return (
    <div className="aelo-sandbox-check">
      <button type="button" className="btn btn-sm" disabled={running} onClick={run}>
        {running ? "Checking…" : "Check the sandbox"}
      </button>
      {error !== null && (
        <p className="muted" role="alert">
          {error}
        </p>
      )}
      {steps !== null && (
        <div role="status">
          <p className="muted">
            {allPassed
              ? "The sandbox works on this computer."
              : "The sandbox does not work on this computer yet, so no agent can start. Aegis changed nothing; the fix is yours to make."}
          </p>
          <ol className="aelo-sandbox-steps" aria-label="Sandbox check">
            {steps.map((s) => (
              <li key={s.label} data-state={s.state}>
                <span className="aelo-toggle-label">{visibleText(s.label)}</span>{" "}
                <span className={`badge aelo-sandbox-${s.state}`}>{STATE_LABEL[s.state]}</span>
                {s.detail !== null && <p className="muted aelo-toggle-desc">{visibleText(s.detail)}</p>}
                {s.fix !== null && <p className="aelo-toggle-desc">{visibleText(s.fix)}</p>}
              </li>
            ))}
          </ol>
        </div>
      )}
    </div>
  );
}
