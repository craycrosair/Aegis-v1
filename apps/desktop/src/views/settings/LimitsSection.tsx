// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState, type FormEvent } from "react";
import { formatError } from "../../App";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ProjectId } from "../../bindings/ProjectId";
import type { ProjectSettings } from "../../bindings/ProjectSettings";

interface LimitsSectionProps {
  detail: ProjectDetail;
  onSaveSettings: (projectId: ProjectId, settings: ProjectSettings) => Promise<void>;
}

interface LimitFieldErrors {
  rate?: string;
  redirects?: string;
  timeout?: string;
}

interface LimitFieldProps {
  id: string;
  label: string;
  rangeHint: string;
  /** What the limit applies to, read with the field. */
  help: string;
  step: string;
  min: string;
  max: string;
  value: string;
  error?: string;
  onChange: (value: string) => void;
}

function LimitField({
  id, label, rangeHint, help, step, min, max, value, error, onChange,
}: LimitFieldProps) {
  const errorId = `${id}-error`;
  const helpId = `${id}-help`;
  return (
    <div className="form-field">
      <label className="form-label" htmlFor={id}>
        {label} <span className="field-hint">({rangeHint})</span>
      </label>
      <input
        id={id}
        type="number"
        step={step}
        min={min}
        max={max}
        className="text-input mono"
        aria-invalid={error !== undefined ? true : undefined}
        aria-describedby={error !== undefined ? errorId : helpId}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <span id={helpId} className="muted field-hint">
        {help}
      </span>
      {error !== undefined && (
        <span id={errorId} className="field-error">
          {error}
        </span>
      )}
    </div>
  );
}

export function LimitsSection({ detail, onSaveSettings }: LimitsSectionProps) {
  const projectId = detail.project.id;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const [ratePerSecText, setRatePerSecText] = useState(String(detail.settings.rate_per_sec));
  const [timeoutSecsText, setTimeoutSecsText] = useState(String(detail.settings.timeout_secs));
  const [redirectsText, setRedirectsText] = useState(String(detail.settings.max_redirects));
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<LimitFieldErrors>({});
  const [settingsSaved, setSettingsSaved] = useState(false);

  const handleSettingsSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setSettingsError(null);
    setFieldErrors({});
    setSettingsSaved(false);

    const rateTrimmed = ratePerSecText.trim();
    const timeoutTrimmed = timeoutSecsText.trim();
    const redirectsTrimmed = redirectsText.trim();
    const redirects = Number(redirectsTrimmed);

    const rate = Number(rateTrimmed);
    const timeout = Number(timeoutTrimmed);

    const nextErrors: LimitFieldErrors = {};
    if (rateTrimmed === "" || !Number.isFinite(rate) || rate < 0.1 || rate > 100) {
      nextErrors.rate = "Enter a number from 0.1 to 100.";
    }
    if (timeoutTrimmed === "" || !Number.isInteger(timeout) || timeout < 1 || timeout > 300) {
      nextErrors.timeout = "Enter a whole number from 1 to 300.";
    }

    if (redirectsTrimmed === "" || !Number.isInteger(redirects) || redirects < 0 || redirects > 20) {
      nextErrors.redirects = "Enter a whole number from 0 to 20.";
    }

    if (Object.values(nextErrors).some((v) => v !== undefined)) {
      setFieldErrors(nextErrors);
      setSettingsError("Enter valid numbers for all request limits.");
      return;
    }

    setSavingSettings(true);
    try {
      await onSaveSettings(projectId, {
        rate_per_sec: rate,
        max_redirects: redirects,
        timeout_secs: timeout,
      });
      if (!mountedRef.current) return;
      setSettingsSaved(true);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setSettingsError(formatError(err));
    } finally {
      if (mountedRef.current) {
        setSavingSettings(false);
      }
    }
  };

  return (
    <div className="settings-stack">
      <p className="muted">
        These limits apply to this project&apos;s requests. Only Repeater follows redirects,
        when you press Follow redirect or as its own setting allows; every other tool records a
        redirect as the server sent it.
      </p>

      <form
        className="form-panel"
        onSubmit={(e) => void handleSettingsSubmit(e)}
        noValidate
      >
        {settingsError !== null && (
          <div className="notice notice-error section-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>{settingsError}</span>
          </div>
        )}

        <div className="form-grid">
          <LimitField
            id="settings-rate"
            label="Requests per second per host"
            rangeHint="0.1–100"
            help="Every request Aegis sends itself waits its turn: Repeater, Intruder, the active scanner, Sequencer, Crawl, session macros, access checks and WebSocket replay. Your browser's traffic through the proxy is not slowed. A host that several projects send to never sees more than the highest of their rates."
            step="any"
            min="0.1"
            max="100"
            value={ratePerSecText}
            error={fieldErrors.rate}
            onChange={(value) => {
              setRatePerSecText(value);
              setSettingsSaved(false);
              if (fieldErrors.rate !== undefined) {
                setFieldErrors((prev) => ({ ...prev, rate: undefined }));
              }
            }}
          />

          <LimitField
            id="settings-redirects"
            label="Redirects Repeater follows on its own"
            rangeHint="0–20"
            help="After one send, Repeater follows at most this many redirects by itself, when its Follow redirects setting allows any. Each is a request of its own, checked against the scope and paced like any other. Follow redirect still sends one more on each press."
            step="1"
            min="0"
            max="20"
            value={redirectsText}
            error={fieldErrors.redirects}
            onChange={(value) => {
              setRedirectsText(value);
              setSettingsSaved(false);
              if (fieldErrors.redirects !== undefined) {
                setFieldErrors((prev) => ({ ...prev, redirects: undefined }));
              }
            }}
          />

          <LimitField
            id="settings-timeout"
            label="Timeout seconds"
            rangeHint="1–300"
            help="The longest one request Aegis sends may take, waiting for its turn included. For your browser's traffic through the proxy, the longest Aegis waits to connect to the target."
            step="1"
            min="1"
            max="300"
            value={timeoutSecsText}
            error={fieldErrors.timeout}
            onChange={(value) => {
              setTimeoutSecsText(value);
              setSettingsSaved(false);
              if (fieldErrors.timeout !== undefined) {
                setFieldErrors((prev) => ({ ...prev, timeout: undefined }));
              }
            }}
          />
        </div>

        <div className="form-actions">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={savingSettings}
          >
            {savingSettings ? "Saving…" : "Save settings"}
          </button>
          {settingsSaved && (
            <span className="status-listening" role="status">
              Settings saved.
            </span>
          )}
        </div>
      </form>
    </div>
  );
}
