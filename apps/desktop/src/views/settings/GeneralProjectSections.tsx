// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState, type FormEvent } from "react";
import { formatError, formatTimestamp, type ViewId } from "../../App";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ProjectId } from "../../bindings/ProjectId";
import {
  resetLayout,
  resetPreferences,
  setPreference,
  TEXT_SIZES,
  usePreferences,
  type Density,
  type ThemePreference,
} from "../../ui/preferences";

const THEMES: Array<{ id: ThemePreference; label: string; note: string }> = [
  { id: "night", label: "Night", note: "Dark surfaces, the default for long sessions." },
  { id: "day", label: "Day", note: "Light surfaces for bright rooms and screen sharing." },
  { id: "system", label: "Match the system", note: "Follows the desktop's light or dark setting." },
];

const DENSITIES: Array<{ id: Density; label: string; note: string }> = [
  { id: "compact", label: "Compact", note: "More rows on screen." },
  { id: "comfortable", label: "Comfortable", note: "Taller rows and controls." },
];

/** App-wide preferences. They are stored on this machine only, outside any project. */
export function GeneralSection() {
  const prefs = usePreferences();
  return (
    <div className="settings-stack">
      <fieldset className="form-fieldset">
        <legend className="settings-subsection-title">Theme</legend>
        {THEMES.map((t) => (
          <label key={t.id} className="checkbox-label">
            <input
              type="radio"
              name="pref-theme"
              value={t.id}
              checked={prefs.theme === t.id}
              onChange={() => setPreference("theme", t.id)}
            />
            <span>
              {t.label} <span className="muted">{t.note}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <fieldset className="form-fieldset">
        <legend className="settings-subsection-title">Density</legend>
        {DENSITIES.map((d) => (
          <label key={d.id} className="checkbox-label">
            <input
              type="radio"
              name="pref-density"
              value={d.id}
              checked={prefs.density === d.id}
              onChange={() => setPreference("density", d.id)}
            />
            <span>
              {d.label} <span className="muted">{d.note}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <div className="form-field">
        <label className="settings-subsection-title" htmlFor="pref-text-size">
          Text size
        </label>
        <select
          id="pref-text-size"
          className="text-input settings-short-select"
          value={prefs.textSize}
          aria-describedby="pref-text-size-hint"
          onChange={(e) => setPreference("textSize", Number(e.target.value))}
        >
          {TEXT_SIZES.map((size) => (
            <option key={size} value={size}>
              {size}%
            </option>
          ))}
        </select>
        <span id="pref-text-size-hint" className="muted field-hint">
          Scales text and controls together. <span className="kbd">Ctrl +</span>, <span className="kbd">Ctrl -</span>{" "}
          and <span className="kbd">Ctrl 0</span> do the same anywhere.
        </span>
      </div>
      <fieldset className="form-fieldset">
        <legend className="settings-subsection-title">Guidance</legend>
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={prefs.guidance}
            onChange={(e) => setPreference("guidance", e.target.checked)}
          />
          <span>
            Show hints and concept notes{" "}
            <span className="muted">Every tool and control stays available either way.</span>
          </span>
        </label>
      </fieldset>
      <div>
        <h3 className="settings-subsection-title">Start-up and Aelo</h3>
        <dl className="kv-list">
          <div className="kv-row">
            <dt>On start</dt>
            <dd>The start screen offers the last project you used, or a new one.</dd>
          </div>
          <div className="kv-row">
            <dt>Aelo panel</dt>
            <dd>
              Closed until you open it with the Aelo button or <span className="kbd">Ctrl L</span>.
              Drag its left edge, or focus the edge and use the arrow keys, to change its width.
            </dd>
          </div>
          <div className="kv-row">
            <dt>Remembered</dt>
            <dd>
              Each project reopens on the tool and tab you left it on. These preferences stay on
              this machine and are not part of any project.
            </dd>
          </div>
        </dl>
      </div>
      <div>
        <div className="form-actions form-actions-start">
          <button type="button" className="btn btn-sm" onClick={resetPreferences}>
            Reset appearance and guidance
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={Object.keys(prefs.splits).length === 0 && Object.keys(prefs.columns).length === 0}
            onClick={resetLayout}
          >
            Reset layout
          </button>
        </div>
        <p className="field-hint">
          Reset layout puts every panel size and table column back to its default. Each splitter
          also goes back to its default on Enter or a double-click.
        </p>
      </div>
    </div>
  );
}

interface ProjectSectionProps {
  detail: ProjectDetail;
  onRename: (projectId: ProjectId, name: string) => Promise<void>;
  onNavigate: (view: ViewId) => void;
}

export function ProjectSection({ detail, onRename, onNavigate }: ProjectSectionProps) {
  const projectId = detail.project.id;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const [renameText, setRenameText] = useState(detail.project.name);
  const [renaming, setRenaming] = useState(false);
  const [renameError, setRenameError] = useState<string | null>(null);
  const [renameSaved, setRenameSaved] = useState(false);

  const handleRenameSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setRenameError(null);
    setRenameSaved(false);
    setRenaming(true);

    try {
      await onRename(projectId, renameText);
      if (!mountedRef.current) return;
      setRenameText(renameText.trim());
      setRenameSaved(true);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setRenameError(formatError(err));
    } finally {
      if (mountedRef.current) {
        setRenaming(false);
      }
    }
  };

  return (
    <div className="settings-stack">
      <form
        className="form-panel"
        onSubmit={(e) => void handleRenameSubmit(e)}
        noValidate
      >
        {renameError !== null && (
          <div className="notice notice-error section-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>{renameError}</span>
          </div>
        )}
        <div className="form-row">
          <div className="form-field form-field-grow">
            <label className="form-label" htmlFor="settings-project-name">
              Project name
            </label>
            <input
              id="settings-project-name"
              type="text"
              className="text-input"
              value={renameText}
              onChange={(e) => {
                setRenameText(e.target.value);
                setRenameSaved(false);
              }}
            />
          </div>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={renaming}
          >
            {renaming ? "Renaming…" : "Rename"}
          </button>
        </div>
        {renameSaved && (
          <p className="status-listening section-status" role="status">
            Project renamed.
          </p>
        )}
      </form>

      <div className="notice notice-inline">
        <span>
          Set up walks through scope, the proxy listener, the certificate, a browser and request limits. It is
          optional and picks up where things stand.
        </span>
        <button type="button" className="btn btn-sm" onClick={() => onNavigate("setup")}>
          Open setup
        </button>
      </div>

      <div>
        <h3 className="settings-subsection-title">Details</h3>
        <dl className="kv-list">
          <div className="kv-row">
            <dt>Created</dt>
            <dd className="mono">{formatTimestamp(detail.project.created_at)}</dd>
          </div>
          <div className="kv-row">
            <dt>Project ID</dt>
            <dd className="mono">{detail.project.id}</dd>
          </div>
        </dl>
      </div>
    </div>
  );
}

interface ScopeSectionProps {
  detail: ProjectDetail;
  onNavigate: (view: ViewId) => void;
}

export function ScopeSection({ detail, onNavigate }: ScopeSectionProps) {
  const totalRules = detail.rules.length;
  const includeRules = detail.rules.filter((r) => r.rule.action === "include").length;

  return (
    <div className="settings-stack">
      <dl className="kv-list">
        <div className="kv-row">
          <dt>Rules</dt>
          <dd className="mono">{totalRules}</dd>
        </div>
        <div className="kv-row">
          <dt>Include rules</dt>
          <dd className="mono">{includeRules}</dd>
        </div>
        <div className="kv-row">
          <dt>Scope revision</dt>
          <dd className="mono">{detail.scope_revision}</dd>
        </div>
      </dl>

      {totalRules === 0 && (
        <p className="notice">
          Nothing is in scope, so Aegis will not contact any host.
        </p>
      )}

      <div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => onNavigate("target")}
        >
          Open Target
        </button>
      </div>
    </div>
  );
}
