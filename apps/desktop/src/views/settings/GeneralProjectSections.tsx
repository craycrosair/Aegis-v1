// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useEffect, useRef, useState, type FormEvent } from "react";
import { formatError, formatTimestamp, type ViewId } from "../../App";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ProjectId } from "../../bindings/ProjectId";
import { usePrefs } from "../../ui/prefs";
import { Hint } from "../../ui/primitives";

export function GeneralSection() {
  const { mode, setMode } = usePrefs();

  return (
    <div className="settings-stack">
      <Hint title="Interface level.">
        Changing between Guided and Expert only shows or hides explanatory guidance boxes like this one.
      </Hint>

      <div className="form-panel">
        <div className="settings-row">
          <div className="settings-row-text">
            <div id="settings-interface-level-label" className="form-label">
              Interface level
            </div>
            <p className="muted settings-desc">
              Guided shows explanatory hints across views; Expert hides them while keeping every control available.
            </p>
          </div>
          <div
            className="segmented"
            role="group"
            aria-labelledby="settings-interface-level-label"
          >
            <button
              type="button"
              aria-pressed={mode === "guided"}
              onClick={() => setMode("guided")}
            >
              Guided
            </button>
            <button
              type="button"
              aria-pressed={mode === "expert"}
              onClick={() => setMode("expert")}
            >
              Expert
            </button>
          </div>
        </div>
      </div>

      <div>
        <h3 className="settings-subsection-title">Appearance and startup</h3>
        <dl className="kv-list">
          <div className="kv-row">
            <dt>Appearance</dt>
            <dd>Dark only</dd>
          </div>
          <div className="kv-row">
            <dt>Theme and density</dt>
            <dd className="muted">
              Not available yet. Aegis uses one fixed dark palette and spacing scale.
            </dd>
          </div>
          <div className="kv-row">
            <dt>Startup preferences</dt>
            <dd className="muted">
              Not available yet. Aegis opens the last used project automatically.
            </dd>
          </div>
        </dl>
      </div>
    </div>
  );
}

interface ProjectSectionProps {
  detail: ProjectDetail;
  onRename: (projectId: ProjectId, name: string) => Promise<void>;
}

export function ProjectSection({ detail, onRename }: ProjectSectionProps) {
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
          onClick={() => onNavigate("scope")}
        >
          Open Scope
        </button>
      </div>
    </div>
  );
}
