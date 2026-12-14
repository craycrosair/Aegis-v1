// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useEffect, useRef, useState, type FormEvent } from "react";
import { formatError, formatTimestamp, type ViewId } from "../../App";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ProjectId } from "../../bindings/ProjectId";

export function GeneralSection() {
  return (
    <div className="settings-stack">
      <div>
        <h3 className="settings-subsection-title">Appearance and startup</h3>
        <dl className="kv-list">
          <div className="kv-row">
            <dt>Theme</dt>
            <dd>Kiro dark</dd>
          </div>
          <div className="kv-row">
            <dt>On start</dt>
            <dd>The start screen offers the last project you used, or a new one.</dd>
          </div>
          <div className="kv-row">
            <dt>Kiro panel</dt>
            <dd>
              Closed until you open it with the Kiro button or <span className="kbd">Ctrl L</span>.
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
          onClick={() => onNavigate("target")}
        >
          Open Target
        </button>
      </div>
    </div>
  );
}
