// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from "react";
import { formatError, type ViewId } from "../../App";
import { projectSummary, projectVerify } from "../../api";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ProjectId } from "../../bindings/ProjectId";
import { visibleText } from "../../tools/text";

interface DataSectionProps {
  detail: ProjectDetail;
  onArchive: (projectId: ProjectId) => Promise<void>;
  onNavigate: (view: ViewId) => void;
}

export function DataSection({
  detail,
  onArchive,
  onNavigate,
}: DataSectionProps) {
  const projectId = detail.project.id;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verified, setVerified] = useState(false);

  const [confirmArchive, setConfirmArchive] = useState(false);
  const [archiving, setArchiving] = useState(false);
  const [archiveError, setArchiveError] = useState<string | null>(null);

  // Counted now: the number the project was opened with is old by the time
  // Settings is opened.
  const [count, setCount] = useState<number | "failed" | null>(null);
  useEffect(() => {
    let cancelled = false;
    projectSummary(projectId).then(
      (now) => {
        if (!cancelled) setCount(now.history_count);
      },
      () => {
        if (!cancelled) setCount("failed");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  const handleVerify = async () => {
    setVerifyError(null);
    setVerified(false);
    setVerifying(true);
    try {
      await projectVerify(projectId);
      if (mountedRef.current) setVerified(true);
    } catch (err: unknown) {
      if (mountedRef.current) setVerifyError(formatError(err));
    } finally {
      if (mountedRef.current) setVerifying(false);
    }
  };

  const handleArchiveConfirm = async () => {
    setArchiveError(null);
    setArchiving(true);
    try {
      await onArchive(projectId);
      if (!mountedRef.current) return;
      setConfirmArchive(false);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setArchiveError(formatError(err));
    } finally {
      if (mountedRef.current) {
        setArchiving(false);
      }
    }
  };

  return (
    <div className="settings-stack">
      <dl className="kv-list">
        <div className="kv-row">
          <dt>History count</dt>
          <dd className="mono">{count === null ? "Counting…" : count === "failed" ? "Could not be counted" : count.toLocaleString()}</dd>
        </div>
        <div className="kv-row">
          <dt>Data location</dt>
          <dd className="muted">
            <span className="mono">~/.local/share/aegis</span>, or <span className="mono">aegis</span> in the folder{" "}
            <span className="mono">XDG_DATA_HOME</span> names.
          </dd>
        </div>
      </dl>

      <div>
        <h3 className="settings-subsection-title">Database</h3>
        <div className="form-panel">
          {verifyError !== null && (
            <div className="notice notice-error section-alert" role="alert">
              <span className="status-mark status-mark-error" aria-hidden="true" />
              <span>{verifyError}</span>
            </div>
          )}
          <p className="muted">
            Reads the whole project database looking for damage. A large history
            takes a few seconds.
          </p>
          <div className="form-actions">
            <button
              type="button"
              className="btn"
              disabled={verifying}
              onClick={() => void handleVerify()}
            >
              {verifying ? "Checking…" : "Verify database"}
            </button>
            {verified && (
              <span className="status-listening" role="status">
                No damage found.
              </span>
            )}
          </div>
        </div>
      </div>

      <div>
        <h3 className="settings-subsection-title">Archive</h3>
        <div className="form-panel">
          {archiveError !== null && (
            <div className="notice notice-error section-alert" role="alert">
              <span className="status-mark status-mark-error" aria-hidden="true" />
              <span>{archiveError}</span>
            </div>
          )}
          <p className="muted">
            Archiving closes this project and removes it from the active project
            selector. You can restore it later from Projects.
          </p>
          {confirmArchive ? (
            <div className="confirm-box">
              <p>
                Archive &ldquo;{visibleText(detail.project.name)}&rdquo;? The project will be
                closed.
              </p>
              <div className="inline-confirm">
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={archiving}
                  onClick={() => void handleArchiveConfirm()}
                >
                  {archiving ? "Archiving…" : "Confirm archive"}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={archiving}
                  onClick={() => setConfirmArchive(false)}
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <div className="form-actions">
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setArchiveError(null);
                  setConfirmArchive(true);
                }}
              >
                Archive project
              </button>
              <button
                type="button"
                className="btn-link"
                onClick={() => onNavigate("projects")}
              >
                Manage projects
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
