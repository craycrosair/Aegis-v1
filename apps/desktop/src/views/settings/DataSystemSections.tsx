// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useEffect, useRef, useState } from "react";
import { formatError, type ViewId } from "../../App";
import { projectVerify } from "../../api";
import type { ProjectDetail } from "../../bindings/ProjectDetail";
import type { ProjectId } from "../../bindings/ProjectId";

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
          <dd className="mono">{detail.history_count}</dd>
        </div>
        <div className="kv-row">
          <dt>Data location</dt>
          <dd className="muted">
            Not available yet. Database path and export/backup are
            not exposed in this build.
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
                Archive &ldquo;{detail.project.name}&rdquo;? The project will be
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
