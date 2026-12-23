// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef } from "react";
import type { HostKind } from "../../bindings/HostKind";
import type { ScopeRule } from "../../bindings/ScopeRule";
import { visibleText, visibleName } from "../../tools/text";

const HOST_KIND_LABELS: Record<HostKind, string> = {
  exact: "Exact",
  subdomains: "Subdomains of",
  cidr: "IP range",
};

interface RuleRowProps {
  item: ScopeRule;
  confirming: boolean;
  busy: boolean;
  onStartRemove: (ruleId: number) => void;
  onCancelRemove: () => void;
  onConfirmRemove: (ruleId: number) => void;
}

export function RuleRow({
  item,
  confirming,
  busy,
  onStartRemove,
  onCancelRemove,
  onConfirmRemove,
}: RuleRowProps) {
  const r = item.rule;
  const isInclude = r.action === "include";
  const targetId = `scope-rule-${item.id}-target`;
  const removeRef = useRef<HTMLButtonElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const wasConfirming = useRef(false);

  // Asking for confirmation moves focus to the safe choice; cancelling returns it to Remove.
  useEffect(() => {
    if (confirming) cancelRef.current?.focus();
    else if (wasConfirming.current) removeRef.current?.focus();
    wasConfirming.current = confirming;
  }, [confirming]);

  return (
    <tr className={isInclude ? "scope-row-include" : "scope-row-exclude"}>
      <td>
        <span className={`badge ${isInclude ? "badge-include" : "badge-exclude"}`}>
          {isInclude ? "Include" : "Exclude"}
        </span>
      </td>
      <td>
        <div className="scope-target-url" id={targetId}>
          <span className="mono muted">{r.scheme ?? "*"}://</span>
          <span className="mono scope-host">{visibleText(r.host)}</span>
          {r.port !== null && <span className="mono muted">:{r.port}</span>}
          {r.path_prefix !== null && (
            <span className="mono scope-path">{visibleText(r.path_prefix)}</span>
          )}
        </div>
        <div className="muted scope-target-kind">
          {HOST_KIND_LABELS[r.host_kind]}
        </div>
      </td>
      <td>
        {r.allow_private || r.note !== null ? (
          <div className="scope-notes">
            {r.allow_private && (
              <span className="badge badge-caution">private allowed</span>
            )}
            {r.note !== null && (
              <span className="scope-note-text">{visibleName(r.note)}</span>
            )}
          </div>
        ) : (
          <span className="muted">—</span>
        )}
      </td>
      <td className="cell-actions">
        {confirming ? (
          <span
            className="inline-confirm scope-inline-confirm"
            onKeyDown={(e) => {
              if (e.key === "Escape" && !busy) {
                e.stopPropagation();
                onCancelRemove();
              }
            }}
          >
            <button
              type="button"
              className="btn btn-sm btn-danger"
              disabled={busy}
              aria-describedby={targetId}
              onClick={() => onConfirmRemove(item.id)}
            >
              {busy ? "Removing…" : "Confirm remove"}
            </button>
            <button
              ref={cancelRef}
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={onCancelRemove}
            >
              Cancel
            </button>
          </span>
        ) : (
          <button
            ref={removeRef}
            type="button"
            className="btn btn-sm"
            aria-describedby={targetId}
            onClick={() => onStartRemove(item.id)}
          >
            Remove
          </button>
        )}
      </td>
    </tr>
  );
}
