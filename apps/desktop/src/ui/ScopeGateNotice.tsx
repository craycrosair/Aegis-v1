// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Says, above a tool, that the scope has no include rule yet. Without one the
// engine refuses every request a tool would send, and the proxy passes all
// traffic through without recording it (ADR-0010 to ADR-0012), so a tool can
// look as if it does nothing. The notice names the effect for this tool and
// offers the one step that fixes it.
export type ScopeGateKind = "records" | "sends";

export function ScopeGateNotice(props: {
  kind: ScopeGateKind;
  tool: string;
  workspace: boolean;
  onAddTargets: () => void;
}) {
  const effect =
    props.kind === "records"
      ? "so the proxy passes every site through without recording it, and nothing appears here."
      : `so Aegis refuses every request ${props.tool} would send.`;
  return (
    <div
      className={`notice notice-inline scope-gate-notice ${props.workspace ? "ws-alert" : "section-alert"}`}
      role="status"
    >
      <span>
        <strong>Nothing is in scope yet,</strong> {effect} Add the hosts you are authorised to test.
      </span>
      <button type="button" className="btn btn-sm btn-primary" onClick={props.onAddTargets}>
        Add targets
      </button>
    </div>
  );
}
