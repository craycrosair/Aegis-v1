// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import type { ScanSeverity } from "../bindings/ScanSeverity";

export const SEVERITY_LABEL: Record<ScanSeverity, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Information",
};

/** Highest first, the order findings are read in. */
export const SEVERITY_ORDER: ScanSeverity[] = ["high", "medium", "low", "info"];

/** A severity is always written out; the colour only repeats it. */
export function SeverityChip({ severity }: { severity: ScanSeverity }) {
  return (
    <span className={`sev-chip sev-${severity}`}>
      <span className="sev-chip-dot" aria-hidden="true" />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}
