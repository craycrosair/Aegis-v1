// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// What became of an issue after it was found. The one place that decides
// whether an issue is open, so Scanner and the Dashboard count the same ones.
import { useCallback } from "react";
import type { ProjectId } from "../bindings/ProjectId";
import type { ScanIssue } from "../bindings/ScanIssue";
import { useKept } from "./kept";

/** Why an issue is not open, in the order the counts are given. */
const CLOSED = ["Marked as fixed", "Not found in last scan", "Dismissed"] as const;
export type ClosedState = (typeof CLOSED)[number];

/**
 * What became of an issue, or null while it is open. "Marked as fixed" is the
 * tester's word and says so. A scan's own view is only ever "not found": it
 * shows what that scan saw.
 */
export function issueState(f: ScanIssue): ClosedState | null {
  if (f.dismissed_at !== null) return "Dismissed";
  if (f.fixed_at !== null) return "Marked as fixed";
  if (f.retest_clean_at !== null) return "Not found in last scan";
  return null;
}

/** Open: not dismissed, not marked as fixed, and not gone in the last scan. */
export function isOpen(f: ScanIssue): boolean {
  return issueState(f) === null;
}

/** Where an issue stands in the list: open ones first, dismissed ones last. */
export function stateRank(f: ScanIssue): number {
  const state = issueState(f);
  return state === null ? 0 : ["Not found in last scan", "Marked as fixed", "Dismissed"].indexOf(state) + 1;
}

/** How many issues are not open, by why. States nobody is in are left out. */
export function closedCounts(issues: ScanIssue[]): Array<[ClosedState, number]> {
  return CLOSED.map((s): [ClosedState, number] => [s, issues.filter((f) => issueState(f) === s).length]).filter(
    ([, n]) => n > 0,
  );
}

/** By issue id, when the tester marked it as fixed. */
type Marked = Record<number, number>;

/**
 * The issues marked as fixed, and those of them that were found again. The
 * engine clears the mark when it sees an issue again, so what tells the two
 * apart is that the mark was there when the issues were last read.
 */
export interface FixedTrail {
  fixed: Marked;
  again: Marked;
}

const NO_TRAIL: FixedTrail = { fixed: {}, again: {} };

export function followFixed(was: FixedTrail, issues: ScanIssue[]): FixedTrail {
  const now: FixedTrail = { fixed: {}, again: {} };
  for (const f of issues) {
    if (f.fixed_at !== null) now.fixed[f.id] = f.fixed_at;
    else if (isOpen(f)) {
      const marked = was.fixed[f.id] ?? was.again[f.id];
      if (marked !== undefined) now.again[f.id] = marked;
    }
  }
  // The Dashboard reads the issues every few seconds; nothing new, no redraw.
  return JSON.stringify(now) === JSON.stringify(was) ? was : now;
}

/** "Found again" for a project, for as long as Aegis is open. */
export function useFixedTrail(projectId: ProjectId): {
  again: Marked;
  /** Takes in the issues as just read. */
  follow: (issues: ScanIssue[]) => void;
  /** The tester took the mark back, so nothing was found again. */
  takenBack: (issueId: number) => void;
} {
  const [trail, setTrail] = useKept<FixedTrail>(projectId, "issues.fixed", NO_TRAIL);
  const follow = useCallback((issues: ScanIssue[]) => setTrail((was) => followFixed(was, issues)), [setTrail]);
  const takenBack = useCallback(
    (issueId: number) =>
      setTrail((was) => {
        const without = (of: Marked) => Object.fromEntries(Object.entries(of).filter(([id]) => Number(id) !== issueId));
        return { fixed: without(was.fixed), again: without(was.again) };
      }),
    [setTrail],
  );
  return { again: trail.again, follow, takenBack };
}

/** Said where issues are counted, so a fix that broke again is not missed. */
export function foundAgainText(n: number): string {
  return n === 1
    ? "1 issue you marked as fixed was found again, so it is open."
    : `${n} issues you marked as fixed were found again, so they are open.`;
}
