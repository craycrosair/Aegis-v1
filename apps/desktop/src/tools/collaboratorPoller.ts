// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import { oobPoll, oobSettings } from "../api";
import type { OobPollReport } from "../bindings/OobPollReport";
import type { ProjectId } from "../bindings/ProjectId";
import { formatTime } from "./text";

/** How often the open project's callback server is asked, when all is well. */
export const POLL_MS = 10_000;
/** The longest wait between tries while polls keep failing. */
export const POLL_MAX_MS = 300_000;

/** The wait before the next try after `failures` failed polls in a row. */
export function retryDelay(failures: number): number {
  if (failures <= 0) return POLL_MS;
  return Math.min(POLL_MS * 2 ** Math.min(failures, 16), POLL_MAX_MS);
}

/** What the project's Collaborator poll is doing, as the window shows it. */
export type PollerState = {
  /** The project this state is about. */
  projectId: ProjectId | null;
  /** Whether the client is on; null until the settings have been read. */
  on: boolean | null;
  /** Why the settings could not be read, if they could not. */
  settingsProblem: string | null;
  /** A poll is waiting for its answer. */
  polling: boolean;
  /** The last poll that worked. */
  lastGood: { at: number; added: number; ignored: number } | null;
  /** Why the last poll failed; cleared by the next that works. */
  problem: string | null;
  /** When the next try is due after a failure. */
  retryAt: number | null;
  /** Counts polls that worked; the report is the latest one's. */
  seq: number;
  report: OobPollReport | null;
  /** Counts polls that brought callbacks, which can raise Scanner findings. */
  findingsSeq: number;
};

export type CollaboratorPoller = {
  state: PollerState;
  /** Polls now, unless a poll is already waiting for its answer. */
  pollNow: () => void;
  /**
   * The settings were edited: whatever was waiting is dropped, the settings
   * are read again and polling starts over from them (ADR-0038 rule 5).
   */
  settingsChanged: () => void;
};

function initial(projectId: ProjectId | null): PollerState {
  return {
    projectId,
    on: null,
    settingsProblem: null,
    polling: false,
    lastGood: null,
    problem: null,
    retryAt: null,
    seq: 0,
    report: null,
    findingsSeq: 0,
  };
}

/**
 * Polls the open project's callback server while the project is open and
 * Collaborator is on (ADR-0038 rule 5), whichever tool is shown. Closing the
 * project, turning the client off or editing its settings stops what was
 * waiting: its answer is dropped and nothing more is asked under the old
 * settings. The engine checks the scope and the settings again before each
 * page it asks for. A poll that fails waits longer before the next try,
 * doubling up to five minutes; one that works goes back to every 10 seconds.
 * A poll never starts while another waits for its answer.
 */
export function useCollaboratorPoller(projectId: ProjectId | null): CollaboratorPoller {
  const [state, setState] = useState<PollerState>(() => initial(projectId));
  const control = useRef<{ pollNow: () => void; settingsChanged: () => void } | null>(null);

  useEffect(() => {
    if (projectId === null) return;
    const id = projectId;
    // Bumped by a settings edit and when this effect ends: an answer from an
    // older generation is dropped.
    let generation = 0;
    let timer: number | null = null;
    let inFlight = false;
    let failures = 0;
    let stopped = false;

    const update = (change: (s: PollerState) => Partial<PollerState>) =>
      setState((s) => {
        const base = s.projectId === id ? s : initial(id);
        return { ...base, ...change(base) };
      });

    const schedule = (ms: number) => {
      if (timer !== null) window.clearTimeout(timer);
      timer = stopped ? null : window.setTimeout(tick, ms);
    };

    function tick() {
      timer = null;
      if (stopped) return;
      const g = generation;
      oobSettings(id).then(
        (settings) => {
          if (stopped || g !== generation) return;
          if (!settings.enabled) {
            failures = 0;
            update(() => ({ on: false, settingsProblem: null, problem: null, retryAt: null }));
            // Reading the settings is local; only an enabled client polls.
            schedule(POLL_MS);
            return;
          }
          if (inFlight) {
            update(() => ({ on: true, settingsProblem: null }));
            schedule(POLL_MS);
            return;
          }
          inFlight = true;
          update(() => ({ on: true, settingsProblem: null, polling: true }));
          oobPoll(id).then(
            (report) => {
              inFlight = false;
              if (stopped) return;
              if (g !== generation) {
                // The settings changed while this poll waited: poll again
                // under the new ones now.
                schedule(0);
                return;
              }
              failures = 0;
              update((s) => ({
                polling: false,
                problem: null,
                retryAt: null,
                lastGood: { at: Date.now(), added: report.added.length, ignored: report.ignored },
                seq: s.seq + 1,
                report,
                findingsSeq: s.findingsSeq + (report.added.length > 0 ? 1 : 0),
              }));
              schedule(POLL_MS);
            },
            (err: unknown) => {
              inFlight = false;
              if (stopped) return;
              if (g !== generation) {
                schedule(0);
                return;
              }
              failures += 1;
              const wait = retryDelay(failures);
              update(() => ({
                polling: false,
                problem: formatError(err),
                retryAt: Date.now() + wait,
              }));
              schedule(wait);
            },
          );
        },
        (err: unknown) => {
          if (stopped || g !== generation) return;
          update(() => ({ on: null, settingsProblem: formatError(err) }));
          schedule(POLL_MS);
        },
      );
    }

    control.current = {
      pollNow: () => {
        if (stopped || inFlight) return;
        schedule(0);
      },
      settingsChanged: () => {
        if (stopped) return;
        generation += 1;
        failures = 0;
        update(() => ({ polling: false, problem: null, retryAt: null }));
        schedule(0);
      },
    };
    schedule(0);
    return () => {
      stopped = true;
      generation += 1;
      if (timer !== null) window.clearTimeout(timer);
      timer = null;
      control.current = null;
    };
  }, [projectId]);

  const pollNow = useCallback(() => control.current?.pollNow(), []);
  const settingsChanged = useCallback(() => control.current?.settingsChanged(), []);
  return {
    state: state.projectId === projectId ? state : initial(projectId),
    pollNow,
    settingsChanged,
  };
}

/** The status bar's words for the poll, or null when Collaborator is off. */
export function pollerStatus(state: PollerState): string | null {
  if (state.settingsProblem !== null) return "Collaborator: settings not read";
  if (state.on !== true) return null;
  const at = (ms: number) => formatTime(ms).slice(11, 19);
  if (state.problem !== null) {
    const next = state.retryAt === null ? "" : `, next try at ${at(state.retryAt)}`;
    const good = state.lastGood === null ? "" : `; last good poll at ${at(state.lastGood.at)}`;
    return `Collaborator: poll failed${next}${good}`;
  }
  if (state.lastGood !== null) return `Collaborator: polled at ${at(state.lastGood.at)}`;
  return state.polling ? "Collaborator: polling…" : "Collaborator: on";
}
