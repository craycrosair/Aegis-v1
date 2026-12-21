// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// The open project's Kiro chat, kept current by the engine: one watch call is
// always waiting, and it returns as soon as anything changes (a message, a
// card an agent proposes, a card that expires). No polling.
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { aiChatGet, aiChatWatch } from "../api";
import type { ChatView } from "../bindings/ChatView";
import type { ProjectId } from "../bindings/ProjectId";

const RETRY_MS = 2000;
/** A watch that answers at once with nothing new is not called again at once. */
const MIN_GAP_MS = 1000;

export interface KiroChat {
  chat: ChatView | null;
  /** Shows a view a command returned, unless a newer one is already shown. */
  update: (view: ChatView) => void;
}

const sleep = (ms: number) => new Promise<void>((resolve) => window.setTimeout(resolve, ms));

/** Revisions wrap at 2^32; a view is current when it is not behind. */
function notBehind(next: number, shown: number | null): boolean {
  if (shown === null) return true;
  return ((next - shown) >>> 0) < 0x80000000;
}

export function useWatchedChat(projectId: ProjectId | null, enabled = true): KiroChat {
  const [state, setState] = useState<{ id: ProjectId; chat: ChatView } | null>(null);
  const shown = useRef<{ id: ProjectId; revision: number } | null>(null);

  const apply = useCallback((id: ProjectId, view: ChatView) => {
    const current = shown.current?.id === id ? shown.current.revision : null;
    if (!notBehind(view.revision, current)) return;
    shown.current = { id, revision: view.revision };
    setState({ id, chat: view });
  }, []);

  useEffect(() => {
    if (!enabled || projectId === null) return;
    let stopped = false;
    const run = async () => {
      while (!stopped) {
        const last = shown.current?.id === projectId ? shown.current.revision : null;
        const started = Date.now();
        try {
          const view = last === null ? await aiChatGet(projectId) : await aiChatWatch(projectId, last);
          if (stopped) return;
          apply(projectId, view);
          if (last !== null && view.revision === last && Date.now() - started < MIN_GAP_MS) {
            await sleep(MIN_GAP_MS);
          }
        } catch {
          if (stopped) return;
          await sleep(RETRY_MS);
        }
      }
    };
    void run();
    return () => {
      stopped = true;
    };
  }, [projectId, enabled, apply]);

  const update = useCallback(
    (view: ChatView) => {
      if (projectId !== null) apply(projectId, view);
    },
    [projectId, apply],
  );

  return { chat: state !== null && state.id === projectId ? state.chat : null, update };
}

const KiroChatContext = createContext<(KiroChat & { projectId: ProjectId | null }) | null>(null);

/** Shares the window's one watched chat with the panel. */
export function KiroChatProvider(props: { projectId: ProjectId | null; value: KiroChat; children: ReactNode }) {
  return (
    <KiroChatContext.Provider value={{ ...props.value, projectId: props.projectId }}>
      {props.children}
    </KiroChatContext.Provider>
  );
}

/** The chat from the window when it watches this project, or a watch of its own. */
export function useKiroChat(projectId: ProjectId | null): KiroChat {
  const shared = useContext(KiroChatContext);
  const mine = shared !== null && shared.projectId === projectId;
  const own = useWatchedChat(projectId, !mine);
  return mine ? shared : own;
}
