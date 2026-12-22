// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Edits are saved a moment after typing stops. A tool that waits like that
// registers here, so quitting writes what is still waiting.

/** Quitting waits at most this long for the last saves. */
export const FLUSH_LIMIT_MS = 1500;

const pending = new Set<() => Promise<unknown>>();

/** Registers a flush; the returned function takes it back. */
export function onFlush(flush: () => Promise<unknown>): () => void {
  pending.add(flush);
  return () => {
    pending.delete(flush);
  };
}

/** Writes every waiting edit; settles when they are written or the limit is reached. */
export async function flushPendingSaves(): Promise<void> {
  if (pending.size === 0) return;
  const all = Promise.allSettled([...pending].map((flush) => flush()));
  let timer: number | undefined;
  const limit = new Promise<void>((resolve) => {
    timer = window.setTimeout(resolve, FLUSH_LIMIT_MS);
  });
  await Promise.race([all, limit]);
  window.clearTimeout(timer);
}
