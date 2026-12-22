// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// State that belongs to a project's run rather than to the view showing it. A
// scan, an attack or a sample goes on while other projects are open, so what it
// is doing, how to stop it and what it found must be there when its view is
// shown again. The store lives as long as the window; without a provider (a
// view on its own) the state lives with the view, as ordinary state does.
import {
  createContext,
  useCallback,
  useContext,
  useState,
  useSyncExternalStore,
  type Dispatch,
  type ReactNode,
  type SetStateAction,
} from "react";

class KeptStore {
  private readonly values = new Map<string, unknown>();
  private readonly listeners = new Map<string, Set<() => void>>();

  read<T>(key: string, initial: T): T {
    return this.values.has(key) ? (this.values.get(key) as T) : initial;
  }

  write(key: string, value: unknown): void {
    if (this.values.has(key) && Object.is(this.values.get(key), value)) return;
    this.values.set(key, value);
    this.listeners.get(key)?.forEach((listener) => listener());
  }

  /** The object kept under `key`, made on first use. */
  object<T extends object>(key: string, make: () => T): T {
    const found = this.values.get(key);
    if (found !== undefined) return found as T;
    const made = make();
    this.values.set(key, made);
    return made;
  }

  subscribe(key: string, listener: () => void): () => void {
    const set = this.listeners.get(key) ?? new Set();
    this.listeners.set(key, set);
    set.add(listener);
    return () => {
      set.delete(listener);
      if (set.size === 0) this.listeners.delete(key);
    };
  }
}

const KeptContext = createContext<KeptStore | null>(null);

/** Holds kept state for everything inside it. */
export function KeptProvider({ children }: { children: ReactNode }) {
  const [store] = useState(() => new KeptStore());
  return <KeptContext.Provider value={store}>{children}</KeptContext.Provider>;
}

function useStore(): KeptStore {
  const shared = useContext(KeptContext);
  const [own] = useState(() => new KeptStore());
  return shared ?? own;
}

/**
 * Like `useState`, for the state called `name` of `scope` (a project's id).
 * A setter still works after the view is gone.
 */
export function useKept<T>(scope: string, name: string, initial: T): [T, Dispatch<SetStateAction<T>>] {
  const store = useStore();
  const [first] = useState(initial);
  const key = `${scope}\n${name}`;
  const value = useSyncExternalStore(
    useCallback((listener: () => void) => store.subscribe(key, listener), [store, key]),
    () => store.read(key, first),
  );
  const set = useCallback<Dispatch<SetStateAction<T>>>(
    (next) => {
      store.write(key, typeof next === "function" ? (next as (was: T) => T)(store.read(key, first)) : next);
    },
    [store, key, first],
  );
  return [value, set];
}

/** Like `useRef`, for a value a running job reads after its view is gone. */
export function useKeptRef<T>(scope: string, name: string, initial: T): { current: T } {
  const store = useStore();
  return store.object(`${scope}\n${name}`, () => ({ current: initial }));
}
