// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

/** Guided shows explanations and next steps; Expert hides them. Same features either way. */
export type UiMode = "guided" | "expert";

const KEY = "aegis.ui.mode";

function read(): UiMode {
  try {
    return window.localStorage.getItem(KEY) === "expert" ? "expert" : "guided";
  } catch {
    return "guided";
  }
}

interface Prefs {
  mode: UiMode;
  setMode: (mode: UiMode) => void;
}

const PrefsContext = createContext<Prefs>({ mode: "guided", setMode: () => undefined });

export function PrefsProvider({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<UiMode>(read);
  const setMode = useCallback((next: UiMode) => {
    setModeState(next);
    try {
      window.localStorage.setItem(KEY, next);
    } catch {
      // Storage unavailable: the choice lasts for this session only.
    }
  }, []);
  const value = useMemo(() => ({ mode, setMode }), [mode, setMode]);
  return <PrefsContext.Provider value={value}>{children}</PrefsContext.Provider>;
}

export function usePrefs(): Prefs {
  return useContext(PrefsContext);
}
