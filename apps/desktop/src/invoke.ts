// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// The one way the window calls the engine. A command that fails is logged by
// the engine. One that is refused before it starts (a wrong argument's name, a
// command that is not there) never reaches it, so it is reported from here: the
// command's name and a kind of error. Never the error's text, which can quote
// what was typed, a target or a project.
import { invoke as call, type InvokeArgs } from "@tauri-apps/api/core";

/** The kinds `page_error` in src-tauri/src/commands.rs takes. */
export type PageErrorKind = "bad_arguments" | "not_allowed" | "unknown_command" | "other";

/** A command that ran and failed answers with the engine's own error, never with text. */
function ran(err: unknown): boolean {
  return typeof err === "object" && err !== null && "code" in err && "message" in err;
}

/** Tauri says why in a sentence; only which of these it is goes on. */
export function kindOf(err: unknown): PageErrorKind {
  if (typeof err !== "string") return "other";
  if (err.startsWith("invalid args")) return "bad_arguments";
  if (/ not allowed\b/.test(err)) return "not_allowed";
  if (/^Command \S+ not found/i.test(err)) return "unknown_command";
  return "other";
}

export async function invoke<T>(command: string, args?: InvokeArgs): Promise<T> {
  try {
    return await call<T>(command, args);
  } catch (err: unknown) {
    if (!ran(err)) {
      // A report that cannot be made either is let go.
      call("page_error", { command, kind: kindOf(err) }).catch(() => undefined);
    }
    throw err;
  }
}
