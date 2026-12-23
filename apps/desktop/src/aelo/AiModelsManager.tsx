// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Add, edit, choose and remove the models Aelo can use. Keys go to the desktop
// keyring through the engine; this window never stores them.
import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { formatError } from "../App";
import { aiModelDelete, aiModelSave, aiModelsDiscover, aiSetActive, aiSettingsGet } from "../api";
import type { AiModel } from "../bindings/AiModel";
import type { AiModelInput } from "../bindings/AiModelInput";
import type { AiProviderKind } from "../bindings/AiProviderKind";
import type { AiSettings } from "../bindings/AiSettings";
import { visibleText, visibleName } from "../tools/text";

interface Preset {
  id: string;
  label: string;
  kind: AiProviderKind;
  base_url: string;
  needsKey: boolean;
}

export const PRESETS: Preset[] = [
  { id: "ollama", label: "Ollama on this computer", kind: "ollama", base_url: "http://127.0.0.1:11434/v1", needsKey: false },
  { id: "lmstudio", label: "LM Studio on this computer", kind: "openai_compatible", base_url: "http://127.0.0.1:1234/v1", needsKey: false },
  { id: "openai", label: "OpenAI", kind: "openai_compatible", base_url: "https://api.openai.com/v1", needsKey: true },
  { id: "anthropic", label: "Anthropic", kind: "anthropic", base_url: "https://api.anthropic.com", needsKey: true },
  { id: "openrouter", label: "OpenRouter", kind: "openai_compatible", base_url: "https://openrouter.ai/api/v1", needsKey: true },
  { id: "custom", label: "Other OpenAI-compatible server", kind: "openai_compatible", base_url: "", needsKey: false },
];

const KIND_NAMES: Record<AiProviderKind, string> = {
  ollama: "Ollama",
  openai_compatible: "OpenAI-compatible",
  anthropic: "Anthropic",
};

interface Draft {
  id: string | null;
  name: string;
  kind: AiProviderKind;
  base_url: string;
  model: string;
  api_key: string;
  clear_key: boolean;
  has_key: boolean;
}

function blank(preset: Preset): Draft {
  return {
    id: null,
    name: preset.id === "custom" ? "" : preset.label.replace(" on this computer", ""),
    kind: preset.kind,
    base_url: preset.base_url,
    model: "",
    api_key: "",
    clear_key: false,
    has_key: false,
  };
}

function fromModel(model: AiModel): Draft {
  return {
    id: model.id,
    name: model.name,
    kind: model.kind,
    base_url: model.base_url,
    model: model.model,
    api_key: "",
    clear_key: false,
    has_key: model.has_key,
  };
}

function toInput(draft: Draft): AiModelInput {
  return {
    id: draft.id,
    name: draft.name.trim(),
    kind: draft.kind,
    base_url: draft.base_url.trim(),
    model: draft.model.trim(),
    api_key: draft.api_key === "" ? null : draft.api_key,
    clear_key: draft.clear_key,
  };
}

/** The provider and the scheme, host and port a key is given for. */
function serverOf(kind: AiProviderKind, baseUrl: string): string | null {
  try {
    const url = new URL(baseUrl.trim());
    const port = url.port !== "" ? url.port : url.protocol === "https:" ? "443" : url.protocol === "http:" ? "80" : "";
    return `${kind} ${url.protocol}//${url.hostname}:${port}`;
  } catch {
    return null;
  }
}

/**
 * A stored key belongs to the server it was given for: once the provider or
 * the base URL's scheme, host or port changes, it is not kept (the engine
 * refuses too, review K-1).
 */
function keyNotKept(original: Draft, draft: Draft): boolean {
  if (!original.has_key || draft.clear_key || draft.api_key.trim() !== "") return false;
  const before = serverOf(original.kind, original.base_url);
  return before === null || before !== serverOf(draft.kind, draft.base_url);
}

function ModelForm(props: {
  draft: Draft;
  onCancel: () => void;
  onSaved: (settings: AiSettings) => void;
}) {
  const [draft, setDraft] = useState(props.draft);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [found, setFound] = useState<string[] | null>(null);
  const [finding, setFinding] = useState(false);
  const ids = useId();
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const set = (patch: Partial<Draft>) => setDraft((d) => ({ ...d, ...patch }));
  const moved = keyNotKept(props.draft, draft);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const settings = await aiModelSave(toInput(draft));
      if (mounted.current) props.onSaved(settings);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const find = async () => {
    setFinding(true);
    setError(null);
    try {
      const models = await aiModelsDiscover(toInput(draft));
      if (mounted.current) setFound(models);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    } finally {
      if (mounted.current) setFinding(false);
    }
  };

  return (
    <form className="form-panel aelo-model-form" onSubmit={(e) => void submit(e)} aria-label={draft.id === null ? "Add a model" : `Edit ${props.draft.name}`}>
      <div className="aelo-form-grid">
        <label className="form-label" htmlFor={`${ids}-name`}>
          Name
        </label>
        <input
          id={`${ids}-name`}
          className="text-input"
          value={draft.name}
          maxLength={80}
          required
          onChange={(e) => set({ name: e.target.value })}
        />

        <label className="form-label" htmlFor={`${ids}-kind`}>
          Protocol
        </label>
        <select
          id={`${ids}-kind`}
          className="select-input"
          value={draft.kind}
          onChange={(e) => set({ kind: e.target.value as AiProviderKind })}
        >
          <option value="ollama">Ollama</option>
          <option value="openai_compatible">OpenAI-compatible</option>
          <option value="anthropic">Anthropic</option>
        </select>

        <label className="form-label" htmlFor={`${ids}-url`}>
          Server address
        </label>
        <input
          id={`${ids}-url`}
          className="text-input mono"
          value={draft.base_url}
          required
          onChange={(e) => set({ base_url: e.target.value })}
        />

        <label className="form-label" htmlFor={`${ids}-key`}>
          API key
        </label>
        <div className="aelo-key-row">
          <input
            id={`${ids}-key`}
            className="text-input mono"
            type="password"
            autoComplete="off"
            value={draft.api_key}
            disabled={draft.clear_key}
            placeholder={
              moved
                ? "Enter the key for the new address"
                : draft.has_key
                  ? "Stored in the keyring; type to replace"
                  : "Not needed for local servers"
            }
            required={moved}
            aria-invalid={moved}
            aria-describedby={moved ? `${ids}-moved` : undefined}
            onChange={(e) => set({ api_key: e.target.value })}
          />
          {draft.has_key && (
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={draft.clear_key}
                onChange={(e) => set({ clear_key: e.target.checked, api_key: "" })}
              />
              Remove stored key
            </label>
          )}
        </div>
        {moved && (
          <p id={`${ids}-moved`} className="muted aelo-key-moved" role="note">
            The provider or the base URL&apos;s scheme, host or port changed, so the stored key is not kept for it.
            Enter the key again, or remove it.
          </p>
        )}

        <label className="form-label" htmlFor={`${ids}-model`}>
          Model
        </label>
        <div className="aelo-key-row">
          <input
            id={`${ids}-model`}
            className="text-input mono"
            value={draft.model}
            required
            list={found === null ? undefined : `${ids}-found`}
            onChange={(e) => set({ model: e.target.value })}
          />
          <button type="button" className="btn btn-sm" disabled={finding || draft.base_url.trim() === ""} onClick={() => void find()}>
            {finding ? "Asking…" : "Find models"}
          </button>
          {found !== null && (
            <datalist id={`${ids}-found`}>
              {found.map((m) => (
                <option key={m} value={m} />
              ))}
            </datalist>
          )}
        </div>
      </div>
      {found !== null && (
        <p className="muted form-note" role="status">
          {found.length === 0
            ? "The server listed no models."
            : `The server offers ${found.length} model${found.length === 1 ? "" : "s"}; pick one in the Model field.`}
        </p>
      )}
      <p className="muted form-note">
        Keys are kept in the desktop keyring, never in a file. A server anywhere but on this computer,
        your own network included, counts as cloud and is used only in projects where you allow it. A
        server on this computer may still pass on what it is sent, as a bridge to a cloud model does;
        Aegis cannot tell.
      </p>
      {error !== null && (
        <div className="notice notice-error" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      <div className="form-actions">
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? "Saving…" : "Save model"}
        </button>
        <button type="button" className="btn" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** The model list and its forms. `compact` is the Aelo panel's narrower layout. */
export function AiModelsManager({ compact = false, onChange }: { compact?: boolean; onChange?: (s: AiSettings) => void }) {
  const [state, setState] = useState<AiSettings | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Draft | null>(null);
  const [preset, setPreset] = useState(PRESETS[0]?.id ?? "ollama");
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const mounted = useRef(true);
  const ids = useId();

  const apply = useCallback(
    (settings: AiSettings) => {
      setState(settings);
      onChange?.(settings);
    },
    [onChange],
  );

  useEffect(() => {
    mounted.current = true;
    aiSettingsGet().then(
      (s) => {
        if (mounted.current) apply(s);
      },
      (err: unknown) => {
        if (mounted.current) setLoadError(formatError(err));
      },
    );
    return () => {
      mounted.current = false;
    };
  }, [apply]);

  const act = async (run: () => Promise<AiSettings>) => {
    setError(null);
    try {
      const settings = await run();
      if (mounted.current) apply(settings);
    } catch (err: unknown) {
      if (mounted.current) setError(formatError(err));
    }
  };

  if (loadError !== null) {
    return (
      <div className="notice notice-error" role="alert">
        <span className="status-mark status-mark-error" aria-hidden="true" />
        <span>Models could not be loaded: {loadError}</span>
      </div>
    );
  }
  if (state === null) return <p className="muted">Loading models…</p>;

  return (
    <div className={`settings-stack aelo-models${compact ? " aelo-models-compact" : ""}`}>
      {state.models.length === 0 ? (
        <p className="muted">
          No models yet. Add a local model such as Ollama, or a cloud model with your own API key.
        </p>
      ) : (
        <ul className="aelo-model-list" aria-label="Models">
          {state.models.map((m) => (
            <li key={m.id} className="aelo-model-row" data-active={state.active === m.id ? "true" : undefined}>
              <div className="aelo-model-text">
                <span className="aelo-model-name">{visibleName(m.name)}</span>
                <span className="muted mono aelo-model-detail">
                  {visibleText(m.model)} · {KIND_NAMES[m.kind]}
                </span>
                <span className="aelo-model-badges">
                  <span className={`badge ${m.local ? "badge-ok" : "badge-caution"}`}>{m.local ? "On this computer" : "Cloud"}</span>
                  {m.has_key && <span className="badge">Key in keyring</span>}
                  {state.active === m.id && <span className="badge badge-accent">In use</span>}
                </span>
              </div>
              <div className="aelo-model-actions">
                {state.active !== m.id && (
                  <button type="button" className="btn btn-sm" onClick={() => void act(() => aiSetActive(m.id))}>
                    Use
                  </button>
                )}
                <button type="button" className="btn btn-sm" aria-label={`Edit ${visibleName(m.name)}`} onClick={() => setEditing(fromModel(m))}>
                  Edit
                </button>
                {confirmDelete === m.id ? (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => {
                        setConfirmDelete(null);
                        void act(() => aiModelDelete(m.id));
                      }}
                    >
                      Confirm remove
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => setConfirmDelete(null)}>
                      Keep
                    </button>
                  </>
                ) : (
                  <button type="button" className="btn btn-sm" aria-label={`Remove ${visibleName(m.name)}`} onClick={() => setConfirmDelete(m.id)}>
                    Remove
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}

      {error !== null && (
        <div className="notice notice-error" role="alert">
          <span className="status-mark status-mark-error" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {editing !== null ? (
        <ModelForm
          key={editing.id ?? `new-${editing.base_url}`}
          draft={editing}
          onCancel={() => setEditing(null)}
          onSaved={(s) => {
            apply(s);
            setEditing(null);
          }}
        />
      ) : (
        <div className="aelo-add-row">
          <label className="sr-only" htmlFor={`${ids}-preset`}>
            Kind of model to add
          </label>
          <select id={`${ids}-preset`} className="select-input" value={preset} onChange={(e) => setPreset(e.target.value)}>
            {PRESETS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              const chosen = PRESETS.find((p) => p.id === preset);
              if (chosen !== undefined) setEditing(blank(chosen));
            }}
          >
            Add model
          </button>
        </div>
      )}
    </div>
  );
}
