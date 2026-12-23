// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useState } from "react";
import { formatError } from "../App";
import { organizerEdit, organizerItems, organizerRemove } from "../api";
import type { OrganizerItem } from "../bindings/OrganizerItem";
import type { OrganizerState } from "../bindings/OrganizerState";
import type { ProjectId } from "../bindings/ProjectId";
import { DataTable, type Column } from "../ui/DataTable";
import { primaryActionKey } from "../ui/primaryAction";
import { EmptyState } from "../ui/primitives";
import { notify } from "../ui/toast";
import { hostPort, visibleText } from "./text";
import "./workbench.css";

const STATES: OrganizerState[] = ["open", "in_progress", "done"];
const STATE_WORDS: Record<OrganizerState, string> = {
  open: "To do",
  in_progress: "In progress",
  done: "Done",
};

/** Where an item points, in one line. */
function location(it: OrganizerItem): string {
  return `${it.method} ${it.scheme}://${hostPort(it.host, it.port, it.scheme)}${it.path}`;
}

const COLUMNS: Column<OrganizerItem>[] = [
  {
    key: "state",
    header: "State",
    width: "7.5rem",
    render: (it) => <span className={`organizer-chip is-${it.state}`}>{STATE_WORDS[it.state]}</span>,
  },
  { key: "title", header: "Title", clip: true, render: (it) => visibleText(it.title) },
  { key: "where", header: "Request", clip: true, mono: true, render: location },
];

/**
 * Organizer: a worklist of requests the operator has set aside, each with a
 * state and a note. One table, one detail pane; everything by keyboard.
 */
export function OrganizerView(props: {
  projectId: ProjectId;
  /** False while another tool is shown; the view stays mounted behind it. */
  visible?: boolean;
}) {
  const visible = props.visible ?? true;
  const [items, setItems] = useState<OrganizerItem[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [draftNote, setDraftNote] = useState("");
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(
    () =>
      organizerItems(props.projectId).then(
        (list) => {
          setItems(list);
          setLoaded(true);
          setError(null);
        },
        (e: unknown) => {
          setLoaded(true);
          setError(formatError(e));
        },
      ),
    [props.projectId],
  );

  // Read again each time it is shown: requests are sent here from other tools.
  // A note being written stays.
  useEffect(() => {
    if (visible) void refresh();
  }, [refresh, visible]);

  const current = items.find((it) => it.id === selected) ?? null;

  const select = useCallback(
    (id: string) => {
      const it = items.find((x) => String(x.id) === id);
      if (it === undefined) return;
      setSelected(it.id);
      setDraftNote(it.note);
    },
    [items],
  );

  const edit = (patch: Parameters<typeof organizerEdit>[2], done?: string) => {
    if (current === null) return;
    setBusy(true);
    organizerEdit(props.projectId, current.id, patch)
      .then(refresh)
      .then(
        () => {
          if (done !== undefined) notify("ok", done);
        },
        (e: unknown) => setError(formatError(e)),
      )
      .finally(() => setBusy(false));
  };

  const remove = () => {
    if (current === null) return;
    const gone = current;
    setBusy(true);
    organizerRemove(props.projectId, gone.id)
      .then(() => {
        setSelected(null);
        notify("ok", `Removed ${visibleText(gone.title)} from the worklist. The request stays in history.`);
        return refresh();
      })
      .catch((e: unknown) => setError(formatError(e)))
      .finally(() => setBusy(false));
  };

  const counts = STATES.map((st) => `${items.filter((it) => it.state === st).length} ${STATE_WORDS[st].toLowerCase()}`);
  const noteChanged = current !== null && draftNote !== current.note;

  return (
    <div className="view-container view-container-wide organizer-view">
      <header className="view-header">
        <div>
          <h1>Organizer</h1>
          <p className="view-sub">
            A worklist of requests you have set aside. Send one here from HTTP history or the
            Logger, then move it through To do, In progress and Done with a note. The request's
            details are kept here, so an entry still reads after history is cleared.
          </p>
        </div>
        {items.length > 0 && (
          <span className="muted organizer-counts" role="status">
            {counts.join(" · ")}
          </span>
        )}
      </header>

      {error !== null && (
        <div className="notice notice-error ws-alert" role="alert">
          {error}
        </div>
      )}

      {!loaded ? (
        <p className="muted" role="status">
          Loading the worklist…
        </p>
      ) : items.length === 0 ? (
        <EmptyState icon="organizer" title="Nothing set aside yet" level={2}>
          Open the row menu on a request in HTTP history or the Logger (right-click, or Shift+F10)
          and choose Send to Organizer.
        </EmptyState>
      ) : (
        <div className="organizer-grid">
          <div className="organizer-list">
            <DataTable
              label="Worklist"
              columns={COLUMNS}
              rows={items}
              rowId={(it) => String(it.id)}
              selectedId={selected === null ? null : String(selected)}
              onSelect={select}
            />
          </div>

          <section className="engagement-card organizer-detail" aria-label="Selected entry">
            {current === null ? (
              <p className="muted">Select an entry to change its state or note. Arrow keys move through the list.</p>
            ) : (
              <>
                <h2>{visibleText(current.title)}</h2>
                <p className="mono organizer-loc">
                  {location(current)}
                  {current.status !== null ? ` · ${current.status}` : ""}
                </p>
                <div className="segmented" role="group" aria-label="State">
                  {STATES.map((st) => (
                    <button
                      key={st}
                      type="button"
                      aria-pressed={current.state === st}
                      disabled={busy}
                      onClick={() => {
                        if (current.state !== st) edit({ state: st });
                      }}
                    >
                      {STATE_WORDS[st]}
                    </button>
                  ))}
                </div>
                <label className="form-field">
                  <span className="form-label">Note</span>
                  <textarea
                    className="text-input"
                    rows={8}
                    value={draftNote}
                    onChange={(e) => setDraftNote(e.target.value)}
                    onKeyDown={primaryActionKey(() => edit({ note: draftNote }, "Note saved."), noteChanged && !busy)}
                  />
                  <span className="field-hint">Ctrl+Enter saves the note.</span>
                </label>
                <div className="form-actions form-actions-start">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => edit({ note: draftNote }, "Note saved.")}
                    disabled={!noteChanged || busy}
                  >
                    Save note
                  </button>
                  <span className="grow" />
                  <button type="button" className="btn btn-ghost" disabled={busy} onClick={remove}>
                    Remove from worklist
                  </button>
                </div>
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
