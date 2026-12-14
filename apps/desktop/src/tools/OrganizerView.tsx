// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useCallback, useEffect, useState } from "react";
import { formatError } from "../App";
import { organizerEdit, organizerItems, organizerRemove } from "../api";
import type { OrganizerItem } from "../bindings/OrganizerItem";
import type { OrganizerState } from "../bindings/OrganizerState";
import type { ProjectId } from "../bindings/ProjectId";
import { EmptyState } from "../ui/primitives";
import "./workbench.css";

const STATES: OrganizerState[] = ["open", "in_progress", "done"];
const STATE_WORDS: Record<OrganizerState, string> = {
  open: "To do",
  in_progress: "In progress",
  done: "Done",
};

export function OrganizerView(props: { projectId: ProjectId }) {
  const [items, setItems] = useState<OrganizerItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [draftNote, setDraftNote] = useState("");

  const refresh = useCallback(() => {
    organizerItems(props.projectId)
      .then((list) => {
        setItems(list);
        setError(null);
      })
      .catch((e) => setError(formatError(e)));
  }, [props.projectId]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const current = items.find((it) => it.id === selected) ?? null;

  const select = useCallback((it: OrganizerItem) => {
    setSelected(it.id);
    setDraftNote(it.note);
  }, []);

  const setState = useCallback(
    (it: OrganizerItem, state: OrganizerState) => {
      organizerEdit(props.projectId, it.id, { state })
        .then(refresh)
        .catch((e) => setError(formatError(e)));
    },
    [props.projectId, refresh],
  );

  const saveNote = useCallback(() => {
    if (current === null) {
      return;
    }
    organizerEdit(props.projectId, current.id, { note: draftNote })
      .then(refresh)
      .catch((e) => setError(formatError(e)));
  }, [props.projectId, current, draftNote, refresh]);

  const remove = useCallback(
    (it: OrganizerItem) => {
      organizerRemove(props.projectId, it.id)
        .then(() => {
          if (selected === it.id) {
            setSelected(null);
          }
          refresh();
        })
        .catch((e) => setError(formatError(e)));
    },
    [props.projectId, selected, refresh],
  );

  return (
    <div className="organizer-view">
      <header className="view-header">
        <h2>Organizer</h2>
        <p className="view-sub">
          A worklist of requests you have set aside. Send an entry here from the Logger, give it a
          title and a note, and move it through To do, Doing and Done as you work. The request's key
          details are kept here, so a row still reads even if the exchange is cleared from history.
        </p>
      </header>

      {error !== null && (
        <div className="notice notice-error ws-alert" role="status">
          {error}
        </div>
      )}

      {items.length === 0 ? (
        <EmptyState icon="list" title="Nothing saved yet.">
          Use “Send to Organizer” on a request in the Logger to build your worklist.
        </EmptyState>
      ) : (
        <div className="organizer-grid">
          <table className="organizer-list">
            <thead>
              <tr>
                <th>State</th>
                <th>Title</th>
                <th>Location</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {items.map((it) => (
                <tr
                  key={it.id}
                  className={it.id === selected ? "is-selected" : undefined}
                  onClick={() => select(it)}
                >
                  <td>
                    <select
                      className="organizer-state"
                      value={it.state}
                      onClick={(e) => e.stopPropagation()}
                      onChange={(e) => setState(it, e.target.value as OrganizerState)}
                    >
                      {STATES.map((s) => (
                        <option key={s} value={s}>
                          {STATE_WORDS[s]}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>{it.title}</td>
                  <td className="mono">
                    {it.method} {it.host}
                    {it.path}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        remove(it);
                      }}
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <section className="organizer-detail">
            {current === null ? (
              <p className="view-sub">Select an item to read and edit its note.</p>
            ) : (
              <>
                <h3>{current.title}</h3>
                <p className="mono organizer-loc">
                  {current.scheme}://{current.host}
                  {current.path}
                  {current.status !== null ? ` · ${current.status}` : ""}
                </p>
                <label className="form-field">
                  <span className="form-label">Note</span>
                  <textarea
                    className="text-input"
                    rows={8}
                    value={draftNote}
                    onChange={(e) => setDraftNote(e.target.value)}
                  />
                </label>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={saveNote}
                  disabled={draftNote === current.note}
                >
                  Save note
                </button>
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
