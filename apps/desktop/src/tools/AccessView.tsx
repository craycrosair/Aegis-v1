// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useRef, useState } from "react";
import { formatError } from "../App";
import { accessRoleDelete, accessRoleSave, accessRoles, accessRun, historyExchange, historyQuery } from "../api";
import type { AccessCell } from "../bindings/AccessCell";
import type { AccessHeader } from "../bindings/AccessHeader";
import type { AccessReport } from "../bindings/AccessReport";
import type { AccessRoleView } from "../bindings/AccessRoleView";
import type { AccessVerdict } from "../bindings/AccessVerdict";
import type { HistoryQuery } from "../bindings/HistoryQuery";
import type { HistoryRow } from "../bindings/HistoryRow";
import type { ProjectId } from "../bindings/ProjectId";
import { HttpView } from "../ui/HttpView";
import { EmptyState } from "../ui/primitives";
import { messageText } from "./HistoryView";
import { formatBytes, hostPort, visibleText, visibleName } from "./text";
import { primaryActionKey } from "../ui/primaryAction";
import "./workbench.css";

/** The engine's limits, so the form can say so before it asks. */
export const MAX_ACCESS_REQUESTS = 25;
export const MAX_RUN_ROLES = 8;
export const MAX_ROLES = 20;
export const MAX_ROLE_HEADERS = 20;
const MAX_ROLE_NAME_CHARS = 64;
const PICKER_PAGE = 50;

/** A request waiting to be tested: what History shows of it. */
export type AccessItem = Pick<HistoryRow, "id" | "method" | "scheme" | "host" | "port" | "path" | "status">;

export function accessItem(row: HistoryRow): AccessItem {
  return { id: row.id, method: row.method, scheme: row.scheme, host: row.host, port: row.port, path: row.path, status: row.status };
}

/** Adds rows to the queue once each, keeping the limit. Returns the new queue and how many did not fit. */
export function addToQueue(queue: AccessItem[], rows: AccessItem[]): { queue: AccessItem[]; dropped: number } {
  const next = [...queue];
  let dropped = 0;
  for (const row of rows) {
    if (next.some((q) => q.id === row.id)) continue;
    if (next.length >= MAX_ACCESS_REQUESTS) {
      dropped += 1;
      continue;
    }
    next.push(row);
  }
  return { queue: next, dropped };
}

export const VERDICT_WORDS: Record<AccessVerdict, string> = {
  enforced: "Blocked",
  same: "Same as original",
  similar: "Similar to original",
  different: "Different",
  failed: "Failed",
};

/** Same and Similar are the replies that may mean the role saw what it should not. */
export function needsCheck(verdict: AccessVerdict): boolean {
  return verdict === "same" || verdict === "similar";
}

/** Checks a role before it is saved, in the words the form shows. Returns null when it can be saved. */
export function roleProblem(role: AccessRoleView): string | null {
  const name = role.name.trim();
  if (name === "") return "Give the role a name.";
  if ([...name].length > MAX_ROLE_NAME_CHARS) return `A role name is at most ${MAX_ROLE_NAME_CHARS} characters.`;
  if (role.headers.length > MAX_ROLE_HEADERS) return `A role sets at most ${MAX_ROLE_HEADERS} headers.`;
  const seen = new Set<string>();
  for (const h of role.headers) {
    const header = h.name.trim();
    if (header === "") return "Every header needs a name.";
    if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(header)) return `"${header}" is not a valid header name.`;
    if (/[\r\n\0]/.test(h.value)) return `The value of ${header} cannot hold line breaks.`;
    const key = header.toLowerCase();
    if (seen.has(key)) return `${header} is set twice.`;
    seen.add(key);
  }
  return null;
}

const UNAUTHENTICATED: AccessRoleView = {
  id: 0,
  name: "Unauthenticated",
  headers: [
    { name: "Cookie", value: "" },
    { name: "Authorization", value: "" },
  ],
};

function blankQuery(urlContains: string): HistoryQuery {
  const url = urlContains.trim();
  return {
    host: null,
    method: null,
    status: null,
    status_class: null,
    mime: null,
    in_scope: null,
    from: null,
    to: null,
    url_contains: url === "" ? null : url,
    text: null,
    tag: null,
    highlight: null,
    annotated: null,
    source: null,
  };
}

function sizeText(size: number | null): string {
  return size === null ? "no body" : formatBytes(size);
}

function RoleEditor(props: {
  draft: AccessRoleView;
  busy: boolean;
  onChange: (draft: AccessRoleView) => void;
  onSave: () => void;
  onDelete: () => void;
  onCancel: () => void;
}) {
  const { draft } = props;
  const setHeader = (i: number, patch: Partial<AccessHeader>) =>
    props.onChange({
      ...draft,
      headers: draft.headers.map((h, j) => (j === i ? { ...h, ...patch } : h)),
    });
  return (
    <form
      className="access-editor"
      aria-label={draft.id === 0 ? "New role" : `Edit ${visibleName(draft.name)}`}
      onSubmit={(e) => {
        e.preventDefault();
        props.onSave();
      }}
    >
      <label className="form-field">
        <span className="form-label">Role name</span>
        <input
          className="text-input"
          value={draft.name}
          maxLength={MAX_ROLE_NAME_CHARS}
          onChange={(e) => props.onChange({ ...draft, name: e.target.value })}
        />
      </label>
      <p className="field-hint">
        Each header replaces the one in the original request. Leave a value empty to remove that header, as an
        unauthenticated user would send it.
      </p>
      {draft.headers.length > 0 && (
        <table className="data-table access-headers">
          <thead>
            <tr>
              <th scope="col">Header</th>
              <th scope="col">Value</th>
              <th scope="col">
                <span className="sr-only">Remove</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {draft.headers.map((h, i) => (
              <tr key={i}>
                <td>
                  <input
                    className="text-input mono"
                    aria-label={`Header ${i + 1} name`}
                    value={h.name}
                    onChange={(e) => setHeader(i, { name: e.target.value })}
                  />
                </td>
                <td>
                  <input
                    className="text-input mono"
                    aria-label={`Header ${i + 1} value`}
                    value={h.value}
                    placeholder="(removed)"
                    spellCheck={false}
                    autoComplete="off"
                    onChange={(e) => setHeader(i, { value: e.target.value })}
                  />
                </td>
                <td>
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Remove header ${i + 1}`}
                    onClick={() => props.onChange({ ...draft, headers: draft.headers.filter((_, j) => j !== i) })}
                  >
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="inline-confirm">
        <button
          type="button"
          className="btn btn-sm"
          disabled={draft.headers.length >= MAX_ROLE_HEADERS}
          onClick={() => props.onChange({ ...draft, headers: [...draft.headers, { name: "", value: "" }] })}
        >
          Add header
        </button>
        <span className="grow" />
        <button type="submit" className="btn btn-primary btn-sm" disabled={props.busy}>
          Save role
        </button>
        {draft.id !== 0 && (
          <button type="button" className="btn btn-sm btn-danger" disabled={props.busy} onClick={props.onDelete}>
            Delete role
          </button>
        )}
        <button type="button" className="btn btn-sm" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function HistoryPicker(props: {
  projectId: ProjectId;
  queued: ReadonlySet<number>;
  onAdd: (rows: AccessItem[]) => void;
  onClose: () => void;
}) {
  const [filter, setFilter] = useState("");
  const [rows, setRows] = useState<HistoryRow[] | null>(null);
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(true);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const find = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const page = await historyQuery(props.projectId, blankQuery(filter), null, PICKER_PAGE);
      if (!mounted.current) return;
      setRows(page.rows.filter((r) => r.error === null));
      setPicked(new Set());
    } catch (e) {
      if (mounted.current) setError(formatError(e));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }, [props.projectId, filter]);

  // The latest requests load by themselves; a filter waits for Find.
  useEffect(() => {
    historyQuery(props.projectId, blankQuery(""), null, PICKER_PAGE).then(
      (page) => {
        if (!mounted.current) return;
        setRows(page.rows.filter((r) => r.error === null));
        setBusy(false);
      },
      (e: unknown) => {
        if (!mounted.current) return;
        setError(formatError(e));
        setBusy(false);
      },
    );
  }, [props.projectId]);

  return (
    <section className="env-panel" aria-labelledby="access-picker-title">
      <div className="env-panel-head">
        <h3 id="access-picker-title">Add from history</h3>
        <span className="grow" />
        <button type="button" className="btn btn-sm" onClick={props.onClose}>
          Close
        </button>
      </div>
      <form
        className="inline-confirm"
        onSubmit={(e) => {
          e.preventDefault();
          void find();
        }}
      >
        <label className="form-field grow">
          <span className="form-label">URL contains</span>
          <input className="text-input mono" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </label>
        <button type="submit" className="btn btn-sm" disabled={busy}>
          Find
        </button>
      </form>
      {error !== null && (
        <p className="notice notice-error" role="alert">
          {error}
        </p>
      )}
      {rows !== null && rows.length === 0 && <p className="muted">No requests in history match.</p>}
      {rows !== null && rows.length > 0 && (
        <>
          <ul className="import-list" aria-label="Requests in history">
            {rows.map((r) => {
              const queued = props.queued.has(r.id);
              return (
                <li key={r.id}>
                  <label>
                    <input
                      type="checkbox"
                      disabled={queued}
                      checked={queued || picked.has(r.id)}
                      onChange={(e) =>
                        setPicked((p) => {
                          const next = new Set(p);
                          if (e.target.checked) next.add(r.id);
                          else next.delete(r.id);
                          return next;
                        })
                      }
                    />
                    <span className="mono import-method">{r.method}</span>
                    <span className="mono grow access-url">
                      {hostPort(r.host, r.port, r.scheme)}
                      {visibleText(r.path)}
                    </span>
                    <span className="mono muted">{r.status ?? "—"}</span>
                  </label>
                </li>
              );
            })}
          </ul>
          <div className="inline-confirm">
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={picked.size === 0}
              onClick={() => {
                props.onAdd(rows.filter((r) => picked.has(r.id)).map(accessItem));
                setPicked(new Set());
              }}
            >
              Add {picked.size} to the test
            </button>
          </div>
        </>
      )}
    </section>
  );
}

function ResultCell(props: { cell: AccessCell; selected: boolean; onSelect: () => void }) {
  const { cell } = props;
  const check = needsCheck(cell.verdict);
  return (
    <td className={`access-cell access-${cell.verdict}`}>
      <button
        type="button"
        className="access-cell-btn"
        aria-pressed={props.selected}
        title={visibleText(cell.detail)}
        onClick={props.onSelect}
      >
        <span className="access-verdict">
          {VERDICT_WORDS[cell.verdict]}
          {check ? ": check it" : ""}
        </span>
        <span className="mono muted">
          {cell.status ?? "—"} · {sizeText(cell.body_size)}
        </span>
      </button>
    </td>
  );
}

type Shown = { row: number; role: number; text: string | null; error: string | null };

/**
 * Access testing: replays requests from history as each role, such as another
 * user or nobody, and compares every reply with the original.
 */
export function AccessView(props: {
  projectId: ProjectId;
  queue: AccessItem[];
  onQueueChange: (queue: AccessItem[]) => void;
}) {
  const { projectId, queue, onQueueChange } = props;
  const [roles, setRoles] = useState<AccessRoleView[] | null>(null);
  const [rolesError, setRolesError] = useState<string | null>(null);
  const [chosen, setChosen] = useState<Set<number>>(new Set());
  const [draft, setDraft] = useState<AccessRoleView | null>(null);
  const [saving, setSaving] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);
  const [picking, setPicking] = useState(false);
  const [queueNote, setQueueNote] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [report, setReport] = useState<{ report: AccessReport; roles: AccessRoleView[] } | null>(null);
  const [shown, setShown] = useState<Shown | null>(null);
  const mounted = useRef(true);
  const shownSeq = useRef(0);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    accessRoles(projectId).then(
      (list) => {
        if (!mounted.current) return;
        setRoles(list);
        // Start with every role ticked, up to what one run takes.
        setChosen(new Set(list.slice(0, MAX_RUN_ROLES).map((r) => r.id)));
      },
      (e: unknown) => {
        if (mounted.current) setRolesError(formatError(e));
      },
    );
  }, [projectId]);

  const saveDraft = useCallback(async () => {
    if (draft === null) return;
    const problem = roleProblem(draft);
    if (problem !== null) {
      setEditError(problem);
      return;
    }
    setSaving(true);
    setEditError(null);
    const role: AccessRoleView = {
      id: draft.id,
      name: draft.name.trim(),
      headers: draft.headers.map((h) => ({ name: h.name.trim(), value: h.value })),
    };
    try {
      const list = await accessRoleSave(projectId, role);
      if (!mounted.current) return;
      const before = new Set((roles ?? []).map((r) => r.id));
      setRoles(list);
      setChosen((c) => {
        const next = new Set([...c].filter((id) => list.some((r) => r.id === id)));
        for (const r of list) {
          if (!before.has(r.id) && next.size < MAX_RUN_ROLES) next.add(r.id);
        }
        return next;
      });
      setDraft(null);
    } catch (e) {
      if (mounted.current) setEditError(formatError(e));
    } finally {
      if (mounted.current) setSaving(false);
    }
  }, [draft, projectId, roles]);

  const deleteDraft = useCallback(async () => {
    if (draft === null || draft.id === 0) return;
    setSaving(true);
    setEditError(null);
    try {
      const list = await accessRoleDelete(projectId, draft.id);
      if (!mounted.current) return;
      setRoles(list);
      setChosen((c) => new Set([...c].filter((id) => list.some((r) => r.id === id))));
      setDraft(null);
    } catch (e) {
      if (mounted.current) setEditError(formatError(e));
    } finally {
      if (mounted.current) setSaving(false);
    }
  }, [draft, projectId]);

  const addRows = useCallback(
    (rows: AccessItem[]) => {
      const { queue: next, dropped } = addToQueue(queue, rows);
      onQueueChange(next);
      setQueueNote(
        dropped > 0
          ? `One test takes at most ${MAX_ACCESS_REQUESTS} requests, so ${dropped} ${dropped === 1 ? "was" : "were"} not added.`
          : null,
      );
    },
    [queue, onQueueChange],
  );

  const run = useCallback(async () => {
    const runRoles = (roles ?? []).filter((r) => chosen.has(r.id));
    setRunning(true);
    setRunError(null);
    setShown(null);
    try {
      const result = await accessRun(
        projectId,
        queue.map((q) => q.id),
        runRoles.map((r) => r.id),
      );
      if (mounted.current) setReport({ report: result, roles: runRoles });
    } catch (e) {
      if (mounted.current) setRunError(formatError(e));
    } finally {
      if (mounted.current) setRunning(false);
    }
  }, [roles, chosen, projectId, queue]);

  const showCell = useCallback(
    (row: number, cell: AccessCell) => {
      if (shown !== null && shown.row === row && shown.role === cell.role_id) {
        setShown(null);
        return;
      }
      if (cell.exchange_id === null) {
        setShown({ row, role: cell.role_id, text: null, error: null });
        return;
      }
      const seq = ++shownSeq.current;
      setShown({ row, role: cell.role_id, text: null, error: null });
      historyExchange(projectId, cell.exchange_id).then(
        (view) => {
          if (!mounted.current || seq !== shownSeq.current) return;
          const text =
            view.response === null ? (view.row.error ?? "No response was received.") : messageText(view.response);
          setShown({ row, role: cell.role_id, text, error: null });
        },
        (e: unknown) => {
          if (!mounted.current || seq !== shownSeq.current) return;
          setShown({ row, role: cell.role_id, text: null, error: formatError(e) });
        },
      );
    },
    [projectId, shown],
  );

  const chosenCount = (roles ?? []).filter((r) => chosen.has(r.id)).length;
  const runProblem =
    queue.length === 0
      ? "Add requests from history first."
      : chosenCount === 0
        ? "Tick at least one role."
        : chosenCount > MAX_RUN_ROLES
          ? `One test takes at most ${MAX_RUN_ROLES} roles.`
          : null;
  const queued = new Set(queue.map((q) => q.id));
  const shownRow = shown === null ? null : report?.report.rows.find((r) => r.exchange_id === shown.row);
  const shownCell = shownRow?.cells.find((c) => c.role_id === shown?.role) ?? null;
  const shownRole = report?.roles.find((r) => r.id === shown?.role) ?? null;
  const flagged = report?.report.rows.reduce((n, r) => n + r.cells.filter((c) => needsCheck(c.verdict)).length, 0) ?? 0;

  return (
    <div
      className="view-container view-container-wide workbench access-view"
      onKeyDown={(e) => {
        // Inside a role or request form, Enter belongs to that form.
        if ((e.target as HTMLElement).closest("form") !== null) return;
        primaryActionKey(() => void run(), !running && runProblem === null)(e);
      }}
    >
      <header className="view-header">
        <div>
          <h1>Access</h1>
          <p className="view-sub">
            Replay requests as other users, or as nobody, and see which ones the server lets through.
          </p>
        </div>
      </header>

      <section className="access-section" aria-labelledby="access-roles-title">
        <div className="env-panel-head">
          <h2 id="access-roles-title">Roles</h2>
          <span className="grow" />
          <button
            type="button"
            className="btn btn-sm"
            disabled={roles === null || roles.length >= MAX_ROLES}
            onClick={() => {
              setEditError(null);
              setDraft({ id: 0, name: "", headers: [{ name: "Cookie", value: "" }] });
            }}
          >
            New role
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={roles === null || roles.length >= MAX_ROLES || roles.some((r) => r.name === UNAUTHENTICATED.name)}
            onClick={() => {
              setEditError(null);
              setDraft(UNAUTHENTICATED);
            }}
          >
            Add unauthenticated
          </button>
        </div>
        {rolesError !== null && (
          <p className="notice notice-error" role="alert">
            {rolesError}
          </p>
        )}
        {roles !== null && roles.length === 0 && draft === null && (
          <p className="muted">
            A role is the headers that make a request someone else's: their session cookie or token. Add one for each
            user you can sign in as, and one for nobody.
          </p>
        )}
        {roles !== null && roles.length > 0 && (
          <ul className="access-roles" aria-label="Roles">
            {roles.map((r) => (
              <li key={r.id}>
                <label className="grow">
                  <input
                    type="checkbox"
                    checked={chosen.has(r.id)}
                    onChange={(e) =>
                      setChosen((c) => {
                        const next = new Set(c);
                        if (e.target.checked) next.add(r.id);
                        else next.delete(r.id);
                        return next;
                      })
                    }
                  />
                  <span>{visibleName(r.name)}</span>
                  <span className="muted mono">
                    {r.headers.length === 0
                      ? "sends the original headers"
                      : r.headers.map((h) => (h.value === "" ? `no ${visibleText(h.name)}` : visibleText(h.name))).join(", ")}
                  </span>
                </label>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setEditError(null);
                    setDraft({ ...r, headers: r.headers.map((h) => ({ ...h })) });
                  }}
                >
                  Edit
                </button>
              </li>
            ))}
          </ul>
        )}
        {draft !== null && (
          <RoleEditor
            draft={draft}
            busy={saving}
            onChange={setDraft}
            onSave={() => void saveDraft()}
            onDelete={() => void deleteDraft()}
            onCancel={() => {
              setDraft(null);
              setEditError(null);
            }}
          />
        )}
        {editError !== null && (
          <p className="notice notice-error" role="alert">
            {editError}
          </p>
        )}
      </section>

      <section className="access-section" aria-labelledby="access-requests-title">
        <div className="env-panel-head">
          <h2 id="access-requests-title">
            Requests{" "}
            <span className="muted">
              {queue.length} of {MAX_ACCESS_REQUESTS}
            </span>
          </h2>
          <span className="grow" />
          <button type="button" className="btn btn-sm" onClick={() => setPicking((p) => !p)}>
            Add from history
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={queue.length === 0}
            onClick={() => {
              onQueueChange([]);
              setQueueNote(null);
            }}
          >
            Clear
          </button>
        </div>
        {picking && (
          <HistoryPicker projectId={projectId} queued={queued} onAdd={addRows} onClose={() => setPicking(false)} />
        )}
        {queueNote !== null && <p className="notice notice-caution">{queueNote}</p>}
        {queue.length === 0 ? (
          <EmptyState icon="history" title="No requests yet">
            Use Send to Access on a request in Proxy history, or Add from history here. Pick requests made as a
            signed-in user.
          </EmptyState>
        ) : (
          <ul className="import-list" aria-label="Requests to test">
            {queue.map((q) => (
              <li key={q.id} className="access-queued">
                <span className="mono import-method">{q.method}</span>
                <span className="mono grow access-url">
                  {hostPort(q.host, q.port, q.scheme)}
                  {visibleText(q.path)}
                </span>
                <span className="mono muted">#{q.id}</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  aria-label={`Remove ${q.method} ${visibleText(q.host)}${visibleText(q.path)}`}
                  onClick={() => onQueueChange(queue.filter((x) => x.id !== q.id))}
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <div className="inline-confirm">
        <button
          type="button"
          className="btn btn-primary"
          disabled={running || runProblem !== null}
          onClick={() => void run()}
        >
          {running ? "Testing…" : "Run access test"}
        </button>
        <span className="muted">
          {runProblem ??
            `Sends ${queue.length * chosenCount} ${queue.length * chosenCount === 1 ? "request" : "requests"} through the scope gate, one at a time.`}
        </span>
      </div>
      {runError !== null && (
        <p className="notice notice-error" role="alert">
          {runError}
        </p>
      )}

      {report !== null && (
        <section className="access-section" aria-labelledby="access-results-title">
          <h2 id="access-results-title">Results</h2>
          <p role="status" className={flagged > 0 ? "notice notice-caution" : "muted"}>
            {flagged > 0
              ? `${flagged} ${flagged === 1 ? "reply looks" : "replies look"} like the original. Open ${flagged === 1 ? "it" : "each"} and check whether the role should see that data.`
              : "No role got the same reply as the original."}
          </p>
          <div className="table-wrap">
            <table className="data-table access-results">
              <thead>
                <tr>
                  <th scope="col">Request</th>
                  <th scope="col">Original</th>
                  {report.roles.map((r) => (
                    <th key={r.id} scope="col">
                      {visibleName(r.name)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {report.report.rows.map((row) => (
                  <tr key={row.exchange_id}>
                    <th scope="row" className="mono access-url">
                      {row.method} {visibleText(row.host)}
                      {visibleText(row.path)}
                    </th>
                    <td className="mono">
                      {row.status ?? "—"} · {sizeText(row.body_size)}
                    </td>
                    {row.problem !== null ? (
                      <td colSpan={report.roles.length} className="access-problem">
                        {visibleText(row.problem)}
                      </td>
                    ) : (
                      row.cells.map((cell) => (
                        <ResultCell
                          key={cell.role_id}
                          cell={cell}
                          selected={shown?.row === row.exchange_id && shown.role === cell.role_id}
                          onSelect={() => showCell(row.exchange_id, cell)}
                        />
                      ))
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {shown !== null && shownRow != null && shownCell !== null && (
            <div className="access-detail" aria-label="Replay detail">
              <p>
                <strong>{visibleName(shownRole?.name ?? "Role")}</strong> on{" "}
                <span className="mono">
                  {shownRow.method} {visibleText(shownRow.host)}
                  {visibleText(shownRow.path)}
                </span>
                : {visibleText(shownCell.detail)}
                {shownCell.exchange_id !== null && (
                  <span className="muted"> Saved in history as #{shownCell.exchange_id}.</span>
                )}
              </p>
              {shown.error !== null && (
                <p className="notice notice-error" role="alert">
                  {shown.error}
                </p>
              )}
              {shown.text !== null && <HttpView raw={shown.text} label="Replayed response" />}
              {shown.text === null && shown.error === null && shownCell.exchange_id !== null && (
                <p className="muted">Loading the response…</p>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
