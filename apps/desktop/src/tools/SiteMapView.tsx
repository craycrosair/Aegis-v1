// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { formatError } from "../App";
import { historyExchange, repeaterFromExchange, siteMap } from "../api";
import type { ExchangeView } from "../bindings/ExchangeView";
import type { HistoryRow } from "../bindings/HistoryRow";
import type { ProjectId } from "../bindings/ProjectId";
import type { RepeaterTabView } from "../bindings/RepeaterTabView";
import type { SiteMap } from "../bindings/SiteMap";
import type { SiteMapEntry } from "../bindings/SiteMapEntry";
import { DataTable, type Column } from "../ui/DataTable";
import { EmptyState, SplitPane } from "../ui/primitives";
import { ExchangeDetail, type ComparerItem } from "./HistoryView";
import { visibleText } from "./text";
import "./workbench.css";
import { SIDE_BY_SIDE } from "../ui/layout";
import type { ScanHost } from "./ScannerView";

/** Rows the endpoint table shows for one branch; the filter narrows the rest. */
export const MAX_TABLE_ROWS = 500;

export interface SiteNode {
  key: string;
  label: string;
  children: SiteNode[];
  /** Endpoints at exactly this node. */
  entries: SiteMapEntry[];
  /** Requests in history at or under this node. */
  total: number;
  inScope: boolean;
}

export function origin(e: Pick<SiteMapEntry, "scheme" | "host" | "port">): string {
  const host = e.host.includes(":") && !e.host.startsWith("[") ? `[${e.host}]` : e.host;
  const usual = (e.scheme === "https" && e.port === 443) || (e.scheme === "http" && e.port === 80);
  return `${e.scheme}://${host}${usual ? "" : `:${e.port}`}`;
}

interface Building {
  node: SiteNode;
  byName: Map<string, Building>;
}

function child(parent: Building, key: string, label: string): Building {
  let found = parent.byName.get(label);
  if (found === undefined) {
    found = { node: { key, label, children: [], entries: [], total: 0, inScope: false }, byName: new Map() };
    parent.byName.set(label, found);
    parent.node.children.push(found.node);
  }
  return found;
}

/**
 * Turns the flat site map into one tree per origin. A path such as /a/b/c
 * becomes folders "a/" and "b/" and the endpoint "c"; a request for /a/ sits on
 * the folder "a/" itself.
 */
export function buildTree(entries: SiteMapEntry[]): SiteNode[] {
  const root: Building = {
    node: { key: "", label: "", children: [], entries: [], total: 0, inScope: false },
    byName: new Map(),
  };
  for (const e of entries) {
    const o = origin(e);
    const trail: Building[] = [child(root, o, o)];
    let at = trail[0] as Building;
    if (e.path.startsWith("/")) {
      const parts = e.path.slice(1).split("/");
      let key = o;
      parts.forEach((part, i) => {
        const last = i === parts.length - 1;
        if (last && part === "") return;
        const label = last ? part : `${part}/`;
        key = `${key}/${part}`;
        at = child(at, last ? key : `${key}/`, label);
        trail.push(at);
      });
    } else {
      at = child(at, `${o} ${e.path}`, e.path);
      trail.push(at);
    }
    at.node.entries.push(e);
    for (const b of trail) {
      b.node.total += e.count;
      b.node.inScope ||= e.in_scope;
    }
  }
  const sort = (nodes: SiteNode[]) => {
    // Folders first, then endpoints, each by name.
    nodes.sort((a, b) => {
      const fa = a.children.length > 0 ? 0 : 1;
      const fb = b.children.length > 0 ? 0 : 1;
      return fa - fb || a.label.localeCompare(b.label);
    });
    for (const n of nodes) sort(n.children);
  };
  // Origins keep the engine's order (host, port, scheme); what is under each is sorted.
  for (const o of root.node.children) sort(o.children);
  return root.node.children;
}

/**
 * The endpoint a host scan's crawl starts from: the root when the root is in
 * scope, otherwise the in-scope endpoint nearest the root that the site map
 * knows, GET first, so a scope that admits only a folder still has a start.
 * The crawl takes its scheme, host and port from this entry. None when
 * nothing under the host is in scope.
 */
export function crawlStart(entries: SiteMapEntry[]): SiteMapEntry | null {
  const inScope = entries.filter((e) => e.in_scope && e.path.startsWith("/"));
  const nearest = (list: SiteMapEntry[]) =>
    [...list].sort(
      (a, b) =>
        (a.path === "/" ? 0 : 1) - (b.path === "/" ? 0 : 1) ||
        a.path.split("/").length - b.path.split("/").length ||
        a.path.length - b.path.length ||
        a.path.localeCompare(b.path),
    )[0] ?? null;
  return nearest(inScope.filter((e) => e.method.toUpperCase() === "GET")) ?? nearest(inScope);
}

/** Every endpoint at or under a node. */
export function endpointsUnder(node: SiteNode): SiteMapEntry[] {
  const out: SiteMapEntry[] = [];
  const walk = (n: SiteNode) => {
    for (const e of n.entries) out.push(e);
    for (const c of n.children) walk(c);
  };
  walk(node);
  return out;
}

export function matchesFilter(e: SiteMapEntry, filter: string, scopeOnly: boolean): boolean {
  if (scopeOnly && !e.in_scope) return false;
  const f = filter.trim().toLowerCase();
  if (f === "") return true;
  return `${origin(e)}${e.path}`.toLowerCase().includes(f) || e.method.toLowerCase() === f;
}

/** Keys of the nodes shown, in reading order: what the arrow keys walk. */
export function shownKeys(nodes: SiteNode[], open: ReadonlySet<string>): string[] {
  const out: string[] = [];
  const walk = (list: SiteNode[]) => {
    for (const n of list) {
      out.push(n.key);
      if (open.has(n.key)) walk(n.children);
    }
  };
  walk(nodes);
  return out;
}

function TreeBranch(props: {
  node: SiteNode;
  depth: number;
  open: ReadonlySet<string>;
  selected: string | null;
  /** The one node Tab reaches; the arrow keys move it. */
  stop: string | null;
  onToggle: (key: string) => void;
  onSelect: (node: SiteNode) => void;
  onFocusNode: (key: string) => void;
}) {
  const { node } = props;
  const expanded = props.open.has(node.key);
  const hasChildren = node.children.length > 0;
  const requests = `${node.total} ${node.total === 1 ? "request" : "requests"}`;
  return (
    <li
      role="treeitem"
      data-key={node.key}
      aria-label={`${visibleText(node.label)}, ${requests}`}
      aria-level={props.depth + 1}
      aria-expanded={hasChildren ? expanded : undefined}
      aria-selected={props.selected === node.key}
      tabIndex={props.stop === node.key ? 0 : -1}
      onFocus={(e) => {
        if (e.target === e.currentTarget) props.onFocusNode(node.key);
      }}
      onClick={(e) => {
        // Clicks inside a child branch belong to that branch.
        const target = e.target as Element;
        if (target.closest('[role="treeitem"]') !== e.currentTarget) return;
        if (hasChildren && target.closest(".sitemap-toggle") !== null) props.onToggle(node.key);
        else props.onSelect(node);
      }}
    >
      <div className={`sitemap-row${props.selected === node.key ? " selected" : ""}${node.inScope ? "" : " out-of-scope"}`}>
        <span className="sitemap-toggle" aria-hidden="true">
          {hasChildren ? (expanded ? "▾" : "▸") : ""}
        </span>
        <span className="sitemap-label mono">{visibleText(node.label)}</span>
        <span className="muted mono sitemap-count" aria-hidden="true">
          {node.total}
        </span>
      </div>
      {hasChildren && expanded && (
        <ul className="sitemap-tree" role="group">
          {node.children.map((c) => (
            <TreeBranch key={c.key} {...props} node={c} depth={props.depth + 1} />
          ))}
        </ul>
      )}
    </li>
  );
}

/** Target's site map: what the proxy and the tools have seen, as a tree. */
export function SiteMapView(props: {
  projectId: ProjectId;
  onSendToRepeater: (tab: RepeaterTabView) => void;
  onSendToComparer?: (item: ComparerItem) => void;
  onSendToAccess?: (row: HistoryRow) => void;
  onSendToIntruder?: (row: HistoryRow) => void;
  onSendToScanner?: (row: HistoryRow) => void;
  /** Crawls an in-scope host and audits what the crawl finds, in the Scanner. */
  onScanHost?: (host: ScanHost) => void;
}) {
  const { projectId } = props;
  const [map, setMap] = useState<SiteMap | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("");
  const [scopeOnly, setScopeOnly] = useState(false);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<string | null>(null);
  const [focusKey, setFocusKey] = useState<string | null>(null);
  const [detail, setDetail] = useState<ExchangeView | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const mounted = useRef(true);
  const detailSeq = useRef(0);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const load = useCallback(() => {
    setLoading(true);
    siteMap(projectId).then(
      (m) => {
        if (!mounted.current) return;
        setMap(m);
        setLoadError(null);
        setLoading(false);
      },
      (e: unknown) => {
        if (!mounted.current) return;
        setLoadError(formatError(e));
        setLoading(false);
      },
    );
  }, [projectId]);

  useEffect(() => {
    siteMap(projectId).then(
      (m) => {
        if (!mounted.current) return;
        setMap(m);
        setLoading(false);
      },
      (e: unknown) => {
        if (!mounted.current) return;
        setLoadError(formatError(e));
        setLoading(false);
      },
    );
  }, [projectId]);

  const visible = useMemo(
    () => (map === null ? [] : map.entries.filter((e) => matchesFilter(e, filter, scopeOnly))),
    [map, filter, scopeOnly],
  );
  const tree = useMemo(() => buildTree(visible), [visible]);
  const filtering = filter.trim() !== "" || scopeOnly;

  const findNode = (nodes: SiteNode[], key: string): SiteNode | null => {
    for (const n of nodes) {
      if (n.key === key) return n;
      const found = findNode(n.children, key);
      if (found !== null) return found;
    }
    return null;
  };
  const selectedNode = selected === null ? null : findNode(tree, selected);
  const rows = selectedNode === null ? visible : endpointsUnder(selectedNode);

  const showExchange = (entry: SiteMapEntry) => {
    const seq = ++detailSeq.current;
    setDetailError(null);
    historyExchange(projectId, entry.latest_id).then(
      (view) => {
        if (mounted.current && seq === detailSeq.current) setDetail(view);
      },
      (e: unknown) => {
        if (mounted.current && seq === detailSeq.current) setDetailError(formatError(e));
      },
    );
  };

  const sendToRepeater = async () => {
    if (detail === null) return;
    setSending(true);
    try {
      const tab = await repeaterFromExchange(projectId, detail.row.id);
      if (mounted.current) props.onSendToRepeater(tab);
    } catch (e) {
      if (mounted.current) setDetailError(formatError(e));
    } finally {
      if (mounted.current) setSending(false);
    }
  };

  const toggle = (key: string) =>
    setOpen((o) => {
      const next = new Set(o);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const expandAll = () => {
    const keys = new Set<string>();
    const walk = (nodes: SiteNode[]) => {
      for (const n of nodes) {
        if (n.children.length > 0) keys.add(n.key);
        walk(n.children);
      }
    };
    walk(tree);
    setOpen(keys);
  };

  if (map === null) {
    return (
      <div className="ws-intro">
        {loadError !== null ? (
          <p className="notice notice-error" role="alert">
            {loadError}
          </p>
        ) : (
          <p className="muted">Loading the site map…</p>
        )}
      </div>
    );
  }

  if (map.entries.length === 0) {
    return (
      <EmptyState
        icon="target"
        aelo="curious"
        title="Nothing seen yet"
        actions={
          <button type="button" className="btn" onClick={load}>
            Refresh
          </button>
        }
      >
        The site map fills in as traffic goes through the proxy, Repeater and the other tools. Start the proxy and
        browse the target, then refresh.
      </EmptyState>
    );
  }

  const openShown: ReadonlySet<string> = filtering ? new Set([...open, ...collectKeys(tree)]) : open;
  const keys = shownKeys(tree, openShown);
  const stop =
    focusKey !== null && keys.includes(focusKey)
      ? focusKey
      : selected !== null && keys.includes(selected)
        ? selected
        : (keys[0] ?? null);
  const selectNode = (node: SiteNode) => {
    setSelected(node.key === selected ? null : node.key);
    setDetail(null);
  };

  const branch = (
    <div className="panel sitemap-panel">
      <div className="sitemap-tools">
        <input
          className="text-input"
          aria-label="Filter the site map by host, path or method"
          placeholder="Filter by host, path or method"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <label className="sitemap-check">
          <input type="checkbox" checked={scopeOnly} onChange={(e) => setScopeOnly(e.target.checked)} />
          In scope only
        </label>
        <button type="button" className="btn btn-sm" onClick={expandAll}>
          Expand all
        </button>
        <button type="button" className="btn btn-sm" onClick={() => setOpen(new Set())}>
          Collapse all
        </button>
        <button type="button" className="btn btn-sm" disabled={loading} onClick={load}>
          Refresh
        </button>
      </div>
      {loadError !== null && (
        <p className="notice notice-error" role="alert">
          {loadError}
        </p>
      )}
      {map.truncated && (
        <p className="notice notice-caution">
          History holds more endpoints than the site map lists. Filter History to see the rest.
        </p>
      )}
      {tree.length === 0 ? (
        <p className="muted">{filtering ? "Nothing matches the filter." : "Nothing to show."}</p>
      ) : (
        <ul
          className="sitemap-tree sitemap-root"
          role="tree"
          aria-label="Site map"
          onKeyDown={(e) => {
            const at = stop === null ? -1 : keys.indexOf(stop);
            const node = stop === null ? null : findNode(tree, stop);
            if (node === null) return;
            const focusOn = (key: string | undefined) => {
              if (key === undefined) return;
              e.currentTarget.querySelector<HTMLElement>(`[data-key="${CSS.escape(key)}"]`)?.focus();
            };
            const branches = node.children.length > 0;
            switch (e.key) {
              case "ArrowDown":
                focusOn(keys[at + 1]);
                break;
              case "ArrowUp":
                focusOn(keys[at - 1]);
                break;
              case "Home":
                focusOn(keys[0]);
                break;
              case "End":
                focusOn(keys[keys.length - 1]);
                break;
              case "ArrowRight":
                if (branches && !openShown.has(node.key)) toggle(node.key);
                else if (branches) focusOn(node.children[0]?.key);
                break;
              case "ArrowLeft":
                if (branches && openShown.has(node.key) && !filtering) toggle(node.key);
                else focusOn(parentKey(tree, node.key) ?? undefined);
                break;
              case "Enter":
              case " ":
                selectNode(node);
                break;
              default:
                return;
            }
            e.preventDefault();
          }}
        >
          {tree.map((n) => (
            <TreeBranch
              key={n.key}
              node={n}
              depth={0}
              open={openShown}
              selected={selected}
              stop={stop}
              onToggle={toggle}
              onSelect={selectNode}
              onFocusNode={setFocusKey}
            />
          ))}
        </ul>
      )}
    </div>
  );

  // A host at the top of the tree, in scope, can be crawled and scanned.
  const hostEntries =
    selectedNode !== null && selectedNode.inScope && tree.some((n) => n.key === selectedNode.key)
      ? endpointsUnder(selectedNode)
      : [];
  // Scheme, host and port come from the start entry itself. A tree node at
  // the top is one origin (scheme, host and port), so the same host seen on
  // http and https is two nodes, each with its own button.
  const hostStart = crawlStart(hostEntries);
  const scanHost =
    props.onScanHost !== undefined && hostStart !== null
      ? { scheme: hostStart.scheme, host: hostStart.host, port: hostStart.port, start: hostStart.path }
      : null;

  const shown = rows.slice(0, MAX_TABLE_ROWS);
  const activeEndpoint = detail === null ? undefined : shown.find((e) => e.latest_id === detail.row.id);
  const table = (
    <div className="panel">
      <div className="panel-head">
        {selectedNode === null ? "All endpoints" : visibleText(selectedNode.label)} · {rows.length}{" "}
        {rows.length === 1 ? "endpoint" : "endpoints"}
        {rows.length > MAX_TABLE_ROWS ? `, first ${MAX_TABLE_ROWS} shown` : ""}
        {scanHost !== null && (
          <button
            type="button"
            className="btn btn-sm sitemap-scan-host"
            onClick={() => props.onScanHost?.(scanHost)}
          >
            Scan this host
          </button>
        )}
      </div>
      <DataTable
        label={selectedNode === null ? "All endpoints" : `Endpoints under ${visibleText(selectedNode.label)}`}
        columns={ENDPOINT_COLUMNS}
        rows={shown}
        rowId={endpointKey}
        selectedId={activeEndpoint === undefined ? null : endpointKey(activeEndpoint)}
        onSelect={(id) => {
          const entry = shown.find((e) => endpointKey(e) === id);
          if (entry !== undefined) showExchange(entry);
        }}
      />
    </div>
  );

  const message =
    detail !== null ? (
      <ExchangeDetail
        key={detail.row.id}
        projectId={projectId}
        view={detail}
        sending={sending}
        onAnnotated={(row) => setDetail((d) => (d === null ? d : { ...d, row }))}
        onSendToRepeater={() => void sendToRepeater()}
        onSendToComparer={props.onSendToComparer}
        onSendToAccess={props.onSendToAccess}
        onSendToIntruder={props.onSendToIntruder}
        onSendToScanner={props.onSendToScanner}
      />
    ) : (
      <div className="panel">
        <p className="muted sitemap-hint">Pick an endpoint to see its latest request and response.</p>
        {detailError !== null && (
          <p className="notice notice-error" role="alert">
            {detailError}
          </p>
        )}
      </div>
    );

  return (
    <SplitPane
      direction="row"
      id="sitemap.tree"
      initial={30}
      min={12}
      max={60}
      label="Resize the site map tree"
      a={branch}
      b={
        <SplitPane
          direction="auto"
          rowFrom={SIDE_BY_SIDE.masterDetail}
          id="sitemap.detail"
          initial={45}
          label="Resize the endpoint table"
          a={table}
          b={message}
        />
      }
    />
  );
}

function endpointKey(e: SiteMapEntry): string {
  return `${origin(e)} ${e.method} ${e.path}`;
}

/** One tab stop; the arrow keys move the selection and show that endpoint's latest exchange. */
const ENDPOINT_COLUMNS: Column<SiteMapEntry>[] = [
  { key: "method", header: "Method", width: "84px", mono: true, render: (e) => e.method },
  {
    key: "url",
    header: "URL",
    clip: true,
    mono: true,
    render: (e) => `${origin(e)}${visibleText(e.path)}${e.with_query > 0 ? " ?…" : ""}`,
  },
  { key: "count", header: "Requests", width: "84px", numeric: true, mono: true, render: (e) => e.count },
  { key: "status", header: "Last status", width: "96px", mono: true, render: (e) => e.latest_status ?? "—" },
  {
    key: "type",
    header: "Type",
    width: "160px",
    clip: true,
    mono: true,
    render: (e) => <span className="muted">{visibleText(e.latest_mime ?? "")}</span>,
  },
];

function parentKey(nodes: SiteNode[], key: string, parent: string | null = null): string | null {
  for (const n of nodes) {
    if (n.key === key) return parent;
    const found = parentKey(n.children, key, n.key);
    if (found !== null) return found;
  }
  return null;
}

function collectKeys(nodes: SiteNode[]): string[] {
  const keys: string[] = [];
  const walk = (ns: SiteNode[]) => {
    for (const n of ns) {
      if (n.children.length > 0) keys.push(n.key);
      walk(n.children);
    }
  };
  walk(nodes);
  return keys;
}
