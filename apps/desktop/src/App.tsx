// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import {
  agentBridgeStatus,
  appInfo,
  historyExchange,
  historyQuery,
  organizerAdd,
  projectCreate,
  projectImportArchive,
  projectDelete,
  projectLastOpened,
  projectList,
  projectOpen,
  projectRename,
  projectSummary,
  projectSetArchived,
  projectSetSettings,
  proxyStart,
  proxyStatus,
  proxyStop,
  appQuit,
  scopeAddRule,
  scopeRemoveRule,
  DEFAULT_PROXY_PORT,
} from "./api";
import type { AegisError } from "./bindings/AegisError";
import type { HistoryQuery } from "./bindings/HistoryQuery";
import type { AppInfo } from "./bindings/AppInfo";
import type { ChatView } from "./bindings/ChatView";
import type { BridgeStatus } from "./bindings/BridgeStatus";
import type { Project } from "./bindings/Project";
import type { ProjectDetail } from "./bindings/ProjectDetail";
import type { ProjectId } from "./bindings/ProjectId";
import type { ProjectSettings } from "./bindings/ProjectSettings";
import type { ProxyStatus } from "./bindings/ProxyStatus";
import type { RepeaterTabView } from "./bindings/RepeaterTabView";
import type { ScopeRuleInput } from "./bindings/ScopeRuleInput";
import { CommandPalette, type PaletteItem } from "./ui/CommandPalette";
import { Icon, type IconName } from "./ui/Icon";
import { Tabs } from "./ui/primitives";
import { AeloResize } from "./ui/AeloResize";
import { ScopeGateNotice, type ScopeGateKind } from "./ui/ScopeGateNotice";
import { CertificateNotice } from "./ui/CertificateNotice";
import { BrowserLauncher } from "./ui/BrowserLauncher";
import { ruleUrl } from "./ui/target";
import {
  getPreferences,
  projectNav,
  rememberProjectNav,
  resetLayout,
  setPreference,
  stepTextSize,
  usePreferences,
} from "./ui/preferences";
import { matchShortcut, ShortcutSheet, shortcutKeys } from "./ui/shortcuts";
import { markWhatsNewSeen, shouldShowWhatsNew, WhatsNewSheet } from "./ui/WhatsNew";
import { notify, ToastRegion } from "./ui/toast";
import {
  AccessView,
  accessItem,
  addToQueue,
  type AccessItem,
} from "./tools/AccessView";
import { IntruderView, type IntruderSeed } from "./tools/IntruderView";
import { ScannerView, type ScanHost, type ScannerSeed } from "./tools/ScannerView";
import { CrawlView } from "./tools/CrawlView";
import { OrganizerView } from "./tools/OrganizerView";
import { SequencerView, type SequencerSeed } from "./tools/SequencerView";
import {
  ComparerView,
  EMPTY_COMPARER,
  takeIntoComparer,
  type ComparerItems,
} from "./tools/ComparerView";
import { DecoderView } from "./tools/DecoderView";
import { HistoryView, messageText, notAsText, type ComparerItem, type HistorySearch } from "./tools/HistoryView";
import { HISTORY_SOURCES } from "./tools/historySources";
import type { HistoryRow } from "./bindings/HistoryRow";
import { CollaboratorView } from "./tools/CollaboratorView";
import { pollerStatus, useCollaboratorPoller } from "./tools/collaboratorPoller";
import { InterceptView } from "./tools/InterceptView";
import { ProxyView } from "./tools/ProxyView";
import { RepeaterView } from "./tools/RepeaterView";
import { SessionView } from "./tools/SessionView";
import { AeloFocusProvider } from "./aelo/context";
import { KeptProvider } from "./tools/kept";
import { flushPendingSaves } from "./tools/pendingSaves";
import { AeloMascot } from "./aelo/AeloMascot";
import { AeloPanel } from "./aelo/AeloPanel";
import { AeloChatProvider, useWatchedChat } from "./aelo/useAeloChat";
import { AgentsView } from "./views/AgentsView";
import { OverviewView } from "./views/OverviewView";
import { SetupView } from "./views/SetupView";
import { ProjectsView } from "./views/ProjectsView";
import { ScopeView } from "./views/ScopeView";
import { MatchReplaceView } from "./tools/MatchReplaceView";
import { SiteMapView } from "./tools/SiteMapView";
import { SettingsView } from "./views/SettingsView";
import { TOOL_TABS, arrangeTools, type ToolView } from "./toolbar";
import { layoutFor, useViewport, useWorkWidth } from "./ui/layout";
import { StartView } from "./views/StartView";
import { visibleText, visibleName } from "./tools/text";

export type ViewId = ToolView | "setup";

type ProxyTab = "intercept" | "history" | "match" | "settings";
type TargetTab = "sitemap" | "scope";



/** The port the proxy starts on by itself; Proxy settings can use another. */

/** Tools that send requests of their own, all through the scope gate. */
const SENDING_VIEWS: ReadonlySet<ViewId> = new Set<ViewId>([
  "repeater",
  "intruder",
  "access",
  "session",
  "sequencer",
  "scanner",
  "crawl",
]);

const VIEW_IDS: ReadonlySet<string> = new Set(TOOL_TABS.map((t) => t.view));

const TARGET_TABS: Array<{ id: TargetTab; label: string }> = [
  { id: "sitemap", label: "Site map" },
  { id: "scope", label: "Scope" },
];

const PROXY_TABS: Array<{ id: ProxyTab; label: string }> = [
  { id: "intercept", label: "Intercept" },
  { id: "history", label: "HTTP history" },
  { id: "match", label: "Match and replace" },
  { id: "settings", label: "Proxy settings" },
];

export type LoadState<T> =
  | { status: "loading" }
  | { status: "ready"; data: T }
  | { status: "error"; message: string };

export type CurrentProjectState =
  | { status: "none" }
  | { status: "loading"; projectId: ProjectId }
  | { status: "ready"; data: ProjectDetail }
  | { status: "error"; projectId: ProjectId; message: string };

const BRIDGE_POLL_INTERVAL_MS = 5000;
const PROXY_POLL_INTERVAL_MS = 2000;
/** History matches listed in the command palette. */
const PALETTE_HISTORY_MATCHES = 5;
const NO_HISTORY_FILTERS: HistoryQuery = {
  host: null,
  method: null,
  status: null,
  status_class: null,
  mime: null,
  in_scope: null,
  from: null,
  to: null,
  url_contains: null,
  text: null,
  tag: null,
  highlight: null,
  annotated: null,
  source: null,
};

/** How often the Aelo button checks for actions waiting on approval while the panel is closed. */

/** Views that show one project and close when it does. */
const PROJECT_VIEWS: ReadonlySet<ViewId> = new Set<ViewId>([
  "target",
  "collaborator",
  "proxy",
  "repeater",
  "access",
  "session",
  "intruder",
  "scanner",
  "crawl",
  "sequencer",
  "logger",
  "organizer",
  "setup",
]);

function isAegisError(value: unknown): value is AegisError {
  return (
    typeof value === "object" &&
    value !== null &&
    "code" in value &&
    "message" in value &&
    typeof value.code === "string" &&
    typeof value.message === "string"
  );
}

/** An error in words. It can quote a name or an address, so hidden characters in it show. */
export function formatError(err: unknown): string {
  if (isAegisError(err)) {
    // The code is for programs; the message says it in words.
    return visibleText(err.message) || "Something went wrong inside Aegis.";
  }
  if (err instanceof Error) {
    return visibleText(err.message) || "Unknown error";
  }
  if (typeof err === "string" && err.length > 0) {
    return visibleText(err);
  }
  return "Command failed";
}

export function formatTimestamp(ms: number): string {
  if (!Number.isFinite(ms)) return "Unknown";
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "Unknown";
  return `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

function sortProjects(projects: Project[]): Project[] {
  return [...projects].sort((a, b) => {
    if (a.archived !== b.archived) return a.archived ? 1 : -1;
    const nameCmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    if (nameCmp !== 0) return nameCmp;
    return a.id.localeCompare(b.id);
  });
}

function renderStatusBarBridge(bridgeState: LoadState<BridgeStatus>) {
  if (bridgeState.status === "loading") {
    return (
      <span className="status-bar-item">
        <span className="status-mark status-mark-disabled" aria-hidden="true" />
        <span>Agent channel: Checking…</span>
      </span>
    );
  }
  if (bridgeState.status === "error") {
    return (
      <span className="status-bar-item status-error">
        <span className="status-mark status-mark-error" aria-hidden="true" />
        <span>Agent channel: Error</span>
      </span>
    );
  }
  const isListening = bridgeState.data.state === "listening";
  return (
    <span
      className={`status-bar-item ${isListening ? "status-listening" : "status-disabled"}`}
    >
      <span
        className={`status-mark status-mark-${bridgeState.data.state}`}
        aria-hidden="true"
      />
      <span>Agent channel: {isListening ? "Listening" : "Disabled"}</span>
    </span>
  );
}

/**
 * Stops the proxy of a project that is being left. When it was running,
 * `wasRunning` gets its port first, so it can start again on the way back.
 */
async function leaveProxy(id: ProjectId, wasRunning: (port: number) => void): Promise<void> {
  const status = await proxyStatus(id).catch(() => null);
  if (status?.running === true) {
    const port = Number(status.address?.split(":").at(-1));
    wasRunning(Number.isInteger(port) && port > 0 ? port : DEFAULT_PROXY_PORT);
  }
  await proxyStop(id);
}

/** The scope rules approved in a chat, as one value that changes with them. */
function approvedRules(chat: ChatView | null): string | null {
  if (chat === null) return null;
  return chat.entries
    .filter((e) => e.action?.kind === "add_scope_rule" && e.action.state === "done")
    .map((e) => e.action?.id)
    .join(",");
}

interface AppProps {
  /** What the startup screen already fetched, so it is not asked for again. */
  initial?: { info: AppInfo; bridge: LoadState<BridgeStatus> };
}

export default function App(props: AppProps) {
  return (
    <KeptProvider>
      <AeloFocusProvider>
        <AppShell {...props} />
      </AeloFocusProvider>
    </KeptProvider>
  );
}

function AppShell({ initial }: AppProps) {
  const prefs = usePreferences();
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [sheetOpen, setSheetOpen] = useState(false);
  // A history search picked in the palette, until HTTP history has shown it.
  const [historySearch, setHistorySearch] = useState<HistorySearch | null>(null);
  const handleSearchTaken = useCallback(() => setHistorySearch(null), []);
  const [aeloOpen, setAeloOpen] = useState(false);
  // "What's new", once after an upgrade (ui/WhatsNew.tsx decides).
  const [whatsNew, setWhatsNew] = useState<"undecided" | "show" | "hidden">("undecided");
  const viewport = useViewport();
  const mainRef = useRef<HTMLElement>(null);
  const [mainEl, setMainEl] = useState<HTMLElement | null>(null);
  const workWidth = useWorkWidth(mainEl);
  const setMain = useCallback((el: HTMLElement | null) => {
    mainRef.current = el;
    setMainEl(el);
  }, []);
  // Closing Aelo from inside the panel would leave focus nowhere: hand it to
  // the work area, as the panel's own close button does.
  const toggleAelo = useCallback(() => {
    const inside = document.activeElement?.closest(".aelo-dock") != null;
    setAeloOpen((open) => !open);
    if (inside) mainRef.current?.focus();
  }, []);
  // Counts destinations picked in the palette; the palette closes, so focus moves to the new page.
  const [pickedTick, setPickedTick] = useState(0);
  useEffect(() => {
    if (pickedTick > 0) mainRef.current?.focus();
  }, [pickedTick]);
  // The start screen shows until a project is opened or made (D20).
  const [started, setStarted] = useState(false);
  const [lastOpened, setLastOpened] = useState<ProjectId | null>(null);
  const prefetched = initial !== undefined;
  const [activeView, setActiveView] = useState<ViewId>("target");
  const [proxyTab, setProxyTab] = useState<ProxyTab>("intercept");
  // Scope first: a new project is set up there, and the site map is empty until traffic arrives.
  const [targetTab, setTargetTab] = useState<TargetTab>("scope");
  const [comparerItems, setComparerItems] =
    useState<ComparerItems>(EMPTY_COMPARER);
  const [accessQueue, setAccessQueue] = useState<{
    projectId: ProjectId | null;
    items: AccessItem[];
  }>({
    projectId: null,
    items: [],
  });
  const [intruderSeed, setIntruderSeed] = useState<{
    projectId: ProjectId;
    seed: IntruderSeed;
  } | null>(null);
  const [scannerSeed, setScannerSeed] = useState<(ScannerSeed & { projectId: ProjectId }) | null>(
    null,
  );
  const [sequencerSeed, setSequencerSeed] = useState<{
    projectId: ProjectId;
    seed: SequencerSeed;
  } | null>(null);
  const [appInfoState, setAppInfoState] = useState<LoadState<AppInfo>>(
    initial ? { status: "ready", data: initial.info } : { status: "loading" },
  );
  const [bridgeState, setBridgeState] = useState<LoadState<BridgeStatus>>(
    initial?.bridge ?? { status: "loading" },
  );

  const [projectsState, setProjectsState] = useState<LoadState<Project[]>>({
    status: "loading",
  });
  const [currentProjectState, setCurrentProjectState] =
    useState<CurrentProjectState>({ status: "none" });
  const [startupError, setStartupError] = useState<string | null>(null);

  // Decided once, when the version and the project list are both known.
  if (whatsNew === "undecided" && appInfoState.status === "ready" && projectsState.status === "ready") {
    setWhatsNew(shouldShowWhatsNew(appInfoState.data.version, projectsState.data.length > 0) ? "show" : "hidden");
  }
  const [repeaterIncoming, setRepeaterIncoming] =
    useState<RepeaterTabView | null>(null);
  const [proxyPoll, setProxyPoll] = useState<{
    id: ProjectId;
    status: ProxyStatus | null;
  } | null>(null);

  const mountedRef = useRef(true);
  const projectRequestSeqRef = useRef(0);
  const listRequestSeqRef = useRef(0);
  const activeProjectIdRef = useRef<ProjectId | null>(null);
  // The proxy starts on its own once a project has a target, once per project
  // in this session, so stopping it by hand keeps it stopped. Leaving a project
  // stops its proxy too: that one starts again, on its port, on the way back.
  const autoStarted = useRef(new Set<ProjectId>());
  const resumePorts = useRef(new Map<ProjectId, number>());
  const leaving = useRef<Promise<void>>(Promise.resolve());
  // Counts changes made here to the open project's scope and settings.
  const detailChanges = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const openProjectById = useCallback(async (id: ProjectId): Promise<void> => {
    const seq = ++projectRequestSeqRef.current;
    const previous = activeProjectIdRef.current;
    activeProjectIdRef.current = id;
    // Only the project on screen records traffic.
    if (previous !== null && previous !== id) {
      leaving.current = leaveProxy(previous, (port) => {
        autoStarted.current.delete(previous);
        resumePorts.current.set(previous, port);
      }).catch((err: unknown) => {
        if (mountedRef.current) {
          setStartupError(
            `The previous project's proxy could not be stopped: ${formatError(err)}`,
          );
        }
      });
    }
    setRepeaterIncoming(null);
    setHistorySearch(null);
    setStartupError(null);
    setCurrentProjectState({ status: "loading", projectId: id });

    try {
      const detail = await projectOpen(id);
      if (!mountedRef.current || seq !== projectRequestSeqRef.current) {
        return;
      }
      setCurrentProjectState({ status: "ready", data: detail });
    } catch (err: unknown) {
      if (!mountedRef.current || seq !== projectRequestSeqRef.current) {
        return;
      }
      const message = formatError(err);
      activeProjectIdRef.current = null;
      setCurrentProjectState({ status: "error", projectId: id, message });
      throw err;
    }
  }, []);

  useEffect(() => {
    if (prefetched) return;
    let cancelled = false;

    appInfo().then(
      (info) => {
        if (!cancelled) {
          setAppInfoState({ status: "ready", data: info });
        }
      },
      (err: unknown) => {
        if (!cancelled) {
          setAppInfoState({ status: "error", message: formatError(err) });
        }
      },
    );

    return () => {
      cancelled = true;
    };
  }, [prefetched]);

  useEffect(() => {
    let cancelled = false;
    let latestRequestId = 0;

    const refreshBridge = () => {
      const requestId = ++latestRequestId;
      agentBridgeStatus().then(
        (bridge) => {
          if (!cancelled && requestId === latestRequestId) {
            setBridgeState({ status: "ready", data: bridge });
          }
        },
        (err: unknown) => {
          if (!cancelled && requestId === latestRequestId) {
            setBridgeState({ status: "error", message: formatError(err) });
          }
        },
      );
    };

    if (!prefetched) refreshBridge();
    const timerId = window.setInterval(refreshBridge, BRIDGE_POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      window.clearInterval(timerId);
    };
  }, [prefetched]);

  useEffect(() => {
    let cancelled = false;
    const listSeq = ++listRequestSeqRef.current;

    projectList().then(
      (projects) => {
        if (!cancelled && listSeq === listRequestSeqRef.current) {
          setProjectsState({ status: "ready", data: projects });
        }
      },
      (err: unknown) => {
        if (!cancelled && listSeq === listRequestSeqRef.current) {
          setProjectsState({ status: "error", message: formatError(err) });
        }
      },
    );

    projectLastOpened().then(
      (lastId) => {
        if (!cancelled) setLastOpened(lastId);
      },
      (err: unknown) => {
        if (!cancelled) setStartupError(formatError(err));
      },
    );

    return () => {
      cancelled = true;
    };
  }, []);

  const handleCreateProject = useCallback(async (name: string) => {
    const created = await projectCreate(name);
    if (!mountedRef.current) return;
    setProjectsState((prev) =>
      prev.status === "ready"
        ? {
            status: "ready",
            data: sortProjects([
              ...prev.data.filter((p) => p.id !== created.id),
              created,
            ]),
          }
        : { status: "ready", data: [created] },
    );
  }, []);

  const handleImportedProject = useCallback((imported: Project) => {
    setProjectsState((prev) =>
      prev.status === "ready"
        ? { status: "ready", data: sortProjects([...prev.data.filter((p) => p.id !== imported.id), imported]) }
        : { status: "ready", data: [imported] },
    );
  }, []);

  const handleOnboardingCreate = useCallback(
    async (name: string): Promise<ProjectId> => {
      const created = await projectCreate(name);
      if (mountedRef.current) {
        setProjectsState((prev) => ({
          status: "ready",
          data: sortProjects([
            ...(prev.status === "ready" ? prev.data : []).filter(
              (p) => p.id !== created.id,
            ),
            created,
          ]),
        }));
      }
      await openProjectById(created.id);
      return created.id;
    },
    [openProjectById],
  );

  const handleArchiveProject = useCallback(
    async (id: ProjectId, archived: boolean) => {
      await projectSetArchived(id, archived);
      if (!mountedRef.current) return;
      setProjectsState((prev) =>
        prev.status === "ready"
          ? {
              status: "ready",
              data: sortProjects(
                prev.data.map((p) => (p.id === id ? { ...p, archived } : p)),
              ),
            }
          : prev,
      );
      if (archived && activeProjectIdRef.current === id) {
        projectRequestSeqRef.current += 1;
        activeProjectIdRef.current = null;
        setCurrentProjectState({ status: "none" });
        setActiveView((prev) => (PROJECT_VIEWS.has(prev) ? "projects" : prev));
      }
    },
    [],
  );

  const handleDeleteProject = useCallback(
    async (id: ProjectId, confirmName: string) => {
      await projectDelete(id, confirmName);
      if (!mountedRef.current) return;
      setProjectsState((prev) =>
        prev.status === "ready"
          ? {
              status: "ready",
              data: prev.data.filter((p) => p.id !== id),
            }
          : prev,
      );
      if (activeProjectIdRef.current === id) {
        projectRequestSeqRef.current += 1;
        activeProjectIdRef.current = null;
        setCurrentProjectState({ status: "none" });
        setActiveView((prev) => (PROJECT_VIEWS.has(prev) ? "projects" : prev));
      }
    },
    [],
  );

  const handleRenameProject = useCallback(
    async (id: ProjectId, name: string) => {
      const seqAtStart = projectRequestSeqRef.current;
      await projectRename(id, name);
      if (!mountedRef.current) return;
      const trimmed = name.trim();
      setProjectsState((prev) =>
        prev.status === "ready"
          ? {
              status: "ready",
              data: sortProjects(
                prev.data.map((p) =>
                  p.id === id ? { ...p, name: trimmed } : p,
                ),
              ),
            }
          : prev,
      );
      if (
        seqAtStart === projectRequestSeqRef.current &&
        activeProjectIdRef.current === id
      ) {
        setCurrentProjectState((prev) =>
          prev.status === "ready" && prev.data.project.id === id
            ? {
                status: "ready",
                data: {
                  ...prev.data,
                  project: { ...prev.data.project, name: trimmed },
                },
              }
            : prev,
        );
      }
    },
    [],
  );

  const handleSaveSettings = useCallback(
    async (id: ProjectId, settings: ProjectSettings) => {
      const seqAtStart = projectRequestSeqRef.current;
      await projectSetSettings(id, settings);
      detailChanges.current += 1;
      if (
        !mountedRef.current ||
        seqAtStart !== projectRequestSeqRef.current ||
        activeProjectIdRef.current !== id
      ) {
        return;
      }
      setCurrentProjectState((prev) =>
        prev.status === "ready" && prev.data.project.id === id
          ? { status: "ready", data: { ...prev.data, settings } }
          : prev,
      );
    },
    [],
  );

  const handleAddRule = useCallback(
    async (id: ProjectId, rule: ScopeRuleInput) => {
      const seqAtStart = projectRequestSeqRef.current;
      const updated = await scopeAddRule(id, rule);
      detailChanges.current += 1;
      if (
        !mountedRef.current ||
        seqAtStart !== projectRequestSeqRef.current ||
        activeProjectIdRef.current !== id
      ) {
        return;
      }
      setCurrentProjectState({ status: "ready", data: updated });
    },
    [],
  );

  const handleRemoveRule = useCallback(
    async (id: ProjectId, ruleId: number) => {
      const seqAtStart = projectRequestSeqRef.current;
      const updated = await scopeRemoveRule(id, ruleId);
      detailChanges.current += 1;
      if (
        !mountedRef.current ||
        seqAtStart !== projectRequestSeqRef.current ||
        activeProjectIdRef.current !== id
      ) {
        return;
      }
      setCurrentProjectState({ status: "ready", data: updated });
    },
    [],
  );

  const currentProjectId =
    currentProjectState.status === "ready"
      ? currentProjectState.data.project.id
      : null;
  const [proxyNudge, setProxyNudge] = useState(0);
  useEffect(() => {
    if (currentProjectId === null) return;
    let cancelled = false;
    const load = () => {
      proxyStatus(currentProjectId).then(
        (status) => {
          if (!cancelled) setProxyPoll({ id: currentProjectId, status });
        },
        () => {
          if (!cancelled) setProxyPoll({ id: currentProjectId, status: null });
        },
      );
    };
    load();
    const timer = window.setInterval(load, PROXY_POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [currentProjectId, proxyNudge]);

  const proxyState =
    proxyPoll !== null && proxyPoll.id === currentProjectId
      ? proxyPoll.status
      : null;

  // Offered where traffic is awaited: a browser through the proxy, on the first target.
  const firstTarget =
    currentProjectState.status === "ready"
      ? (currentProjectState.data.rules.find((r) => r.rule.action === "include")?.rule ?? null)
      : null;
  const browserLauncher =
    currentProjectId !== null && firstTarget !== null ? (
      <BrowserLauncher
        projectId={currentProjectId}
        url={ruleUrl(firstTarget)}
        proxyRunning={proxyState?.running === true}
      />
    ) : undefined;

  const hasTarget =
    currentProjectState.status === "ready" &&
    currentProjectState.data.rules.some((r) => r.rule.action === "include");
  useEffect(() => {
    if (currentProjectId === null || proxyState === null) return;
    if (proxyState.running || autoStarted.current.has(currentProjectId)) return;
    const id = currentProjectId;
    const resumed = resumePorts.current.get(id);
    if (!hasTarget && resumed === undefined) return;
    autoStarted.current.add(id);
    const port = resumed ?? DEFAULT_PROXY_PORT;
    const start = async () => {
      // The last project's proxy may still be closing, on the same port.
      await leaving.current;
      if (activeProjectIdRef.current !== id) {
        autoStarted.current.delete(id);
        return;
      }
      try {
        const status = await proxyStart(id, port);
        if (mountedRef.current) setProxyPoll({ id, status });
      } catch (err: unknown) {
        notify(
          "error",
          `The proxy could not start on 127.0.0.1:${port}: ${formatError(err)}. Choose another port in Proxy settings.`,
        );
      }
    };
    void start();
  }, [currentProjectId, hasTarget, proxyState]);

  const handleSendToRepeater = useCallback((tab: RepeaterTabView) => {
    setRepeaterIncoming(tab);
    setActiveView("repeater");
  }, []);
  const handleIncomingTaken = useCallback(() => setRepeaterIncoming(null), []);
  const handleSendToComparer = useCallback((item: ComparerItem) => {
    setComparerItems((items) => takeIntoComparer(items, item));
    setActiveView("comparer");
  }, []);
  const handleSendToAccess = useCallback(
    (row: HistoryRow) => {
      if (currentProjectId === null) return;
      setAccessQueue((q) => {
        const base = q.projectId === currentProjectId ? q.items : [];
        return {
          projectId: currentProjectId,
          items: addToQueue(base, [accessItem(row)]).queue,
        };
      });
      setActiveView("access");
    },
    [currentProjectId],
  );
  const handleSendToIntruder = useCallback(
    (row: HistoryRow) => {
      if (currentProjectId === null) return;
      historyExchange(currentProjectId, row.id).then(
        (view) => {
          const why = notAsText(view.request);
          if (why !== null) {
            notify("error", `Not sent to Intruder: ${why}, so Intruder would send something else.`);
            return;
          }
          setIntruderSeed({
            projectId: currentProjectId,
            seed: {
              scheme: row.scheme,
              host: row.host,
              port: row.port,
              template: messageText(view.request),
            },
          });
          setActiveView("intruder");
        },
        (err: unknown) => notify("error", `Could not send to Intruder: ${formatError(err)}`),
      );
    },
    [currentProjectId],
  );
  const handleSendToScanner = useCallback(
    (row: HistoryRow) => {
      if (currentProjectId === null) return;
      // The Scanner tab shows the request and lets the user choose a passive
      // check or an active scan at its own method; nothing is sent here.
      setScannerSeed({ projectId: currentProjectId, row, nonce: Date.now() });
      setActiveView("scanner");
    },
    [currentProjectId],
  );
  const handleScanHost = useCallback(
    (host: ScanHost) => {
      if (currentProjectId === null) return;
      // The Scanner shows the host with the crawl's limits; nothing is sent
      // until the user starts it there.
      setScannerSeed({ projectId: currentProjectId, host, nonce: Date.now() });
      setActiveView("scanner");
    },
    [currentProjectId],
  );
  const handleSendToSequencer = useCallback(
    (row: HistoryRow) => {
      if (currentProjectId === null) return;
      historyExchange(currentProjectId, row.id).then(
        (view) => {
          const why = notAsText(view.request);
          if (why !== null) {
            notify("error", `Not sent to Sequencer: ${why}, so Sequencer would send something else.`);
            return;
          }
          setSequencerSeed({
            projectId: currentProjectId,
            seed: {
              scheme: row.scheme,
              host: row.host,
              port: row.port,
              request: messageText(view.request),
            },
          });
          setActiveView("sequencer");
        },
        (err: unknown) => notify("error", `Could not send to Sequencer: ${formatError(err)}`),
      );
    },
    [currentProjectId],
  );
  const handleSendToOrganizer = useCallback(
    (row: HistoryRow) => {
      if (currentProjectId === null) return;
      organizerAdd(currentProjectId, row.id).then(
        () => setActiveView("organizer"),
        (err: unknown) => notify("error", `Could not add to Organizer: ${formatError(err)}`),
      );
    },
    [currentProjectId],
  );

  const selectedProjectId =
    currentProjectState.status === "ready"
      ? currentProjectState.data.project.id
      : currentProjectState.status === "loading"
        ? currentProjectState.projectId
        : "";
  const openingProjectId =
    currentProjectState.status === "loading"
      ? currentProjectState.projectId
      : null;

  const activeProjects =
    projectsState.status === "ready"
      ? projectsState.data.filter((p) => !p.archived)
      : currentProjectState.status === "ready"
        ? [currentProjectState.data.project]
        : [];

  const statusBarProjectName = (() => {
    if (currentProjectState.status === "ready") {
      return visibleName(currentProjectState.data.project.name);
    }
    if (currentProjectState.status === "loading") {
      if (projectsState.status === "ready") {
        const match = projectsState.data.find(
          (p) => p.id === currentProjectState.projectId,
        );
        if (match) return visibleName(match.name);
      }
      return "Opening…";
    }
    return "No project";
  })();

  const hasOpenProject = currentProjectState.status === "ready";
  const currentProject =
    currentProjectState.status === "ready"
      ? currentProjectState.data.project
      : null;
  // Collaborator's poll runs while a project is open and the client is on,
  // whichever tool is shown (ADR-0038 rule 5).
  const collaborator = useCollaboratorPoller(currentProject?.id ?? null);
  const collaboratorStatus = pollerStatus(collaborator.state);

  const navigate = useCallback((view: ViewId) => {
    setStarted(true);
    setActiveView(view);
  }, []);

  // Alt+← goes back through the tools visited, most recent first.
  // The trail is state so the palette can say when there is nothing to go back to.
  const [viewTrail, setViewTrail] = useState<{ last: ViewId; trail: ViewId[] }>({
    last: activeView,
    trail: [],
  });
  if (viewTrail.last !== activeView) {
    // Adjusting state while rendering, the pattern React documents for derived history.
    setViewTrail((t) => ({ last: activeView, trail: [...t.trail, t.last].slice(-30) }));
  }
  const goBack = useCallback(() => {
    const target = viewTrail.trail[viewTrail.trail.length - 1];
    if (target === undefined) return;
    // Moving `last` with the view keeps the step back off the trail.
    setViewTrail({ last: target, trail: viewTrail.trail.slice(0, -1) });
    setActiveView(target);
  }, [viewTrail]);

  // Each project reopens on the tool and tabs it was left on.
  useEffect(() => {
    if (!started || currentProjectId === null) return;
    rememberProjectNav(currentProjectId, { view: activeView, proxyTab, targetTab });
  }, [started, currentProjectId, activeView, proxyTab, targetTab]);
  const pendingNav = useRef<ReturnType<typeof projectNav> | null>(null);
  const applyNav = useCallback((nav: ReturnType<typeof projectNav> | null, fallback: ViewId) => {
    if (nav?.proxyTab !== undefined && PROXY_TABS.some((t) => t.id === nav.proxyTab)) {
      setProxyTab(nav.proxyTab as ProxyTab);
    }
    if (nav?.targetTab !== undefined && TARGET_TABS.some((t) => t.id === nav.targetTab)) {
      setTargetTab(nav.targetTab as TargetTab);
    }
    setActiveView(
      nav?.view !== undefined && VIEW_IDS.has(nav.view) ? (nav.view as ViewId) : fallback,
    );
  }, []);
  const openAndRestore = useCallback(
    async (id: ProjectId, fallback: ViewId) => {
      const nav = projectNav(id);
      const remembered = nav.view !== undefined ? nav : null;
      await openProjectById(id);
      if (mountedRef.current) applyNav(remembered, fallback);
    },
    [openProjectById, applyNav],
  );

  // The tool bar in the operator's order, without the tools they hid (E4).
  const tools = arrangeTools(TOOL_TABS, prefs.toolOrder, prefs.hiddenTools).map((t) => ({
    ...t,
    disabled: t.needsProject === true && !hasOpenProject,
  }));
  // Every tool, hidden ones too, for the command palette.
  const allTools = arrangeTools(TOOL_TABS, prefs.toolOrder, []).map((t) => ({
    ...t,
    disabled: t.needsProject === true && !hasOpenProject,
  }));

  // Global shortcuts, from the one list in ui/shortcuts.tsx.
  const toolsRef = useRef(tools);
  useEffect(() => {
    toolsRef.current = tools;
  });
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const action = matchShortcut(event);
      if (action === null) return;
      event.preventDefault();
      // These open over the workspace, which the start screen does not show yet.
      if (!started && ["palette", "aelo", "sheet", "back"].includes(action.id)) return;
      switch (action.id) {
        case "palette":
          setSheetOpen(false);
          setPaletteOpen((open) => !open);
          break;
        case "aelo":
          toggleAelo();
          break;
        case "sheet":
          setPaletteOpen(false);
          setSheetOpen((open) => !open);
          break;
        case "settings":
          setStarted(true);
          setActiveView("settings");
          break;
        case "back":
          goBack();
          break;
        case "quit":
          // Saves what was typed in the last moments first.
          void flushPendingSaves().finally(() => void appQuit());
          break;
        case "bigger":
        case "smaller":
        case "actualSize": {
          const size = getPreferences().textSize;
          const next = action.id === "actualSize" ? 100 : stepTextSize(size, action.id === "bigger" ? 1 : -1);
          if (next !== size) setPreference("textSize", next);
          break;
        }
        case "tool": {
          const tool = toolsRef.current[action.index];
          if (tool !== undefined && !tool.disabled) {
            setStarted(true);
            setActiveView(tool.view);
          }
          break;
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [goBack, toggleAelo, started]);

  // One watched chat for the open project: the Aelo button and the status bar
  // show how many actions wait for approval, open panel or not, and change the
  // moment an agent proposes one.
  const aeloChat = useWatchedChat(currentProjectId);
  const aeloPending = aeloChat.chat?.pending ?? 0;

  // A scope rule approved in the chat changes the project behind the window's
  // back: read it again, so the scope shown is the scope that holds.
  const approved = approvedRules(aeloChat.chat);
  const seenApproved = useRef<{ id: ProjectId; rules: string } | null>(null);
  useEffect(() => {
    if (currentProjectId === null || approved === null) return;
    const id = currentProjectId;
    const seen = seenApproved.current;
    seenApproved.current = { id, rules: approved };
    if (seen === null || seen.id !== id || seen.rules === approved) return;
    const read = async (): Promise<void> => {
      const changes = detailChanges.current;
      const detail = await projectSummary(id);
      if (!mountedRef.current || activeProjectIdRef.current !== id) return;
      // A change made here meanwhile is newer than what was read.
      if (changes !== detailChanges.current) return read();
      setCurrentProjectState((prev) =>
        prev.status === "ready" && prev.data.project.id === id ? { status: "ready", data: detail } : prev,
      );
    };
    read().catch((err: unknown) =>
      notify("error", `The scope changed, but it could not be read again: ${formatError(err)}`),
    );
  }, [currentProjectId, approved]);

  const noProjectReason = "Open a project first";
  const paletteItems: PaletteItem[] = [
    ...allTools.map((t) => {
      const i = tools.findIndex((shown) => shown.view === t.view);
      return {
        id: `view:${t.view}`,
        label: t.label,
        icon: t.icon,
        section: "Tools",
        hint: i >= 0 && i < 9 ? `Ctrl ${i + 1}` : t.view === "settings" ? "Ctrl ," : undefined,
        disabled: t.disabled,
        disabledReason: noProjectReason,
      };
    }),
    ...TARGET_TABS.map((t) => ({
      id: `target:${t.id}`,
      label: `Target: ${t.label}`,
      icon: "target" as IconName,
      section: "Tools",
      disabled: !hasOpenProject,
      disabledReason: noProjectReason,
    })),
    ...PROXY_TABS.map((t) => ({
      id: `proxy:${t.id}`,
      label: `Proxy: ${t.label}`,
      icon: "proxy" as IconName,
      section: "Tools",
      keywords: t.id === "history" ? "traffic requests exchanges" : undefined,
      disabled: !hasOpenProject,
      disabledReason: noProjectReason,
    })),
    { id: "action:aelo", label: aeloOpen ? "Close Aelo" : "Open Aelo", icon: "agent", section: "Actions", hint: shortcutKeys("aelo"), keywords: "assistant ai chat" },
    {
      id: "view:setup",
      label: "Set up this project",
      icon: "settings",
      section: "Actions",
      keywords: "setup configure scope proxy certificate browser limits wizard",
      disabled: !hasOpenProject,
      disabledReason: "Open a project first",
    },
    { id: "action:sheet", label: "Show keyboard shortcuts", icon: "keyboard", section: "Actions", hint: "Ctrl /", keywords: "keys help" },
    { id: "action:back", label: "Go back", icon: "back", section: "Actions", hint: "Alt ←", disabled: viewTrail.trail.length === 0, disabledReason: "Nothing to go back to" },
    ...(["night", "day", "system"] as const).map((theme) => ({
      id: `theme:${theme}`,
      label: theme === "system" ? "Theme: match the system" : `Theme: ${theme === "night" ? "Night" : "Day"}`,
      icon: "theme" as IconName,
      section: "Actions",
      keywords: "appearance dark light colour color",
      hint: prefs.theme === theme ? "Current" : undefined,
    })),
    {
      id: "action:density",
      label: prefs.density === "compact" ? "Density: comfortable" : "Density: compact",
      icon: "list",
      section: "Actions",
      keywords: "rows spacing compact comfortable",
    },
    {
      id: "action:guidance",
      label: prefs.guidance ? "Turn guidance off" : "Turn guidance on",
      icon: "info",
      section: "Actions",
      keywords: "hints help beginner guided",
    },
    {
      id: "action:layout",
      label: "Reset layout",
      icon: "sidebar",
      section: "Actions",
      keywords: "panels splitters sizes columns widths default restore",
    },
    {
      id: "action:rail",
      label: prefs.railCollapsed ? "Show tool names" : "Show tool icons only",
      icon: "sidebar",
      section: "Actions",
      keywords: "rail sidebar collapse expand tool bar",
    },
    ...activeProjects.map((p) => ({
      id: `project:${p.id}`,
      label: p.name,
      icon: "projects" as IconName,
      section: "Projects",
      keywords: "open switch project",
      hint: p.id === currentProjectId ? "Open now" : undefined,
    })),
  ];

  const historySearchItem = (query: string): PaletteItem[] =>
    hasOpenProject && query.length >= 3
      ? [
          {
            id: `search:${query}`,
            label: `Search HTTP history for “${query}”`,
            icon: "search",
            section: "Search",
          },
        ]
      : [];

  // Top history matches for what is typed in the palette. The engine pages and
  // indexes the search; the palette asks once typing pauses.
  const historyProjectId = hasOpenProject ? currentProjectId : null;
  const searchHistoryMatches = useCallback(
    async (query: string): Promise<PaletteItem[]> => {
      if (historyProjectId === null || query.length < 3) return [];
      const page = await historyQuery(
        historyProjectId,
        { ...NO_HISTORY_FILTERS, text: query, sources: HISTORY_SOURCES },
        null,
        PALETTE_HISTORY_MATCHES,
      );
      return page.rows.map((row) => ({
        id: `exchange:${row.id}:${query}`,
        label: visibleText(`${row.method} ${row.host}${row.path.length > 80 ? `${row.path.slice(0, 80)}…` : row.path}`),
        icon: "history" as const,
        section: "HTTP history",
        hint: row.status === null ? (row.error === null ? "No response" : "Failed") : String(row.status),
      }));
    },
    [historyProjectId],
  );

  const pickPalette = (id: string) => {
    setPaletteOpen(false);
    const [kind, ...rest] = id.split(":");
    const value = rest.join(":");
    switch (kind) {
      case "view":
        navigate(value as ViewId);
        setPickedTick((n) => n + 1);
        return;
      case "target":
        setTargetTab(value as TargetTab);
        navigate("target");
        setPickedTick((n) => n + 1);
        return;
      case "proxy":
        setProxyTab(value as ProxyTab);
        navigate("proxy");
        setPickedTick((n) => n + 1);
        return;
      case "exchange": {
        const [exchange, ...text] = rest;
        setHistorySearch({ text: text.join(":"), select: Number(exchange) });
        setProxyTab("history");
        navigate("proxy");
        setPickedTick((n) => n + 1);
        return;
      }
      case "search":
        setHistorySearch({ text: value });
        setProxyTab("history");
        navigate("proxy");
        setPickedTick((n) => n + 1);
        return;
      case "theme":
        setPreference("theme", value as "night" | "day" | "system");
        return;
      case "project":
        void openAndRestore(value, "target").catch((err: unknown) =>
          notify("error", `Could not open the project: ${formatError(err)}`),
        );
        return;
      case "action":
        if (value === "aelo") toggleAelo();
        else if (value === "sheet") setSheetOpen(true);
        else if (value === "back") goBack();
        else if (value === "density")
          setPreference("density", prefs.density === "compact" ? "comfortable" : "compact");
        else if (value === "guidance") setPreference("guidance", !prefs.guidance);
        else if (value === "layout") {
          resetLayout();
          notify("ok", "Panel sizes and table columns are back to their defaults.");
        } else if (value === "rail") setPreference("railCollapsed", !prefs.railCollapsed);
        return;
    }
  };

  const openingNotice = (() => {
    if (currentProjectState.status === "loading") {
      return (
        <div className="view-container">
          <p className="muted">Opening project…</p>
        </div>
      );
    }
    if (currentProjectState.status === "error") {
      return (
        <div className="view-container">
          <div className="notice notice-error" role="alert">
            <span
              className="status-mark status-mark-error"
              aria-hidden="true"
            />
            <span>Failed to open project: {currentProjectState.message}</span>
          </div>
        </div>
      );
    }
    return (
      <div className="view-container">
        <p className="muted">
          Open a project in the Projects tab to use this tool.
        </p>
      </div>
    );
  })();

  const renderTarget = (detail: ProjectDetail) => (
    <>
      <Tabs
        label="Target"
        active={`target-${targetTab}`}
        onChange={(id) => setTargetTab(id.replace("target-", "") as TargetTab)}
        tabs={TARGET_TABS.map((t) => ({
          id: `target-${t.id}`,
          label: t.label,
        }))}
      />
      <div
        role="tabpanel"
        id={`panel-target-${targetTab}`}
        aria-labelledby={`tab-target-${targetTab}`}
        className={targetTab === "scope" ? "ws-scroll" : "ws-body"}
      >
        {targetTab === "sitemap" && <h1 className="sr-only">Target: site map</h1>}
        {targetTab === "sitemap" && (
          <SiteMapView
            key={detail.project.id}
            projectId={detail.project.id}
            onSendToRepeater={handleSendToRepeater}
            onSendToComparer={handleSendToComparer}
            onSendToAccess={handleSendToAccess}
            onSendToIntruder={handleSendToIntruder}
            onSendToScanner={handleSendToScanner}
            onScanHost={handleScanHost}
          />
        )}
        {targetTab === "scope" && (
          <ScopeView
            key={detail.project.id}
            detail={detail}
            onAddRule={handleAddRule}
            onRemoveRule={handleRemoveRule}
          />
        )}
      </div>
    </>
  );

  const renderProxy = (projectId: ProjectId) => (
    <>
      <Tabs
        label="Proxy"
        active={`proxy-${proxyTab}`}
        onChange={(id) => setProxyTab(id.replace("proxy-", "") as ProxyTab)}
        tabs={PROXY_TABS.map((t) => ({ id: `proxy-${t.id}`, label: t.label }))}
      />
      <div
        role="tabpanel"
        id={`panel-proxy-${proxyTab}`}
        aria-labelledby={`tab-proxy-${proxyTab}`}
        className={
          proxyTab === "settings" || proxyTab === "match"
            ? "ws-scroll"
            : "ws-body"
        }
      >
        {proxyTab === "intercept" && (
          <InterceptView
            key={projectId}
            projectId={projectId}
            onOpenProxy={() => setProxyTab("settings")}
          />
        )}
        {proxyTab === "history" && (
          <HistoryView
            key={projectId}
            projectId={projectId}
            search={historySearch}
            onSearchTaken={handleSearchTaken}
            onSendToRepeater={handleSendToRepeater}
            onSendToComparer={handleSendToComparer}
            onSendToAccess={handleSendToAccess}
            onSendToIntruder={handleSendToIntruder}
            onSendToScanner={handleSendToScanner}
            onSendToSequencer={handleSendToSequencer}
            onSendToOrganizer={handleSendToOrganizer}
            emptyActions={browserLauncher}
          />
        )}
        {proxyTab === "match" && (
          <MatchReplaceView key={projectId} projectId={projectId} />
        )}
        {proxyTab === "settings" && (
          <ProxyView key={projectId} projectId={projectId} />
        )}
      </div>
    </>
  );

  const renderMainView = () => {
    switch (activeView) {
      case "decoder":
      case "comparer":
        // Rendered below and kept mounted, so their work stays while other tools are open.
        return null;
      case "agents":
        return (
          <AgentsView
            bridgeState={bridgeState}
            projects={
              projectsState.status === "ready" ? projectsState.data : []
            }
            currentProject={currentProject}
          />
        );
      case "projects":
        return (
          <ProjectsView
            projectsState={projectsState}
            currentProjectId={currentProjectId}
            openingProjectId={openingProjectId}
            onCreate={handleCreateProject}
            onOpen={(id) => openAndRestore(id, "target")}
            onRestore={(id) => handleArchiveProject(id, false)}
            onDelete={handleDeleteProject}
            onImported={handleImportedProject}
          />
        );
      case "settings":
        if (currentProjectState.status === "ready") break;
        return (
          <SettingsView
            detail={null}
            onSaveSettings={handleSaveSettings}
            onRename={handleRenameProject}
            onArchive={(id) => handleArchiveProject(id, true)}
            appInfoState={appInfoState}
            bridgeState={bridgeState}
            onNavigate={setActiveView}
          />
        );
      case "dashboard":
        return (
          <OverviewView
            appInfoState={appInfoState}
            bridgeState={bridgeState}
            currentProjectState={currentProjectState}
            onGoToProjects={() => setActiveView("projects")}
            onNavigate={setActiveView}
            proxy={proxyState}
            actions={{
              openScope: () => {
                setTargetTab("scope");
                setActiveView("target");
              },
              openHistory: () => {
                setProxyTab("history");
                setActiveView("proxy");
              },
              openScanner: () => setActiveView("scanner"),
            }}
          />
        );
      default:
        break;
    }
    if (currentProjectState.status !== "ready") return openingNotice;
    const detail = currentProjectState.data;
    const projectId = detail.project.id;
    switch (activeView) {
      case "target":
        return renderTarget(detail);
      case "proxy":
        return renderProxy(projectId);
      case "logger":
        return (
          <HistoryView
            key={`logger-${projectId}`}
            logger
            projectId={projectId}
            onSendToRepeater={handleSendToRepeater}
            onSendToComparer={handleSendToComparer}
            onSendToAccess={handleSendToAccess}
            onSendToIntruder={handleSendToIntruder}
            onSendToScanner={handleSendToScanner}
            onSendToSequencer={handleSendToSequencer}
            onSendToOrganizer={handleSendToOrganizer}
            emptyActions={browserLauncher}
          />
        );
      case "access":
        // Rendered below and kept mounted, so a test and its results stay while other tools are open.
        return null;
      case "intruder":
        // Rendered below and kept mounted, so an attack's results stay while other tools are open.
        return null;
      case "scanner":
        // Rendered below and kept mounted, so findings stay while other tools are open.
        return null;
      case "crawl":
        // Rendered below and kept mounted, so a crawl's result stays while other tools are open.
        return null;
      case "sequencer":
        // Rendered below and kept mounted, so a sample stays while other tools are open.
        return null;
      case "collaborator":
        // Mounted only while shown; the project's poller runs either way.
        return <CollaboratorView key={projectId} projectId={projectId} poller={collaborator} />;
      case "organizer":
        // Rendered below and kept mounted, so the worklist and any open note stay while other tools are open.
        return null;
      case "session":
        // Rendered below and kept mounted, so an unsaved rule or macro stays while other tools are open.
        return null;
      case "setup":
        return (
          <SetupView
            key={projectId}
            detail={detail}
            proxy={proxyState}
            onProxyChanged={(status) => setProxyPoll({ id: projectId, status })}
            onAddRule={(rule) => handleAddRule(projectId, rule)}
            onSaveSettings={handleSaveSettings}
            onOpenScope={() => {
              setTargetTab("scope");
              setActiveView("target");
            }}
            onDone={() => {
              setProxyTab("history");
              setActiveView("proxy");
            }}
          />
        );
      case "repeater":
        // Rendered below and kept mounted, so an edit, a tab without a host yet and a send in flight stay while other tools are open.
        return null;
      case "settings":
        return (
          <SettingsView
            key={projectId}
            detail={detail}
            onSaveSettings={handleSaveSettings}
            onRename={handleRenameProject}
            onArchive={(id) => handleArchiveProject(id, true)}
            appInfoState={appInfoState}
            bridgeState={bridgeState}
            onNavigate={setActiveView}
          />
        );
      default:
        return openingNotice;
    }
  };

  const workspace =
    hasOpenProject &&
    (activeView === "repeater" ||
      activeView === "logger" ||
      (activeView === "proxy" &&
        proxyTab !== "settings" &&
        proxyTab !== "match"));
  // Without an include rule the engine refuses every request and the proxy
  // records nothing; say so above the tools that would look broken.
  const scopeGate: ScopeGateKind | null = (() => {
    if (currentProjectState.status !== "ready") return null;
    if (currentProjectState.data.rules.some((r) => r.rule.action === "include")) return null;
    if (activeView === "proxy" || activeView === "logger") return "records";
    if (activeView === "target") return targetTab === "sitemap" ? "records" : null;
    if (SENDING_VIEWS.has(activeView)) return "sends";
    return null;
  })();

  const proxyLayout =
    hasOpenProject && (activeView === "proxy" || activeView === "target");

  if (!started) {
    return (
      <StartView
        projectsState={projectsState}
        lastOpened={lastOpened}
        openingProjectId={openingProjectId}
        onOpen={async (id) => {
          const nav = projectNav(id);
          pendingNav.current = nav.view !== undefined ? nav : null;
          await openProjectById(id);
        }}
        onCreate={async (name) => {
          pendingNav.current = null;
          return handleOnboardingCreate(name);
        }}
        onRename={handleRenameProject}
        onAddRule={handleAddRule}
        onImportArchive={async (passphrase) => {
          const imported = await projectImportArchive(passphrase);
          if (imported !== null) {
            handleImportedProject(imported.project);
            pendingNav.current = null;
          }
          return imported;
        }}
        onStarted={(landing) => {
          if (landing === "setup") {
            setActiveView("setup");
          } else if (landing === "traffic") {
            setProxyTab("history");
            setActiveView("proxy");
          } else if (landing === "scope") {
            setTargetTab("scope");
            setActiveView("target");
          } else {
            // An opened project goes where it was left, or to its live traffic.
            if (pendingNav.current === null) setProxyTab("history");
            applyNav(pendingNav.current, "proxy");
          }
          pendingNav.current = null;
          setStarted(true);
        }}
        onSkip={() => {
          setActiveView("dashboard");
          setStarted(true);
        }}
        version={
          appInfoState.status === "ready" ? appInfoState.data.version : null
        }
      />
    );
  }

  const aeloLabel =
    aeloPending > 0
      ? `Aelo, ${aeloPending} ${aeloPending === 1 ? "action waits" : "actions wait"} for approval (Ctrl+L)`
      : "Aelo (Ctrl+L)";

  return (
    <div
      className="app-shell"
      data-aelo={aeloOpen ? "open" : "closed"}
      data-rail={prefs.railCollapsed ? "icons" : "labels"}
      data-viewport={viewport.width}
      data-short={viewport.short ? "true" : undefined}
    >
      <header className="topbar">
        <div className="brand">
          <AeloMascot mood="idle" size={26} />
          <span>Aegis</span>
        </div>
        <span className="topbar-divider" aria-hidden="true" />
        <div className="topbar-project">
          <label className="sr-only" htmlFor="topbar-project-select">
            Project
          </label>
          <select
            id="topbar-project-select"
            className="select-input"
            value={selectedProjectId}
            disabled={activeProjects.length === 0}
            onChange={(e) => {
              const nextId = e.target.value;
              if (nextId) {
                // A failure shows in the open tool's notice; the switch itself stays quiet.
                void openAndRestore(nextId, activeView).catch(() => undefined);
              }
            }}
          >
            {activeProjects.length === 0 ? (
              <option value="">
                {projectsState.status === "loading"
                  ? "Loading…"
                  : "No projects"}
              </option>
            ) : (
              <>
                {selectedProjectId === "" && (
                  <option value="">Select a project…</option>
                )}
                {activeProjects.map((project) => (
                  <option key={project.id} value={project.id}>
                    {visibleName(project.name)}
                  </option>
                ))}
              </>
            )}
          </select>
        </div>
        {currentProjectState.status === "ready" && (
          <div className="engagement-chips" role="group" aria-label="Engagement">
            {(() => {
              const include = currentProjectState.data.rules.filter((r) => r.rule.action === "include").length;
              const text =
                include > 0
                  ? `Scope: ${include} ${include === 1 ? "target" : "targets"}`
                  : "Scope: no targets yet";
              return (
                <button
                  type="button"
                  className={`engagement-chip ${include > 0 ? "is-on" : "is-warn"}`}
                  aria-label={`${text}. Open Target, Scope`}
                  title="Target, Scope"
                  onClick={() => {
                    setTargetTab("scope");
                    setActiveView("target");
                  }}
                >
                  <Icon name="scope" size={13} />
                  <span>{text}</span>
                </button>
              );
            })()}
            <button
              type="button"
              className={`engagement-chip ${proxyState?.running === true ? "is-live" : ""}`}
              aria-label={`${
                proxyState?.running === true ? `Proxy on ${proxyState.address ?? "127.0.0.1"}` : "Proxy off"
              }. Open Proxy settings`}
              title="Proxy settings"
              onClick={() => {
                setProxyTab("settings");
                setActiveView("proxy");
              }}
            >
              <span className="engagement-dot" aria-hidden="true" />
              <span>
                {proxyState?.running === true
                  ? `Proxy on ${proxyState.address ?? "127.0.0.1"}`
                  : "Proxy off"}
              </span>
            </button>
          </div>
        )}
        <span className="topbar-spacer" />
        <div className="topbar-group">
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Go to… (Ctrl+K)"
            onClick={() => setPaletteOpen(true)}
          >
            <Icon name="search" size={13} />
            <span className="kbd">Ctrl K</span>
          </button>
          <button
            type="button"
            className="aelo-toggle"
            aria-pressed={aeloOpen}
            aria-label={aeloLabel}
            title={aeloLabel}
            onClick={() => setAeloOpen((open) => !open)}
          >
            <AeloMascot
              mood={
                aeloPending > 0
                  ? "curious"
                  : aeloOpen
                    ? "content"
                    : proxyState?.running === true
                      ? "focused"
                      : "idle"
              }
              size={24}
            />
            <span>Aelo</span>
            {aeloPending > 0 && (
              <span className="aelo-toggle-count" aria-hidden="true">
                {aeloPending}
              </span>
            )}
            <span className="kbd">Ctrl L</span>
          </button>
        </div>
      </header>

      <div className="rail">
      <nav className="rail-tools" aria-label="Tools" aria-orientation="vertical">
        {tools.map((tab, index) => (
          <Fragment key={tab.view}>
            {tab.group === true && (
              <span className="tabbar-sep" aria-hidden="true" />
            )}
            <button
              type="button"
              className="tool-tab"
              data-tool={tab.view}
              title={
                tab.disabled
                  ? `${tab.label}: open a project first`
                  : index < 9
                    ? `${tab.label} (Ctrl+${index + 1})`
                    : tab.label
              }
              aria-keyshortcuts={index < 9 ? `Control+${index + 1}` : undefined}
              aria-current={activeView === tab.view ? "page" : undefined}
              // One tab stop: the open tool, or the first one when none is shown.
              tabIndex={
                activeView === tab.view ||
                (!tools.some((t) => t.view === activeView && !t.disabled) && index === 0)
                  ? 0
                  : -1
              }
              disabled={tab.disabled}
              onClick={() => setActiveView(tab.view)}
              onKeyDown={(e) => {
                const enabled = tools.filter((t) => !t.disabled);
                const at = enabled.findIndex((t) => t.view === tab.view);
                let next: (typeof tools)[number] | undefined;
                if (e.key === "ArrowDown" || e.key === "ArrowRight") next = enabled[(at + 1) % enabled.length];
                else if (e.key === "ArrowUp" || e.key === "ArrowLeft")
                  next = enabled[(at - 1 + enabled.length) % enabled.length];
                else if (e.key === "Home") next = enabled[0];
                else if (e.key === "End") next = enabled[enabled.length - 1];
                else return;
                e.preventDefault();
                const el = e.currentTarget.parentElement?.querySelector<HTMLButtonElement>(
                  `[data-tool="${next?.view ?? ""}"]`,
                );
                el?.focus();
              }}
            >
              <Icon name={tab.icon} />
              <span className="nav-text">{tab.label}</span>
            </button>
          </Fragment>
        ))}
      </nav>
        <div className="rail-foot">
          <button
            type="button"
            className="tool-tab"
            aria-pressed={prefs.railCollapsed}
            title={prefs.railCollapsed ? "Show tool names" : "Show icons only"}
            onClick={() => setPreference("railCollapsed", !prefs.railCollapsed)}
          >
            <Icon name="sidebar" />
            <span className="nav-text">{prefs.railCollapsed ? "Show tool names" : "Icons only"}</span>
          </button>
        </div>
      </div>

      <main
        ref={setMain}
        tabIndex={-1}
        className="main-pane"
        data-work={workWidth ?? undefined}
        data-layout={layoutFor(activeView, activeView === "proxy" ? proxyTab : activeView === "target" ? targetTab : undefined)}
        data-ws={workspace || proxyLayout ? "true" : undefined}
      >
        {startupError !== null && (
          <div className="notice notice-error section-alert" role="alert">
            <span
              className="status-mark status-mark-error"
              aria-hidden="true"
            />
            <span>{startupError}</span>
          </div>
        )}
        {scopeGate !== null && (
          <ScopeGateNotice
            kind={scopeGate}
            tool={TOOL_TABS.find((t) => t.view === activeView)?.label ?? "this tool"}
            workspace={workspace || proxyLayout}
            onAddTargets={() => {
              setTargetTab("scope");
              setActiveView("target");
            }}
          />
        )}
        {scopeGate === null &&
          proxyState?.running === true &&
          proxyState.ca_needed &&
          ((activeView === "proxy" && proxyTab !== "settings") ||
            activeView === "logger" ||
            activeView === "dashboard" ||
            (activeView === "target" && targetTab === "sitemap")) && (
            <CertificateNotice
              key={currentProjectId ?? ""}
              workspace={workspace || proxyLayout}
              onReady={() => setProxyNudge((n) => n + 1)}
              onOpenSettings={() => {
                setProxyTab("settings");
                setActiveView("proxy");
              }}
            />
          )}
        {renderMainView()}
        {currentProject !== null && (
          <div className="ws-keep" hidden={activeView !== "repeater"}>
            <RepeaterView
              key={currentProject.id}
              projectId={currentProject.id}
              visible={activeView === "repeater"}
              incoming={repeaterIncoming}
              onIncomingTaken={handleIncomingTaken}
            />
          </div>
        )}
        <div hidden={activeView !== "decoder"}>
          <DecoderView />
        </div>
        <div hidden={activeView !== "comparer"}>
          <ComparerView items={comparerItems} onChange={setComparerItems} />
        </div>
        {currentProject !== null && (
          <div hidden={activeView !== "access"}>
            <AccessView
              key={currentProject.id}
              projectId={currentProject.id}
              queue={
                accessQueue.projectId === currentProject.id
                  ? accessQueue.items
                  : []
              }
              onQueueChange={(items) =>
                setAccessQueue({ projectId: currentProject.id, items })
              }
            />
          </div>
        )}
        {currentProject !== null && (
          <div hidden={activeView !== "session"}>
            <SessionView
              key={currentProject.id}
              projectId={currentProject.id}
              visible={activeView === "session"}
            />
          </div>
        )}
        {currentProject !== null && (
          <div hidden={activeView !== "intruder"}>
            <IntruderView
              key={currentProject.id}
              projectId={currentProject.id}
              seed={
                intruderSeed !== null && intruderSeed.projectId === currentProject.id
                  ? intruderSeed.seed
                  : null
              }
            />
          </div>
        )}
        {currentProject !== null && (
          <div hidden={activeView !== "scanner"}>
            <ScannerView
              key={currentProject.id}
              projectId={currentProject.id}
              projectName={currentProject.name}
              oobFindingsSeq={collaborator.state.findingsSeq}
              seed={
                scannerSeed !== null && scannerSeed.projectId === currentProject.id
                  ? scannerSeed
                  : null
              }
            />
          </div>
        )}
        {currentProject !== null && (
          <div hidden={activeView !== "crawl"}>
            <CrawlView key={currentProject.id} projectId={currentProject.id} />
          </div>
        )}
        {currentProject !== null && (
          <div hidden={activeView !== "sequencer"}>
            <SequencerView
              key={currentProject.id}
              projectId={currentProject.id}
              seed={
                sequencerSeed !== null && sequencerSeed.projectId === currentProject.id
                  ? sequencerSeed.seed
                  : null
              }
            />
          </div>
        )}
        {currentProject !== null && (
          <div hidden={activeView !== "organizer"}>
            <OrganizerView
              key={currentProject.id}
              projectId={currentProject.id}
              visible={activeView === "organizer"}
            />
          </div>
        )}
      </main>

      {aeloOpen && (
        <AeloChatProvider projectId={currentProjectId} value={aeloChat}>
        <div className="aelo-dock">
        <AeloResize />
        <AeloPanel
          key={currentProjectId ?? "none"}
          projectId={currentProjectId}
          projectName={currentProject?.name ?? null}
          tool={activeView}
          onClose={() => {
            setAeloOpen(false);
            mainRef.current?.focus();
          }}
        />
        </div>
        </AeloChatProvider>
      )}

      <footer className="status-bar" aria-label="Status">
        <div className="status-bar-group">
          {renderStatusBarBridge(bridgeState)}
          <span className="status-bar-item status-bar-project">
            <span>Project:</span>
            <span>{statusBarProjectName}</span>
          </span>
          {currentProjectState.status === "ready" && (
            <span className="status-bar-item">
              <span>
                Scope:{" "}
                {(() => {
                  const include = currentProjectState.data.rules.filter(
                    (r) => r.rule.action === "include",
                  ).length;
                  const exclude = currentProjectState.data.rules.length - include;
                  if (include === 0) return "no targets yet";
                  return `${include} included${exclude > 0 ? `, ${exclude} excluded` : ""}`;
                })()}
              </span>
            </span>
          )}
          {hasOpenProject && collaboratorStatus !== null && (
            <span
              className={`status-bar-item${collaborator.state.problem !== null || collaborator.state.settingsProblem !== null ? " status-error" : ""}`}
            >
              <span>{collaboratorStatus}</span>
            </span>
          )}
          {aeloPending > 0 && (
            <span className="status-bar-item">
              <span>
                Aelo: {aeloPending} {aeloPending === 1 ? "action waits" : "actions wait"} for approval
              </span>
            </span>
          )}
          {hasOpenProject && (
            <span className="status-bar-item">
              <span
                className={`status-mark ${proxyState?.running === true ? "status-mark-listening" : "status-mark-disabled"}`}
                aria-hidden="true"
              />
              <span>
                Proxy:{" "}
                {proxyState?.running === true ? (
                  <span className="mono">{proxyState.address}</span>
                ) : (
                  "Stopped"
                )}
                {proxyState?.running === true &&
                  (proxyState.intercept_requests ||
                    proxyState.intercept_responses) &&
                  ` · intercept on, ${proxyState.held} held`}
              </span>
            </span>
          )}
        </div>
        <span className="status-bar-item">
          {appInfoState.status === "ready" && (
            <span className="mono">v{appInfoState.data.version}</span>
          )}
          {appInfoState.status === "loading" && <span>Version: Loading…</span>}
          {appInfoState.status === "error" && (
            <span className="status-error">Version: Unavailable</span>
          )}
        </span>
      </footer>

      {paletteOpen && (
        <CommandPalette
          items={paletteItems}
          extra={historySearchItem}
          search={searchHistoryMatches}
          onClose={() => setPaletteOpen(false)}
          onPick={pickPalette}
        />
      )}
      {sheetOpen && <ShortcutSheet onClose={() => setSheetOpen(false)} />}
      {whatsNew === "show" && !paletteOpen && !sheetOpen && (
        <WhatsNewSheet
          onClose={() => {
            markWhatsNewSeen();
            setWhatsNew("hidden");
          }}
        />
      )}
      <ToastRegion />
    </div>
  );
}
