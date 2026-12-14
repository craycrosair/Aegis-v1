// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useCallback, useEffect, useRef, useState } from "react";
import {
  agentBridgeStatus,
  appInfo,
  projectCreate,
  projectDelete,
  projectLastOpened,
  projectList,
  projectOpen,
  projectRename,
  projectSetArchived,
  projectSetSettings,
  proxyStatus,
  proxyStop,
  scopeAddRule,
  scopeRemoveRule,
} from "./api";
import type { AegisError } from "./bindings/AegisError";
import type { AppInfo } from "./bindings/AppInfo";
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
import { PrefsProvider, usePrefs } from "./ui/prefs";
import { HistoryView } from "./tools/HistoryView";
import { InterceptView } from "./tools/InterceptView";
import { ProxyView } from "./tools/ProxyView";
import { RepeaterView } from "./tools/RepeaterView";
import { ClaudeCodeView } from "./views/ClaudeCodeView";
import { OnboardingView } from "./views/OnboardingView";
import { OverviewView } from "./views/OverviewView";
import { ProjectsView } from "./views/ProjectsView";
import { ScopeView } from "./views/ScopeView";
import { SettingsView } from "./views/SettingsView";

export type ViewId =
  | "overview"
  | "proxy"
  | "intercept"
  | "history"
  | "repeater"
  | "scope"
  | "settings"
  | "projects"
  | "claude-code";

interface NavEntry {
  view: ViewId;
  label: string;
  icon: IconName;
  needsProject?: boolean;
}

const NAV_GROUPS: Array<{ label: string; items: NavEntry[] }> = [
  {
    label: "Project",
    items: [
      { view: "overview", label: "Overview", icon: "dashboard" },
      { view: "scope", label: "Scope", icon: "scope", needsProject: true },
      { view: "settings", label: "Settings", icon: "settings", needsProject: true },
    ],
  },
  {
    label: "Tools",
    items: [
      { view: "proxy", label: "Proxy", icon: "proxy", needsProject: true },
      { view: "intercept", label: "Intercept", icon: "target", needsProject: true },
      { view: "history", label: "History", icon: "history", needsProject: true },
      { view: "repeater", label: "Repeater", icon: "repeater", needsProject: true },
    ],
  },
  {
    label: "Aegis",
    items: [
      { view: "projects", label: "Projects", icon: "projects" },
      { view: "claude-code", label: "Claude Code", icon: "agent" },
    ],
  },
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

/** Views that show one project and close when it does. */
const PROJECT_VIEWS: ReadonlySet<ViewId> = new Set<ViewId>([
  "scope",
  "settings",
  "proxy",
  "intercept",
  "history",
  "repeater",
]);

/** Views that fill the main pane edge to edge. */
const WORKSPACE_VIEWS: ReadonlySet<ViewId> = new Set<ViewId>(["intercept", "history", "repeater"]);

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

export function formatError(err: unknown): string {
  if (isAegisError(err)) {
    return err.code ? `${err.message} (${err.code})` : err.message;
  }
  if (err instanceof Error) {
    return err.message || "Unknown error";
  }
  if (typeof err === "string" && err.length > 0) {
    return err;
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

interface AppProps {
  /** What the startup screen already fetched, so it is not asked for again. */
  initial?: { info: AppInfo; bridge: LoadState<BridgeStatus> };
}

export default function App(props: AppProps) {
  return (
    <PrefsProvider>
      <AppShell {...props} />
    </PrefsProvider>
  );
}

function AppShell({ initial }: AppProps) {
  const { mode, setMode } = usePrefs();
  const [collapsed, setCollapsed] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  // Counts destinations picked in the palette; the palette closes, so focus moves to the new page.
  const [pickedTick, setPickedTick] = useState(0);
  useEffect(() => {
    if (pickedTick > 0) mainRef.current?.focus();
  }, [pickedTick]);
  const [onboarding, setOnboarding] = useState(false);
  const onboardingDecidedRef = useRef(false);
  const prefetched = initial !== undefined;
  const [activeView, setActiveView] = useState<ViewId>("overview");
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
  const [repeaterIncoming, setRepeaterIncoming] = useState<RepeaterTabView | null>(null);
  const [proxyPoll, setProxyPoll] = useState<{ id: ProjectId; status: ProxyStatus | null } | null>(
    null,
  );

  const mountedRef = useRef(true);
  const projectRequestSeqRef = useRef(0);
  const listRequestSeqRef = useRef(0);
  const activeProjectIdRef = useRef<ProjectId | null>(null);
  const userSelectedRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const openProjectById = useCallback(
    async (id: ProjectId, fromUser = false): Promise<void> => {
      if (fromUser) {
        userSelectedRef.current = true;
      }
      const seq = ++projectRequestSeqRef.current;
      const previous = activeProjectIdRef.current;
      activeProjectIdRef.current = id;
      // Only the project on screen records traffic.
      if (previous !== null && previous !== id) {
        proxyStop(previous).catch((err: unknown) => {
          if (mountedRef.current) {
            setStartupError(`The previous project's proxy could not be stopped: ${formatError(err)}`);
          }
        });
      }
      setRepeaterIncoming(null);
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
    },
    [],
  );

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
          if (!onboardingDecidedRef.current) {
            onboardingDecidedRef.current = true;
            setOnboarding(projects.length === 0);
          }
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
        if (cancelled || lastId === null || userSelectedRef.current) {
          return;
        }
        void openProjectById(lastId, false).catch(() => undefined);
      },
      (err: unknown) => {
        if (!cancelled && !userSelectedRef.current) {
          setStartupError(formatError(err));
        }
      },
    );

    return () => {
      cancelled = true;
    };
  }, [openProjectById]);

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

  const handleOnboardingCreate = useCallback(
    async (name: string): Promise<ProjectId> => {
      const created = await projectCreate(name);
      if (mountedRef.current) {
        setProjectsState((prev) => ({
          status: "ready",
          data: sortProjects([
            ...(prev.status === "ready" ? prev.data : []).filter((p) => p.id !== created.id),
            created,
          ]),
        }));
      }
      await openProjectById(created.id, true);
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
        userSelectedRef.current = true;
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
        userSelectedRef.current = true;
        projectRequestSeqRef.current += 1;
        activeProjectIdRef.current = null;
        setCurrentProjectState({ status: "none" });
        setActiveView((prev) => (PROJECT_VIEWS.has(prev) ? "projects" : prev));
      }
    },
    [],
  );

  const handleRenameProject = useCallback(async (id: ProjectId, name: string) => {
    const seqAtStart = projectRequestSeqRef.current;
    await projectRename(id, name);
    if (!mountedRef.current) return;
    const trimmed = name.trim();
    setProjectsState((prev) =>
      prev.status === "ready"
        ? {
            status: "ready",
            data: sortProjects(
              prev.data.map((p) => (p.id === id ? { ...p, name: trimmed } : p)),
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
  }, []);

  const handleSaveSettings = useCallback(
    async (id: ProjectId, settings: ProjectSettings) => {
      const seqAtStart = projectRequestSeqRef.current;
      await projectSetSettings(id, settings);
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

  const handleRemoveRule = useCallback(async (id: ProjectId, ruleId: number) => {
    const seqAtStart = projectRequestSeqRef.current;
    const updated = await scopeRemoveRule(id, ruleId);
    if (
      !mountedRef.current ||
      seqAtStart !== projectRequestSeqRef.current ||
      activeProjectIdRef.current !== id
    ) {
      return;
    }
    setCurrentProjectState({ status: "ready", data: updated });
  }, []);

  const currentProjectId =
    currentProjectState.status === "ready"
      ? currentProjectState.data.project.id
      : null;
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
  }, [currentProjectId]);

  const proxyState = proxyPoll !== null && proxyPoll.id === currentProjectId ? proxyPoll.status : null;

  const handleSendToRepeater = useCallback((tab: RepeaterTabView) => {
    setRepeaterIncoming(tab);
    setActiveView("repeater");
  }, []);
  const handleIncomingTaken = useCallback(() => setRepeaterIncoming(null), []);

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
      return currentProjectState.data.project.name;
    }
    if (currentProjectState.status === "loading") {
      if (projectsState.status === "ready") {
        const match = projectsState.data.find(
          (p) => p.id === currentProjectState.projectId,
        );
        if (match) return match.name;
      }
      return "Opening…";
    }
    return "No project";
  })();

  const hasOpenProject = currentProjectState.status === "ready";

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "b") {
        event.preventDefault();
        setCollapsed((c) => !c);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const paletteItems: PaletteItem[] = NAV_GROUPS.flatMap((g) =>
    g.items.map((i) => ({
      id: i.view,
      label: i.label,
      icon: i.icon,
      hint: g.label,
      disabled: i.needsProject === true && !hasOpenProject,
    })),
  );

  const renderMainView = () => {
    if (activeView === "claude-code") {
      return <ClaudeCodeView />;
    }
    if (activeView === "projects") {
      return (
        <ProjectsView
          projectsState={projectsState}
          currentProjectId={currentProjectId}
          openingProjectId={openingProjectId}
          onCreate={handleCreateProject}
          onOpen={(id) => openProjectById(id, true)}
          onRestore={(id) => handleArchiveProject(id, false)}
          onDelete={handleDeleteProject}
        />
      );
    }
    if (PROJECT_VIEWS.has(activeView) && currentProjectState.status !== "ready") {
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
              <span className="status-mark status-mark-error" aria-hidden="true" />
              <span>Failed to open project: {currentProjectState.message}</span>
            </div>
          </div>
        );
      }
    }
    if (currentProjectState.status === "ready") {
      const projectId = currentProjectState.data.project.id;
      if (activeView === "proxy") {
        return <ProxyView key={projectId} projectId={projectId} />;
      }
      if (activeView === "intercept") {
        return (
          <InterceptView
            key={projectId}
            projectId={projectId}
            onOpenProxy={() => setActiveView("proxy")}
          />
        );
      }
      if (activeView === "history") {
        return (
          <HistoryView key={projectId} projectId={projectId} onSendToRepeater={handleSendToRepeater} />
        );
      }
      if (activeView === "repeater") {
        return (
          <RepeaterView
            key={projectId}
            projectId={projectId}
            incoming={repeaterIncoming}
            onIncomingTaken={handleIncomingTaken}
          />
        );
      }
    }
    if (activeView === "scope") {
      if (currentProjectState.status === "ready") {
        return (
          <ScopeView
            key={currentProjectState.data.project.id}
            detail={currentProjectState.data}
            onAddRule={handleAddRule}
            onRemoveRule={handleRemoveRule}
          />
        );
      }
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
              <span className="status-mark status-mark-error" aria-hidden="true" />
              <span>Failed to open project: {currentProjectState.message}</span>
            </div>
          </div>
        );
      }
    }
    if (activeView === "settings") {
      if (currentProjectState.status === "ready") {
        return (
          <SettingsView
            key={currentProjectState.data.project.id}
            detail={currentProjectState.data}
            onSaveSettings={handleSaveSettings}
            onRename={handleRenameProject}
            onArchive={(id) => handleArchiveProject(id, true)}
            appInfoState={appInfoState}
            bridgeState={bridgeState}
            onNavigate={setActiveView}
          />
        );
      }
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
              <span className="status-mark status-mark-error" aria-hidden="true" />
              <span>Failed to open project: {currentProjectState.message}</span>
            </div>
          </div>
        );
      }
    }
    return (
      <OverviewView
        appInfoState={appInfoState}
        bridgeState={bridgeState}
        currentProjectState={currentProjectState}
        onGoToProjects={() => setActiveView("projects")}
        onNavigate={setActiveView}
        setup={
          onboarding && activeView === "overview" ? (
            <OnboardingView
              onCreate={handleOnboardingCreate}
              onAddRule={handleAddRule}
              onFinish={() => setOnboarding(false)}
            />
          ) : undefined
        }
      />
    );
  };

  return (
    <div className="app-shell" data-collapsed={collapsed}>
      <header className="topbar">
        <div className="brand">Aegis</div>
        <span className="topbar-divider" aria-hidden="true" />
        <div className="topbar-project">
          <label className="sr-only" htmlFor="sidebar-project-select">
            Project
          </label>
          <select
            id="sidebar-project-select"
            className="select-input"
            value={selectedProjectId}
            disabled={activeProjects.length === 0}
            onChange={(e) => {
              const nextId = e.target.value;
              if (nextId) {
                void openProjectById(nextId, true).catch(() => undefined);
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
                    {project.name}
                  </option>
                ))}
              </>
            )}
          </select>
        </div>
        <span className="topbar-spacer" />
        <div className="topbar-group">
          <div className="segmented" role="group" aria-label="Interface level">
            <button type="button" aria-pressed={mode === "guided"} onClick={() => setMode("guided")}>
              Guided
            </button>
            <button type="button" aria-pressed={mode === "expert"} onClick={() => setMode("expert")}>
              Expert
            </button>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Go to… (Ctrl+K)"
            onClick={() => setPaletteOpen(true)}
          >
            <Icon name="search" size={13} />
            <span className="kbd">Ctrl K</span>
          </button>
        </div>
      </header>

      <aside className="sidebar">
        <nav aria-label="Primary">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <div className="nav-group-label">{group.label}</div>
              {group.items.map((item) => (
                <button
                  key={item.view}
                  type="button"
                  className="nav-item"
                  title={collapsed ? item.label : undefined}
                  aria-current={activeView === item.view ? "page" : undefined}
                  disabled={item.needsProject === true && !hasOpenProject}
                  onClick={() => setActiveView(item.view)}
                >
                  <Icon name={item.icon} />
                  <span className="nav-text">{item.label}</span>
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <button
            type="button"
            className="nav-item"
            onClick={() => setCollapsed((c) => !c)}
          >
            <Icon name="sidebar" />
            <span className="nav-text">{collapsed ? "Expand sidebar" : "Collapse sidebar"}</span>
          </button>
        </div>
      </aside>

      <main
        ref={mainRef}
        tabIndex={-1}
        className="main-pane"
        data-ws={WORKSPACE_VIEWS.has(activeView) && hasOpenProject ? "true" : undefined}
      >
        {startupError !== null && (
          <div className="notice notice-error section-alert" role="alert">
            <span className="status-mark status-mark-error" aria-hidden="true" />
            <span>{startupError}</span>
          </div>
        )}
        {renderMainView()}
      </main>

      <footer className="status-bar" aria-label="Status">
        <div className="status-bar-group">
          {renderStatusBarBridge(bridgeState)}
          <span className="status-bar-item status-bar-project">
            <span>Project:</span>
            <span>{statusBarProjectName}</span>
          </span>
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
                  (proxyState.intercept_requests || proxyState.intercept_responses) &&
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
          onClose={() => setPaletteOpen(false)}
          onPick={(id) => {
            setActiveView(id as ViewId);
            setPaletteOpen(false);
            setPickedTick((n) => n + 1);
          }}
        />
      )}
    </div>
  );
}
