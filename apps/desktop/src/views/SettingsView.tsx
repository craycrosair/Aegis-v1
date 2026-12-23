// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useId, useRef, useState } from "react";
import type { LoadState, ViewId } from "../App";
import type { AppInfo } from "../bindings/AppInfo";
import type { BridgeStatus } from "../bindings/BridgeStatus";
import type { ProjectDetail } from "../bindings/ProjectDetail";
import type { ProjectId } from "../bindings/ProjectId";
import type { ProjectSettings } from "../bindings/ProjectSettings";
import { DataSection } from "./settings/DataSystemSections";
import {
  AboutSection,
  AdvancedSection,
} from "./settings/SystemSections";
import {
  GeneralSection,
  ProjectSection,
  ScopeSection,
} from "./settings/GeneralProjectSections";
import { LimitsSection } from "./settings/LimitsSection";
import { UpstreamSection } from "./settings/UpstreamSection";
import {
  SETTINGS_SECTIONS,
  filterSettingsSections,
  type SettingsSectionId,
} from "./settings/sections";
import {
  IntegrationsSection,
  SecuritySection,
} from "./settings/SecurityIntegrationsSections";
import { SettingsNav } from "./settings/SettingsNav";
import { AiModelsManager } from "../aelo/AiModelsManager";
import "./settings/settings.css";
import { ToolbarSection } from "./settings/ToolbarSection";
import { visibleName } from "../tools/text";

/** Sections that belong to the open project; the rest are app-wide. */
const PROJECT_SECTIONS: ReadonlySet<SettingsSectionId> = new Set<SettingsSectionId>([
  "project",
  "limits",
  "upstream",
  "scope",
  "data",
  "advanced",
]);

interface SettingsViewProps {
  /** The open project, or null for the app-wide sections only. */
  detail: ProjectDetail | null;
  onSaveSettings: (
    projectId: ProjectId,
    settings: ProjectSettings,
  ) => Promise<void>;
  onRename: (projectId: ProjectId, name: string) => Promise<void>;
  onArchive: (projectId: ProjectId) => Promise<void>;
  appInfoState: LoadState<AppInfo>;
  bridgeState: LoadState<BridgeStatus>;
  onNavigate: (view: ViewId) => void;
}

export function SettingsView({
  detail,
  onSaveSettings,
  onRename,
  onArchive,
  appInfoState,
  bridgeState,
  onNavigate,
}: SettingsViewProps) {
  const [selectedId, setSelectedId] = useState<SettingsSectionId>("general");
  const [query, setQuery] = useState("");
  const contentId = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);
  // Counts deliberate section choices. Search also changes the selection but must keep focus in the search box.
  const [chosen, setChosen] = useState(0);

  useEffect(() => {
    if (chosen > 0) headingRef.current?.focus();
  }, [chosen]);

  const available = (id: SettingsSectionId) => detail !== null || !PROJECT_SECTIONS.has(id);
  const filteredSections = filterSettingsSections(query).filter((s) => available(s.id));
  const activeSection =
    SETTINGS_SECTIONS.find((section) => section.id === selectedId && available(section.id)) ??
    SETTINGS_SECTIONS[0];

  const handleSearchChange = (nextQuery: string) => {
    setQuery(nextQuery);
    if (nextQuery.trim() !== "") {
      const firstMatch = filterSettingsSections(nextQuery).filter((s) => available(s.id))[0];
      if (firstMatch !== undefined) {
        setSelectedId(firstMatch.id);
      }
    }
  };

  const renderSection = (id: SettingsSectionId) => {
    if (detail === null) {
      switch (id) {
        case "general":
          return <GeneralSection />;
        case "toolbar":
          return <ToolbarSection />;
        case "aelo":
          return <AiModelsManager />;
        case "security":
          return <SecuritySection />;
        case "integrations":
          return <IntegrationsSection bridgeState={bridgeState} onNavigate={onNavigate} />;
        case "about":
          return <AboutSection appInfoState={appInfoState} />;
        default:
          return null;
      }
    }
    switch (id) {
      case "general":
        return <GeneralSection />;
      case "toolbar":
        return <ToolbarSection />;
      case "aelo":
        return <AiModelsManager />;
      case "project":
        return <ProjectSection detail={detail} onRename={onRename} onNavigate={onNavigate} />;
      case "limits":
        return (
          <LimitsSection detail={detail} onSaveSettings={onSaveSettings} />
        );
      case "upstream":
        return <UpstreamSection key={detail.project.id} projectId={detail.project.id} />;
      case "scope":
        return <ScopeSection detail={detail} onNavigate={onNavigate} />;
      case "security":
        return <SecuritySection />;
      case "integrations":
        return (
          <IntegrationsSection
            bridgeState={bridgeState}
            onNavigate={onNavigate}
          />
        );
      case "data":
        return (
          <DataSection
            detail={detail}
            onArchive={onArchive}
            onNavigate={onNavigate}
          />
        );
      case "advanced":
        return (
          <AdvancedSection
            detail={detail}
            appInfoState={appInfoState}
            bridgeState={bridgeState}
          />
        );
      case "about":
        return <AboutSection appInfoState={appInfoState} />;
    }
  };

  if (activeSection === undefined) {
    return null;
  }

  const headingId = `settings-section-${activeSection.id}`;

  return (
    <div className="view-container view-container-wide">
      <header className="view-header">
        <h1>{detail === null ? "Settings" : `Settings — ${visibleName(detail.project.name)}`}</h1>
        {detail === null && (
          <p className="muted">
            No project is open, so only app-wide settings are shown. Open a project for its scope,
            limits and data.
          </p>
        )}
      </header>

      <div className="settings-layout">
        <SettingsNav
          sections={filteredSections}
          selectedId={activeSection.id}
          query={query}
          contentId={contentId}
          onSelect={(id) => {
            setSelectedId(id);
            setChosen((c) => c + 1);
          }}
          onSearchChange={handleSearchChange}
          onClearSearch={() => setQuery("")}
        />

        <div id={contentId} className="settings-content">
          <section className="section" aria-labelledby={headingId}>
            <h2 id={headingId} ref={headingRef} tabIndex={-1} className="settings-section-title">
              {activeSection.title}
            </h2>
            {renderSection(activeSection.id)}
          </section>
        </div>
      </div>
    </div>
  );
}
