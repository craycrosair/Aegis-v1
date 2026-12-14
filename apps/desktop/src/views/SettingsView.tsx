// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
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
import { AiModelsManager } from "../kiro/AiModelsManager";
import "./settings/settings.css";

interface SettingsViewProps {
  detail: ProjectDetail;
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

  const filteredSections = filterSettingsSections(query);
  const activeSection =
    SETTINGS_SECTIONS.find((section) => section.id === selectedId) ??
    SETTINGS_SECTIONS[0];

  const handleSearchChange = (nextQuery: string) => {
    setQuery(nextQuery);
    if (nextQuery.trim() !== "") {
      const firstMatch = filterSettingsSections(nextQuery)[0];
      if (firstMatch !== undefined) {
        setSelectedId(firstMatch.id);
      }
    }
  };

  const renderSection = (id: SettingsSectionId) => {
    switch (id) {
      case "general":
        return <GeneralSection />;
      case "kiro":
        return <AiModelsManager />;
      case "project":
        return <ProjectSection detail={detail} onRename={onRename} />;
      case "limits":
        return (
          <LimitsSection detail={detail} onSaveSettings={onSaveSettings} />
        );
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
        <h1>Settings — {detail.project.name}</h1>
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
