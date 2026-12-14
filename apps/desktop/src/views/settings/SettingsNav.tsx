// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { useId, useRef, type KeyboardEvent } from "react";
import { Icon } from "../../ui/Icon";
import type { SettingsSectionDef, SettingsSectionId } from "./sections";

interface SettingsNavProps {
  sections: readonly SettingsSectionDef[];
  selectedId: SettingsSectionId;
  query: string;
  /** Id of the region whose content follows the selection (search selects the first match). */
  contentId: string;
  onSelect: (id: SettingsSectionId) => void;
  onSearchChange: (query: string) => void;
  onClearSearch: () => void;
}

export function SettingsNav({
  sections,
  selectedId,
  query,
  contentId,
  onSelect,
  onSearchChange,
  onClearSearch,
}: SettingsNavProps) {
  const listId = useId();
  const searchId = useId();
  const buttonRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const searchRef = useRef<HTMLInputElement>(null);
  const trimmed = query.trim();
  // One tab stop for the list (roving): the selected section, or the first when search hides it.
  const selectedShown = sections.some((section) => section.id === selectedId);

  const handleKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const last = sections.length - 1;
    if (last < 0) return;
    let next: number;
    if (event.key === "ArrowDown") {
      next = index === last ? 0 : index + 1;
    } else if (event.key === "ArrowUp") {
      next = index === 0 ? last : index - 1;
    } else if (event.key === "Home") {
      next = 0;
    } else if (event.key === "End") {
      next = last;
    } else {
      return;
    }
    event.preventDefault();
    buttonRefs.current[next]?.focus();
  };

  const liveMessage =
    trimmed === ""
      ? ""
      : `${sections.length} ${sections.length === 1 ? "section" : "sections"} shown`;

  return (
    <nav className="settings-nav" aria-label="Settings sections">
      <div className="settings-search-wrap">
        <label className="sr-only" htmlFor={searchId}>
          Search settings
        </label>
        <input
          ref={searchRef}
          id={searchId}
          type="search"
          className="text-input settings-search"
          placeholder="Search settings"
          aria-controls={`${listId} ${contentId}`}
          value={query}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      </div>

      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {liveMessage}
      </div>

      <div id={listId}>
      {sections.length === 0 ? (
        <div className="settings-nav-empty-box">
          <p className="muted settings-nav-empty">No settings match</p>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              onClearSearch();
              searchRef.current?.focus();
            }}
          >
            Clear search
          </button>
        </div>
      ) : (
        <ul className="settings-nav-list">
          {sections.map((section, index) => {
            const active = section.id === selectedId;
            return (
              <li key={section.id}>
                <button
                  ref={(el) => {
                    buttonRefs.current[index] = el;
                  }}
                  type="button"
                  className="settings-nav-item"
                  aria-current={active ? "page" : undefined}
                  tabIndex={active || (!selectedShown && index === 0) ? 0 : -1}
                  onClick={() => onSelect(section.id)}
                  onKeyDown={(e) => handleKeyDown(e, index)}
                >
                  <Icon name={section.icon} />
                  <span className="settings-nav-label">{section.title}</span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
      </div>
    </nav>
  );
}
