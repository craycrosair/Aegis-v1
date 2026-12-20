// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// A keyboard and naming audit for a rendered screen, used by the unit tests
// (docs/design/QUALITY_GATE.md, Keyboard column). It reports:
// - a control with no accessible name;
// - an enabled control that Tab cannot reach and that is not part of a group
//   moved by arrow keys (tabs, a tool bar, a menu, a list) with one tab stop;
// - a positive tabindex, which breaks the reading order;
// - an element that reacts to a mouse click but is neither a control nor a row
//   of a table that moves by the keyboard.
// It sees what is rendered, so it checks the states a test puts the screen in.

const CONTROL = [
  "button",
  "a[href]",
  "input:not([type=hidden])",
  "select",
  "textarea",
  "summary",
  '[contenteditable="true"]',
  '[role="button"]',
  '[role="link"]',
  '[role="tab"]',
  '[role="menuitem"]',
  '[role="option"]',
  '[role="checkbox"]',
  '[role="radio"]',
  '[role="switch"]',
  '[role="slider"]',
  '[role="treeitem"]',
  '[role="separator"][tabindex]',
].join(",");

const ROVING_GROUP =
  '[role="tablist"],[role="toolbar"],[role="menu"],[role="listbox"],[role="radiogroup"],[role="tree"],[role="grid"],nav';

function shown(el: Element): boolean {
  return el.closest("[hidden],[aria-hidden='true'],[inert]") === null;
}

function disabled(el: Element): boolean {
  return (el as HTMLButtonElement).disabled === true || el.getAttribute("aria-disabled") === "true";
}

function textOf(ids: string, doc: Document): string {
  return ids
    .split(/\s+/)
    .map((id) => doc.getElementById(id)?.textContent ?? "")
    .join(" ")
    .trim();
}

/** A plain accessible name: enough to tell whether a control has one. */
export function accessibleName(el: Element): string {
  const doc = el.ownerDocument;
  const labelledBy = el.getAttribute("aria-labelledby");
  if (labelledBy) {
    const t = textOf(labelledBy, doc);
    if (t) return t;
  }
  const label = el.getAttribute("aria-label")?.trim();
  if (label) return label;
  if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) {
    const viaFor = el.id ? doc.querySelector(`label[for="${CSS.escape(el.id)}"]`)?.textContent?.trim() : "";
    if (viaFor) return viaFor;
    const wrapping = el.closest("label")?.textContent?.trim();
    if (wrapping) return wrapping;
    if (el instanceof HTMLInputElement && ["submit", "button", "reset"].includes(el.type) && el.value) {
      return el.value;
    }
  }
  const title = el.getAttribute("title")?.trim();
  const text = el.textContent?.trim() ?? "";
  return text || title || "";
}

function reachable(el: HTMLElement): boolean {
  if (el.tabIndex >= 0) return true;
  // An open menu or list moves focus among its items itself; its opener is
  // checked as a control of its own.
  if (el.matches('[role="menuitem"],[role="option"]') && el.closest('[role="menu"],[role="listbox"]') !== null) {
    return true;
  }
  const group = el.closest(ROVING_GROUP);
  if (group === null) return false;
  return Array.from(group.querySelectorAll<HTMLElement>(CONTROL)).some(
    (x) => x.tabIndex === 0 && shown(x),
  );
}

function clickHandler(el: Element): boolean {
  const key = Object.keys(el).find((k) => k.startsWith("__reactProps$"));
  if (key === undefined) return false;
  const props = (el as unknown as Record<string, Record<string, unknown> | undefined>)[key];
  return typeof props?.onClick === "function" || typeof props?.onDoubleClick === "function";
}

function describe(el: Element): string {
  const name = accessibleName(el).replace(/\s+/g, " ").slice(0, 40);
  const role = el.getAttribute("role");
  return `<${el.tagName.toLowerCase()}${role ? ` role=${role}` : ""}> "${name}"`;
}

export function keyboardProblems(root: ParentNode): string[] {
  const problems: string[] = [];
  for (const el of Array.from(root.querySelectorAll<HTMLElement>(CONTROL))) {
    if (!shown(el)) continue;
    if (accessibleName(el) === "") problems.push(`no name: ${describe(el)}`);
    if (!disabled(el) && !reachable(el)) problems.push(`not reachable by keyboard: ${describe(el)}`);
  }
  for (const el of Array.from(root.querySelectorAll<HTMLElement>("[tabindex]"))) {
    if (el.tabIndex > 0 && shown(el)) problems.push(`positive tabindex: ${describe(el)}`);
  }
  for (const el of Array.from(root.querySelectorAll<HTMLElement>("*"))) {
    if (!shown(el) || el.matches(CONTROL) || el.matches("label")) continue;
    if (!clickHandler(el)) continue;
    // A row of a table that moves with the arrow keys (DataTable, VirtualTable).
    if (el.matches("tr") && el.closest('[role="region"][tabindex="0"]') !== null) continue;
    // A focusable region whose own key handler does the same as its click.
    if (el.tabIndex >= 0) continue;
    problems.push(`mouse only: ${describe(el)}`);
  }
  return problems;
}
