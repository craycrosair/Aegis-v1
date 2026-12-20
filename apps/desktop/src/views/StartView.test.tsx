// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { cleanup, within, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Project } from "../bindings/Project";
import { StartView } from "./StartView";

vi.mock("../api", () => ({ scopeCheck: vi.fn() }));

const A: Project = { id: "00000000-0000-4000-8000-00000000000a", name: "Alpha", created_at: 1, archived: false };
const B: Project = { id: "00000000-0000-4000-8000-00000000000b", name: "Beta", created_at: 2, archived: false };
const OLD: Project = { id: "00000000-0000-4000-8000-00000000000c", name: "Old", created_at: 3, archived: true };

function setup(projects: Project[], lastOpened: string | null = null) {
  const props = {
    projectsState: { status: "ready" as const, data: projects },
    lastOpened,
    openingProjectId: null,
    onOpen: vi.fn(() => Promise.resolve()),
    onCreate: vi.fn(() => Promise.resolve(A.id)),
    onAddRule: vi.fn(() => Promise.resolve()),
    onStarted: vi.fn(),
    onSkip: vi.fn(),
    version: "0.3.0",
  };
  render(<StartView {...props} />);
  return props;
}

afterEach(cleanup);

describe("StartView", () => {
  it("offers the last project and lists the others, newest first, without archived ones", async () => {
    const props = setup([A, B, OLD], A.id);
    // The project list, not the list of what Aegis holds to above it.
    const projects = screen
      .getAllByRole("list")
      .find((l) => l.getAttribute("aria-label") !== "What Aegis holds to") as HTMLElement;
    const names = within(projects).getAllByRole("listitem").map((li) => li.textContent ?? "");
    expect(names[0]).toContain("Beta");
    expect(names[1]).toContain("Alpha");
    expect(screen.queryByText("Old")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Continue with Alpha" }));
    await waitFor(() => expect(props.onStarted).toHaveBeenCalledTimes(1));
    expect(props.onOpen).toHaveBeenCalledWith(A.id);
  });

  it("stays on the start screen and says why when a project cannot be opened", async () => {
    const props = setup([A]);
    props.onOpen.mockRejectedValueOnce({ code: "io", message: "database is locked" });
    fireEvent.click(screen.getByRole("button", { name: "Open Alpha" }));
    expect((await screen.findByRole("alert")).textContent).toContain("database is locked (io)");
    expect(props.onStarted).not.toHaveBeenCalled();
  });

  it("creates the first project and starts once it exists", async () => {
    const props = setup([]);
    expect(screen.getByRole("heading", { name: "Create your first project" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Back" })).toBeNull();
    fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Gamma" } });
    fireEvent.click(screen.getByRole("button", { name: /Create project/ }));
    await waitFor(() => expect(props.onCreate).toHaveBeenCalledWith("Gamma"));
    fireEvent.click(await screen.findByRole("button", { name: "Finish without a target" }));
    expect(props.onStarted).toHaveBeenCalledTimes(1);
  });

  it("goes back from New project without creating anything", () => {
    const props = setup([A]);
    fireEvent.click(screen.getByRole("button", { name: /New project/ }));
    expect(screen.getByRole("heading", { name: "New project" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(props.onCreate).not.toHaveBeenCalled();
    expect(props.onStarted).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Open Alpha" })).toBeTruthy();
  });

  it("can continue without a project", () => {
    const props = setup([A]);
    fireEvent.click(screen.getByRole("button", { name: "Continue without a project" }));
    expect(props.onSkip).toHaveBeenCalledTimes(1);
    expect(screen.getByText("v0.3.0")).toBeTruthy();
  });
});
