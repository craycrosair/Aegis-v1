// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, within, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Project } from "../bindings/Project";
import { StartView } from "./StartView";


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

  it("creates the first project with its target in one form and lands on traffic", async () => {
    const props = setup([]);
    expect(screen.getByRole("heading", { name: "Start your first engagement" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Back" })).toBeNull();
    // No field is pre-filled or shows sample data.
    for (const field of screen.getAllByRole("textbox")) {
      expect((field as HTMLInputElement).value).toBe("");
      expect((field as HTMLInputElement).placeholder).toBe("");
    }
    fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Gamma" } });
    fireEvent.change(screen.getByLabelText("Target you are authorised to test"), {
      target: { value: "https://shop.test:8443/api" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Start/ }));
    await waitFor(() => expect(props.onStarted).toHaveBeenCalledWith("traffic"));
    expect(props.onCreate).toHaveBeenCalledWith("Gamma");
    expect(props.onAddRule).toHaveBeenCalledWith(A.id, {
      action: "include",
      scheme: "https",
      host_kind: "exact",
      host: "shop.test",
      port: 8443,
      path_prefix: "/api",
      allow_private: false,
      note: null,
    });
  });

  it("offers the optional setup from the same form", async () => {
    const props = setup([]);
    fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Gamma" } });
    fireEvent.click(screen.getByRole("button", { name: "Set up step by step" }));
    await waitFor(() => expect(props.onStarted).toHaveBeenCalledWith("setup"));
  });

  it("creates a project without a target and lands on its scope", async () => {
    const props = setup([]);
    fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Gamma" } });
    fireEvent.click(screen.getByRole("button", { name: /Start/ }));
    await waitFor(() => expect(props.onStarted).toHaveBeenCalledWith("scope"));
    expect(props.onAddRule).not.toHaveBeenCalled();
  });

  it("says what is wrong with a target before creating anything", () => {
    const props = setup([]);
    fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Gamma" } });
    fireEvent.change(screen.getByLabelText("Target you are authorised to test"), {
      target: { value: "ftp://files.test" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Start/ }));
    expect(screen.getByRole("alert").textContent).toContain("Only http and https targets can be tested.");
    expect(props.onCreate).not.toHaveBeenCalled();
  });

  it("goes back from New engagement without creating anything", () => {
    const props = setup([A]);
    fireEvent.click(screen.getByRole("button", { name: /New project/ }));
    expect(screen.getByRole("heading", { name: "New engagement" })).toBeTruthy();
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
