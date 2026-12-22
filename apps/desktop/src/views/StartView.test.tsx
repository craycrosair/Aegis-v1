// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, within, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ImportedProject } from "../bindings/ImportedProject";
import type { Project } from "../bindings/Project";
import { BROUGHT } from "../test/imported";
import { keyboardProblems } from "../test/keyboardAudit";
import { ToastRegion, clearToasts } from "../ui/toast";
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
    onRename: vi.fn(() => Promise.resolve()),
    onAddRule: vi.fn(() => Promise.resolve()),
    onImportArchive: vi.fn((): Promise<ImportedProject | null> => Promise.resolve(null)),
    onStarted: vi.fn(),
    onSkip: vi.fn(),
    version: "0.3.0",
  };
  render(<StartView {...props} />);
  return props;
}

afterEach(() => {
  cleanup();
  clearToasts();
});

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

  it("goes on with the same project after the scope refuses its target (U-15)", async () => {
    const props = setup([]);
    props.onAddRule.mockRejectedValueOnce({ code: "invalid_input", message: "that covers a public suffix" } as never);
    fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Client B" } });
    fireEvent.change(screen.getByLabelText("Target you are authorised to test"), { target: { value: "*.co.uk" } });
    fireEvent.click(screen.getByRole("button", { name: /Start/ }));
    expect((await screen.findByRole("alert")).textContent).toContain("that covers a public suffix");
    expect(props.onStarted).not.toHaveBeenCalled();

    // The form is still there with what was typed; the name can change too.
    fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Client C" } });
    fireEvent.change(screen.getByLabelText("Target you are authorised to test"), { target: { value: "shop.co.uk" } });
    fireEvent.click(screen.getByRole("button", { name: /Start/ }));
    await waitFor(() => expect(props.onStarted).toHaveBeenCalledWith("traffic"));
    expect(props.onCreate).toHaveBeenCalledTimes(1);
    expect(props.onRename).toHaveBeenCalledWith(A.id, "Client C");
    expect(props.onAddRule).toHaveBeenLastCalledWith(A.id, expect.objectContaining({ host: "shop.co.uk" }));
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

  describe("importing a project archive", () => {
    const IMPORTED: ImportedProject = {
      ...BROUGHT,
      project: { id: "00000000-0000-4000-8000-00000000000d", name: "Lab copy", created_at: 4, archived: false },
    };

    it("asks for the passphrase first, shows what the archive brought, then opens the project", async () => {
      const props = setup([A]);
      render(<ToastRegion />);
      fireEvent.click(screen.getByRole("button", { name: "Import archive" }));
      expect(screen.getByRole("heading", { name: "Import project archive" })).toBeTruthy();
      const pass = screen.getByLabelText("Archive passphrase") as HTMLInputElement;
      expect(pass.type).toBe("password");
      expect(pass.value).toBe("");
      expect(document.activeElement).toBe(pass);
      expect(keyboardProblems(document.body)).toEqual([]);

      // No passphrase: the dialog is not opened.
      fireEvent.click(screen.getByRole("button", { name: "Choose archive…" }));
      expect(screen.getByRole("alert").textContent).toContain("Enter the passphrase");
      expect(props.onImportArchive).not.toHaveBeenCalled();

      // Cancelling the file dialog says nothing and stays put.
      fireEvent.change(pass, { target: { value: "correct horse battery" } });
      fireEvent.click(screen.getByRole("button", { name: "Choose archive…" }));
      await waitFor(() => expect(props.onImportArchive).toHaveBeenCalledWith("correct horse battery"));
      await waitFor(() => expect((screen.getByRole("button", { name: "Choose archive…" }) as HTMLButtonElement).disabled).toBe(false));
      expect(screen.queryByRole("alert")).toBeNull();
      expect(props.onStarted).not.toHaveBeenCalled();

      props.onImportArchive.mockResolvedValueOnce(IMPORTED);
      fireEvent.click(screen.getByRole("button", { name: "Choose archive…" }));
      // Nothing opens until the operator has seen what came with the archive.
      expect(await screen.findByRole("heading", { name: "Imported Lab copy" })).toBeTruthy();
      expect(screen.getByRole("list", { name: "Upstream proxies" }).textContent).toContain("203.0.113.9:1080");
      expect(props.onOpen).not.toHaveBeenCalled();
      expect(keyboardProblems(document.body)).toEqual([]);
      fireEvent.click(screen.getByRole("button", { name: "Open project" }));
      await waitFor(() => expect(props.onStarted).toHaveBeenCalledWith("traffic"));
      expect(props.onOpen).toHaveBeenCalledWith(IMPORTED.project.id);
      expect(await screen.findByText(/Imported Lab copy\. Secrets kept in the keyring/)).toBeTruthy();
    });

    it("says plainly why a damaged or wrong-passphrase archive was refused, and keeps the field", async () => {
      const props = setup([A]);
      fireEvent.click(screen.getByRole("button", { name: "Import archive" }));
      const pass = screen.getByLabelText("Archive passphrase") as HTMLInputElement;
      fireEvent.change(pass, { target: { value: "not the right one" } });
      props.onImportArchive.mockRejectedValueOnce({
        code: "invalid_input",
        message: "the passphrase is wrong, or this is not an Aegis archive",
      });
      fireEvent.click(screen.getByRole("button", { name: "Choose archive…" }));
      const alert = await screen.findByRole("alert");
      expect(alert.textContent).toContain("Nothing was imported: the passphrase is wrong, or this is not an Aegis archive");
      expect(document.activeElement).toBe(pass);
      expect(pass.value).toBe("not the right one");

      props.onImportArchive.mockRejectedValueOnce({ code: "invalid_input", message: "the archive is damaged or incomplete" });
      fireEvent.click(screen.getByRole("button", { name: "Choose archive…" }));
      await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("damaged or incomplete"));
      expect(props.onStarted).not.toHaveBeenCalled();

      // Back returns to the project list and forgets the passphrase.
      fireEvent.click(screen.getByRole("button", { name: "Back" }));
      fireEvent.click(screen.getByRole("button", { name: "Import archive" }));
      expect((screen.getByLabelText("Archive passphrase") as HTMLInputElement).value).toBe("");
    });

    it("is offered on the first run, beside the first engagement", () => {
      setup([]);
      fireEvent.click(screen.getByRole("button", { name: "Import a project archive" }));
      expect(screen.getByRole("heading", { name: "Import project archive" })).toBeTruthy();
    });

    it("keeps an imported project when it cannot be opened, and says so", async () => {
      const props = setup([A]);
      fireEvent.click(screen.getByRole("button", { name: "Import archive" }));
      fireEvent.change(screen.getByLabelText("Archive passphrase"), { target: { value: "correct horse battery" } });
      props.onImportArchive.mockResolvedValueOnce(IMPORTED);
      props.onOpen.mockRejectedValueOnce({ code: "io", message: "database is locked" });
      fireEvent.click(screen.getByRole("button", { name: "Choose archive…" }));
      fireEvent.click(await screen.findByRole("button", { name: "Open project" }));
      const alert = await screen.findByRole("alert");
      expect(alert.textContent).toContain("Imported Lab copy, but it could not be opened: database is locked");
      expect(props.onStarted).not.toHaveBeenCalled();
    });
  });

  it("is used from the keyboard: Enter starts, Back returns focus to what opened the form", async () => {
    const props = setup([A]);
    const newProject = screen.getByRole("button", { name: "New project" });
    newProject.focus();
    fireEvent.click(newProject);
    const name = screen.getByLabelText("Project name");
    expect(document.activeElement).toBe(name);
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "New project" }));

    fireEvent.click(screen.getByRole("button", { name: "Import archive" }));
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Import archive" }));

    fireEvent.click(screen.getByRole("button", { name: "New project" }));
    fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Gamma" } });
    fireEvent.submit(screen.getByLabelText("Project name").closest("form") as HTMLFormElement);
    await waitFor(() => expect(props.onCreate).toHaveBeenCalledWith("Gamma"));
    await waitFor(() => expect(props.onStarted).toHaveBeenCalledWith("scope"));
    expect(keyboardProblems(document.body)).toEqual([]);
  });
});
