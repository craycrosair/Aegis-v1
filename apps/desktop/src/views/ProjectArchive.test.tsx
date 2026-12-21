// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { projectExportArchive, projectImportArchive } from "../api";
import type { Project } from "../bindings/Project";
import { BROUGHT } from "../test/imported";
import { keyboardProblems } from "../test/keyboardAudit";
import { ProjectArchive } from "./ProjectArchive";

vi.mock("../api", () => ({
  projectExportArchive: vi.fn(),
  projectImportArchive: vi.fn(),
}));

const ACME: Project = { id: "p1", name: "acme", created_at: 0, archived: false };
const OLD: Project = { id: "p2", name: "old", created_at: 0, archived: true };

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("ProjectArchive", () => {
  it("saves the current project with a confirmed passphrase", async () => {
    vi.mocked(projectExportArchive).mockResolvedValue("/home/me/acme.aegis-project");
    render(<ProjectArchive projects={[ACME, OLD]} currentProjectId="p1" onImported={() => undefined} />);
    expect(keyboardProblems(document.body)).toEqual([]);
    // Archived projects cannot be opened, so they are not offered.
    expect(screen.queryByRole("option", { name: "old" })).toBeNull();
    const save = screen.getByRole("button", { name: "Save archive…" });

    fireEvent.change(screen.getByLabelText(/^Passphrase \(at least/), { target: { value: "short" } });
    fireEvent.click(save);
    expect((await screen.findByRole("alert")).textContent).toContain("at least 12 characters");
    fireEvent.change(screen.getByLabelText(/^Passphrase \(at least/), { target: { value: "correct horse battery" } });
    fireEvent.change(screen.getByLabelText("Passphrase again"), { target: { value: "correct horse batterx" } });
    fireEvent.click(save);
    expect((await screen.findByRole("alert")).textContent).toContain("differ");
    expect(projectExportArchive).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Passphrase again"), { target: { value: "correct horse battery" } });
    fireEvent.click(save);
    await waitFor(() => expect(projectExportArchive).toHaveBeenCalledWith("p1", "correct horse battery"));
    expect((await screen.findByText(/Saved to \/home\/me\/acme.aegis-project/)).textContent).toContain(
      "Keep the passphrase",
    );
    // The passphrase does not stay in the form.
    expect((screen.getByLabelText(/^Passphrase \(at least/) as HTMLInputElement).value).toBe("");
  });

  it("adds a project from an archive, says what is not in it and lists what it brought", async () => {
    const added: Project = BROUGHT.project;
    vi.mocked(projectImportArchive).mockResolvedValue(BROUGHT);
    const onImported = vi.fn();
    render(<ProjectArchive projects={[ACME]} currentProjectId={null} onImported={onImported} />);
    const choose = screen.getByRole("button", { name: "Choose archive…" });
    fireEvent.click(choose);
    expect((await screen.findByRole("alert")).textContent).toContain("Enter the passphrase");
    fireEvent.change(screen.getByLabelText("Archive passphrase"), { target: { value: "correct horse battery" } });
    fireEvent.click(choose);
    await waitFor(() => expect(onImported).toHaveBeenCalledWith(added));
    expect((await screen.findByText(/Added “acme \(2\)”/)).textContent).toContain("keyring");
    // Before the project is opened, the operator sees where its upstream would send traffic.
    expect(screen.getByRole("list", { name: "Upstream proxies" }).textContent).toContain("203.0.113.9:1080");
  });

  it("shows why an archive was refused, and nothing when the dialog is cancelled", async () => {
    vi.mocked(projectImportArchive).mockResolvedValueOnce(null);
    vi.mocked(projectImportArchive).mockRejectedValueOnce({
      code: "invalid_input",
      message: "the passphrase is wrong, or this is not an Aegis archive",
    });
    const onImported = vi.fn();
    render(<ProjectArchive projects={[]} currentProjectId={null} onImported={onImported} />);
    // No active project: saving is not offered.
    expect((screen.getByRole("button", { name: "Save archive…" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Archive passphrase"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Choose archive…" }));
    await waitFor(() => expect(projectImportArchive).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Choose archive…" }));
    expect((await screen.findByRole("alert")).textContent).toContain("passphrase is wrong");
    expect(onImported).not.toHaveBeenCalled();
  });
});
