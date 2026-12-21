// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Ctrl+Enter runs each tool's main action from the field being edited.
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { crawlRun, intruderRun, sequencerRun } from "../api";
import { CrawlView } from "./CrawlView";
import { IntruderView } from "./IntruderView";
import { SequencerView } from "./SequencerView";

vi.mock("../api", () => ({
  crawlRun: vi.fn(() => new Promise(() => undefined)),
  crawlCancel: vi.fn(() => Promise.resolve()),
  intruderRun: vi.fn(() => new Promise(() => undefined)),
  intruderCancel: vi.fn(() => Promise.resolve()),
  intruderPreview: vi.fn(() => Promise.resolve({ total: 0 })),
  sequencerRun: vi.fn(() => new Promise(() => undefined)),
  sequencerCancel: vi.fn(() => Promise.resolve()),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const ctrlEnter = (el: Element) => fireEvent.keyDown(el, { key: "Enter", ctrlKey: true });

describe("Ctrl+Enter runs the main action", () => {
  it("starts a crawl from the seed field", async () => {
    render(<CrawlView projectId="p1" />);
    const seeds = screen.getByLabelText(/Seed URLs/);
    ctrlEnter(seeds);
    await waitFor(() => expect(crawlRun).toHaveBeenCalledTimes(1));
    // While it runs, the key does not start a second one.
    ctrlEnter(seeds);
    expect(crawlRun).toHaveBeenCalledTimes(1);
  });

  it("starts a Sequencer collection only once its form is complete", async () => {
    render(<SequencerView projectId="p1" />);
    const host = screen.getByLabelText("Target host");
    ctrlEnter(host);
    expect(sequencerRun).not.toHaveBeenCalled();
    fireEvent.change(host, { target: { value: "app.test" } });
    fireEvent.change(screen.getByLabelText("Base request"), { target: { value: "GET / HTTP/1.1\r\nHost: app.test\r\n\r\n" } });
    fireEvent.change(screen.getByLabelText("Cookie name"), { target: { value: "sid" } });
    ctrlEnter(host);
    await waitFor(() => expect(sequencerRun).toHaveBeenCalledTimes(1));
  });

  it("starts an Intruder attack, or says what is missing", async () => {
    render(<IntruderView projectId="p1" seed={null} />);
    ctrlEnter(screen.getByLabelText("Request template"));
    // An empty template is refused in words, and nothing is sent.
    expect(intruderRun).not.toHaveBeenCalled();
    expect((await screen.findByRole("status")).textContent).not.toBe("");
  });

  it("keeps Enter in the payload list and gives the editors room", () => {
    render(<IntruderView projectId="p1" seed={null} />);
    const list = screen.getAllByLabelText("Items (one per line)")[0] as HTMLTextAreaElement;
    fireEvent.change(list, { target: { value: "admin\n" } });
    // The new line stays, ready for the next item.
    expect(list.value).toBe("admin\n");
    fireEvent.change(list, { target: { value: "admin\nroot" } });
    expect(list.value).toBe("admin\nroot");
    expect(list.rows).toBeGreaterThanOrEqual(8);
    expect((screen.getByLabelText("Request template") as HTMLTextAreaElement).rows).toBeGreaterThanOrEqual(10);
  });

  it("gives Sequencer's base request ten lines", () => {
    render(<SequencerView projectId="p1" />);
    expect((screen.getByLabelText("Base request") as HTMLTextAreaElement).rows).toBeGreaterThanOrEqual(10);
  });

  it("lists the key in the shortcut registry", async () => {
    const { SHORTCUTS } = await import("../ui/shortcuts");
    expect(SHORTCUTS.find((s) => s.id === "run")?.keys).toEqual(["Ctrl Enter"]);
  });
});
