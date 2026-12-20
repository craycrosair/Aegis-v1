// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { wsMessages } from "../api";
import type { WsMessageView } from "../bindings/WsMessageView";
import { keyboardProblems } from "../test/keyboardAudit";
import { WsMessages, messageFlags, preview } from "./WsMessages";

vi.mock("../api", () => ({ wsMessages: vi.fn() }));

function msg(over: Partial<WsMessageView>): WsMessageView {
  return {
    id: 1,
    from_client: true,
    kind: "text",
    text: '{"op":"hello"}',
    base64: null,
    close_code: null,
    size: 14,
    kept: 14,
    truncated: false,
    compressed: false,
    inflate_failed: false,
    lost_before: 0,
    at: 0,
    ...over,
  };
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("WebSocket message helpers", () => {
  it("shows hidden characters in a message as escapes", () => {
    expect(preview(msg({ text: "ok\u202e\u200b" }))).toBe("ok\\u{202E}\\u{200B}");
  });

  it("previews text, close frames and binary", () => {
    expect(preview(msg({}))).toBe('{"op":"hello"}');
    expect(preview(msg({ kind: "close", close_code: 1000, text: "bye" }))).toBe("code 1000: bye");
    expect(preview(msg({ kind: "binary", text: null, base64: "/wA=", size: 2 }))).toBe("2 B binary");
  });

  it("names compression, cuts and gaps", () => {
    expect(messageFlags(msg({}))).toEqual([]);
    expect(
      messageFlags(msg({ compressed: true, truncated: true, kept: 1024, size: 4096, lost_before: 3 })),
    ).toEqual(["compressed", "kept 1.0 KB of 4.0 KB", "3 earlier messages not recorded"]);
  });
});

describe("WsMessages", () => {
  it("lists the messages and shows the one picked in full", async () => {
    vi.mocked(wsMessages).mockResolvedValue({
      messages: [msg({ id: 7 }), msg({ id: 8, from_client: false, text: '{"op":"welcome"}' })],
      next: null,
      total: 2,
    });
    render(<WsMessages projectId="p1" exchangeId={42} />);
    expect(await screen.findByText("2 messages recorded")).toBeTruthy();
    expect(wsMessages).toHaveBeenCalledWith("p1", 42, null, 500);
    expect(screen.getByText("To server")).toBeTruthy();
    expect(screen.getByText("To browser")).toBeTruthy();
    const list = screen.getByRole("region", { name: "WebSocket messages" });
    fireEvent.keyDown(list, { key: "End" });
    const detail = screen.getByRole("region", { name: "Selected message" });
    expect(detail.textContent).toContain('{"op":"welcome"}');
    expect(detail.textContent).toContain("Server to browser");
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("loads the next page after the last message", async () => {
    vi.mocked(wsMessages)
      .mockResolvedValueOnce({ messages: [msg({ id: 3 })], next: 3, total: 2 })
      .mockResolvedValueOnce({ messages: [msg({ id: 4 })], next: null, total: 2 });
    render(<WsMessages projectId="p1" exchangeId={42} />);
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    await waitFor(() => expect(wsMessages).toHaveBeenLastCalledWith("p1", 42, 3, 500));
    await waitFor(() => expect(document.querySelectorAll("[data-row]")).toHaveLength(2));
  });

  it("says plainly when nothing was recorded", async () => {
    vi.mocked(wsMessages).mockResolvedValue({ messages: [], next: null, total: 0 });
    render(<WsMessages projectId="p1" exchangeId={42} />);
    expect(await screen.findByRole("heading", { name: "No messages recorded" })).toBeTruthy();
  });
});
