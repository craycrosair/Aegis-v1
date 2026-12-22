// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { wsMessages, wsReplayClose, wsReplayOpen, wsReplaySend, wsReplayStatus } from "../api";
import type { WsMessageView } from "../bindings/WsMessageView";
import type { WsReplayView } from "../bindings/WsReplayView";
import { keyboardProblems } from "../test/keyboardAudit";
import { WsTab, draftOf } from "./WsReplay";

vi.mock("../api", () => ({
  wsMessages: vi.fn(),
  wsReplayOpen: vi.fn(),
  wsReplaySend: vi.fn(),
  wsReplayStatus: vi.fn(),
  wsReplayClose: vi.fn(),
}));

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

const OPEN: WsReplayView = {
  replay: 3,
  source_exchange: 42,
  exchange_id: 99,
  status: 101,
  open: true,
  ended: null,
};

function pages(byExchange: Record<number, WsMessageView[]>) {
  vi.mocked(wsMessages).mockImplementation((_p, exchange) =>
    Promise.resolve({ messages: byExchange[exchange] ?? [], next: null, total: (byExchange[exchange] ?? []).length }),
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("draftOf", () => {
  it("keeps text as text and anything else as Base64", () => {
    expect(draftOf(msg({}), 1)).toEqual({ kind: "text", data: '{"op":"hello"}', nonce: 1 });
    expect(draftOf(msg({ kind: "binary", text: null, base64: "/wA=" }), 2)).toEqual({
      kind: "binary",
      data: "/wA=",
      nonce: 2,
    });
  });
});

describe("WebSocket replay", () => {
  it("opens a replay, takes a recorded message, sends it and lists both directions live", async () => {
    pages({
      42: [msg({ id: 7 })],
      99: [msg({ id: 20 }), msg({ id: 21, from_client: false, text: '{"op":"welcome"}' })],
    });
    vi.mocked(wsReplayOpen).mockResolvedValue(OPEN);
    vi.mocked(wsReplaySend).mockResolvedValue(OPEN);
    vi.mocked(wsReplayStatus).mockResolvedValue(OPEN);
    vi.mocked(wsReplayClose).mockResolvedValue({ ...OPEN, open: false, ended: "closed by you" });

    render(<WsTab projectId="p1" exchangeId={42} />);
    expect(await screen.findByText("1 message recorded")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(await screen.findByText("Connected (handshake answered 101)")).toBeTruthy();
    expect(wsReplayOpen).toHaveBeenCalledWith("p1", 42);

    // The replay's own messages, named as sent and received.
    expect(await screen.findByText("Sent")).toBeTruthy();
    expect(screen.getByText("Received")).toBeTruthy();
    expect(wsMessages).toHaveBeenCalledWith("p1", 99, null, 500);
    expect(keyboardProblems(document.body)).toEqual([]);

    // A recorded message goes into the editor, then out.
    fireEvent.keyDown(screen.getByRole("region", { name: "WebSocket messages" }), { key: "Home" });
    fireEvent.click(screen.getByRole("button", { name: "Use in replay" }));
    const editor = screen.getByRole("textbox", { name: "Message to send" }) as HTMLTextAreaElement;
    expect(editor.value).toBe('{"op":"hello"}');
    fireEvent.change(editor, { target: { value: '{"op":"edited"}' } });
    fireEvent.keyDown(editor, { key: "Enter", ctrlKey: true });
    await waitFor(() =>
      expect(wsReplaySend).toHaveBeenCalledWith("p1", 3, { binary: false, data: '{"op":"edited"}' }),
    );

    // Live: new messages are asked for after the last one shown.
    await waitFor(() => expect(wsMessages).toHaveBeenCalledWith("p1", 99, 21, 500), { timeout: 3000 });

    fireEvent.click(screen.getByRole("button", { name: "Close connection" }));
    expect(await screen.findByText("Closed: closed by you")).toBeTruthy();
    expect(wsReplayClose).toHaveBeenCalledWith("p1", 3);
    expect((screen.getByRole("button", { name: "Send" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("sends once while a send is running, however often Ctrl+Enter is pressed (U-30)", async () => {
    pages({ 42: [], 99: [] });
    vi.mocked(wsReplayOpen).mockResolvedValue(OPEN);
    vi.mocked(wsReplayStatus).mockResolvedValue(OPEN);
    let done: () => void = () => undefined;
    vi.mocked(wsReplaySend).mockClear();
    vi.mocked(wsReplaySend).mockImplementation(() => new Promise((resolve) => (done = () => resolve(OPEN))));
    render(<WsTab projectId="p1" exchangeId={42} />);
    fireEvent.click(await screen.findByRole("button", { name: "Replay" }));
    await screen.findByText("Connected (handshake answered 101)");
    const editor = screen.getByRole("textbox", { name: "Message to send" });
    fireEvent.change(editor, { target: { value: "pay" } });
    for (let i = 0; i < 3; i++) fireEvent.keyDown(editor, { key: "Enter", ctrlKey: true });
    expect(wsReplaySend).toHaveBeenCalledTimes(1);
    done();
    await waitFor(() => expect((screen.getByRole("button", { name: "Send" }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.keyDown(editor, { key: "Enter", ctrlKey: true });
    expect(wsReplaySend).toHaveBeenCalledTimes(2);
  });

  it("says why a handshake was refused and offers to reconnect", async () => {
    pages({ 42: [] });
    vi.mocked(wsReplayOpen).mockResolvedValue({
      ...OPEN,
      status: 403,
      open: false,
      ended: "the server answered 403 Forbidden, not 101 Switching Protocols to WebSocket",
    });
    render(<WsTab projectId="p1" exchangeId={42} />);
    fireEvent.click(await screen.findByRole("button", { name: "Replay" }));
    expect(await screen.findByText(/Closed: the server answered 403 Forbidden/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Send" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Reconnect" }));
    await waitFor(() => expect(wsReplayOpen).toHaveBeenCalledTimes(2));
  });

  it("notices when the server or a scope change ends the connection, and closes it when left", async () => {
    pages({ 42: [], 99: [] });
    vi.mocked(wsReplayOpen).mockResolvedValue(OPEN);
    vi.mocked(wsReplayStatus).mockResolvedValue({
      ...OPEN,
      open: false,
      ended: "the server closed the connection (code 1001)",
    });
    render(<WsTab projectId="p1" exchangeId={42} />);
    fireEvent.click(await screen.findByRole("button", { name: "Replay" }));
    expect(
      await screen.findByText("Closed: the server closed the connection (code 1001)", undefined, {
        timeout: 3000,
      }),
    ).toBeTruthy();
    cleanup();
    // Already ended: leaving sends no close.
    expect(wsReplayClose).not.toHaveBeenCalled();
  });

  it("closes an open replay when the panel is left", async () => {
    pages({ 42: [], 99: [] });
    vi.mocked(wsReplayOpen).mockResolvedValue(OPEN);
    vi.mocked(wsReplayStatus).mockResolvedValue(OPEN);
    vi.mocked(wsReplayClose).mockResolvedValue({ ...OPEN, open: false, ended: "closed by you" });
    render(<WsTab projectId="p1" exchangeId={42} />);
    fireEvent.click(await screen.findByRole("button", { name: "Replay" }));
    await screen.findByText("Connected (handshake answered 101)");
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    await waitFor(() => expect(wsReplayClose).toHaveBeenCalledWith("p1", 3));
    expect(screen.getByRole("button", { name: "Replay" })).toBeTruthy();
  });
});
