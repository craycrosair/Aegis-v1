// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  agentShare,
  agentShared,
  aiActionDecide,
  aiChatGet,
  aiChatSend,
  aiModelSave,
  aiSetCloudAllowed,
  aiSettingsGet,
} from "../api";
import type { AiAction } from "../bindings/AiAction";
import type { ChatView } from "../bindings/ChatView";
import { AiModelsManager } from "./AiModelsManager";
import { KiroFocusProvider, useReportFocus } from "./context";
import { KiroPanel, splitFences } from "./KiroPanel";

vi.mock("../api", () => ({
  agentShare: vi.fn(),
  agentShared: vi.fn(),
  aiActionDecide: vi.fn(),
  aiChatClear: vi.fn(),
  aiChatGet: vi.fn(),
  aiChatSend: vi.fn(),
  aiModelDelete: vi.fn(),
  aiModelSave: vi.fn(),
  aiModelsDiscover: vi.fn(),
  aiSetActive: vi.fn(),
  aiSetCloudAllowed: vi.fn(),
  aiSettingsGet: vi.fn(),
}));

const PROJECT = "00000000-0000-4000-8000-000000000001";

const LOCAL_MODEL = {
  id: "m1",
  name: "Ollama",
  kind: "ollama" as const,
  base_url: "http://127.0.0.1:11434/v1",
  model: "qwen3:14b",
  has_key: false,
  local: true,
};

const ACTION: AiAction = {
  id: 7,
  kind: "send_request",
  title: "GET https://app.test/admin",
  detail: "GET /admin HTTP/1.1\r\nHost: app.test\r\n\r\n",
  digest: "ab".repeat(32),
  state: "pending",
  outcome: null,
  exchange_id: null,
};

function chat(entries: ChatView["entries"] = [], extra: Partial<ChatView> = {}): ChatView {
  return { entries, busy: false, cloud_allowed: false, ...extra };
}

beforeEach(() => {
  vi.mocked(aiSettingsGet).mockResolvedValue({ models: [LOCAL_MODEL], active: "m1" });
  vi.mocked(agentShared).mockResolvedValue(null);
  vi.mocked(aiChatGet).mockResolvedValue(chat());
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("splitFences", () => {
  it("separates fenced code from prose and drops empty parts", () => {
    expect(splitFences("Try this:\n```http\nGET / HTTP/1.1\n```\nThen look.")).toEqual([
      { code: false, text: "Try this:\n" },
      { code: true, text: "GET / HTTP/1.1\n" },
      { code: false, text: "\nThen look." },
    ]);
    expect(splitFences("```\n```")).toEqual([]);
  });

  it("keeps an unclosed fence as text", () => {
    expect(splitFences("```\nopen")).toEqual([{ code: false, text: "```\nopen" }]);
  });
});

describe("KiroPanel", () => {
  it("asks for a project when none is open", async () => {
    render(<KiroPanel projectId={null} projectName={null} tool="decoder" onClose={() => undefined} />);
    expect(await screen.findByText(/Open a project and I can look through its traffic/)).toBeTruthy();
    expect(aiChatGet).not.toHaveBeenCalled();
  });

  it("sends a message with what the open tool reports", async () => {
    vi.mocked(aiChatSend).mockResolvedValue(chat([{ id: 1, role: "user", text: "hi", at: 1, action: null }]));
    function Tool() {
      useReportFocus({ exchange_id: 42 });
      return null;
    }
    render(
      <KiroFocusProvider>
        <Tool />
        <KiroPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />
      </KiroFocusProvider>,
    );
    const input = await screen.findByLabelText("Message Kiro");
    fireEvent.change(input, { target: { value: "What is #42?" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() =>
      expect(aiChatSend).toHaveBeenCalledWith(PROJECT, "What is #42?", {
        tool: "proxy",
        exchange_id: 42,
        request_text: null,
        target: null,
      }),
    );
  });

  it("sends no context when the operator unticks it", async () => {
    vi.mocked(aiChatSend).mockResolvedValue(chat());
    render(<KiroPanel projectId={PROJECT} projectName="Alpha" tool="repeater" onClose={() => undefined} />);
    fireEvent.click(await screen.findByLabelText("Include what is open in Repeater"));
    fireEvent.change(screen.getByLabelText("Message Kiro"), { target: { value: "hello" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(aiChatSend).toHaveBeenCalledWith(PROJECT, "hello", null));
  });

  it("approves an action with the digest it shows", async () => {
    vi.mocked(aiChatGet).mockResolvedValue(
      chat([{ id: 3, role: "kiro", text: "I can send this.", at: 1, action: ACTION }]),
    );
    vi.mocked(aiActionDecide).mockResolvedValue(
      chat([
        {
          id: 3,
          role: "kiro",
          text: "I can send this.",
          at: 1,
          action: { ...ACTION, state: "done", outcome: "200 OK", exchange_id: 9 },
        },
      ]),
    );
    render(<KiroPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    const card = await screen.findByRole("group", { name: "Send request: GET https://app.test/admin" });
    expect(card.textContent).toContain("abababababab");
    fireEvent.click(screen.getByRole("button", { name: "Approve and send" }));
    await waitFor(() => expect(aiActionDecide).toHaveBeenCalledWith(PROJECT, 7, ACTION.digest, true));
    expect(await screen.findByText("Saved in HTTP history as #9.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Approve and send" })).toBeNull();
  });

  it("rejects an action", async () => {
    vi.mocked(aiChatGet).mockResolvedValue(chat([{ id: 3, role: "notice", text: "", at: 1, action: ACTION }]));
    vi.mocked(aiActionDecide).mockResolvedValue(
      chat([{ id: 3, role: "notice", text: "", at: 1, action: { ...ACTION, state: "rejected" } }]),
    );
    render(<KiroPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    fireEvent.click(await screen.findByRole("button", { name: "Reject" }));
    await waitFor(() => expect(aiActionDecide).toHaveBeenCalledWith(PROJECT, 7, ACTION.digest, false));
    expect(await screen.findByText("Rejected")).toBeTruthy();
  });

  it("warns when a cloud model is picked and cloud is off for the project", async () => {
    vi.mocked(aiSettingsGet).mockResolvedValue({
      models: [{ ...LOCAL_MODEL, id: "c1", name: "OpenAI", local: false, has_key: true }],
      active: "c1",
    });
    render(<KiroPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    expect(await screen.findByText("Cloud is off for this project")).toBeTruthy();
  });

  it("turns on cloud and agent sharing for the project from the options", async () => {
    vi.mocked(aiSetCloudAllowed).mockResolvedValue(chat([], { cloud_allowed: true }));
    vi.mocked(agentShare).mockResolvedValue(PROJECT);
    render(<KiroPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    await screen.findByLabelText("Message Kiro");
    fireEvent.click(screen.getByRole("button", { name: "Models and access" }));
    const cloud = screen.getByRole("switch", { name: "Allow cloud models" }) as HTMLInputElement;
    expect(cloud.checked).toBe(false);
    fireEvent.click(cloud);
    await waitFor(() => expect(aiSetCloudAllowed).toHaveBeenCalledWith(PROJECT, true));
    await waitFor(() => expect(cloud.checked).toBe(true));
    fireEvent.click(screen.getByRole("switch", { name: "Share with agents" }));
    await waitFor(() => expect(agentShare).toHaveBeenCalledWith(PROJECT));
  });

  it("closes on Escape", async () => {
    const onClose = vi.fn();
    render(<KiroPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={onClose} />);
    fireEvent.keyDown(await screen.findByLabelText("Message Kiro"), { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("AiModelsManager", () => {
  it("adds a cloud model with its key and never shows the key again", async () => {
    vi.mocked(aiSettingsGet).mockResolvedValue({ models: [], active: null });
    vi.mocked(aiModelSave).mockResolvedValue({
      models: [{ ...LOCAL_MODEL, id: "c1", name: "OpenAI", kind: "openai_compatible", base_url: "https://api.openai.com/v1", model: "gpt-x", local: false, has_key: true }],
      active: "c1",
    });
    render(<AiModelsManager />);
    fireEvent.change(await screen.findByLabelText("Kind of model to add"), { target: { value: "openai" } });
    fireEvent.click(screen.getByRole("button", { name: "Add model" }));
    expect((screen.getByLabelText("Server address") as HTMLInputElement).value).toBe("https://api.openai.com/v1");
    const key = screen.getByLabelText("API key") as HTMLInputElement;
    expect(key.type).toBe("password");
    fireEvent.change(key, { target: { value: "sk-test-123" } });
    fireEvent.change(screen.getByLabelText("Model"), { target: { value: "gpt-x" } });
    fireEvent.click(screen.getByRole("button", { name: "Save model" }));
    await waitFor(() =>
      expect(aiModelSave).toHaveBeenCalledWith({
        id: null,
        name: "OpenAI",
        kind: "openai_compatible",
        base_url: "https://api.openai.com/v1",
        model: "gpt-x",
        api_key: "sk-test-123",
        clear_key: false,
      }),
    );
    expect(await screen.findByText("Key in keyring")).toBeTruthy();
    expect(screen.queryByDisplayValue("sk-test-123")).toBeNull();
  });
});
