// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  agentShare,
  agentShared,
  aiActionDecide,
  aiAgentStop,
  aiAgentSandboxCheck,
  aiChatGet,
  aiChatSend,
  aiChatWatch,
  aiModelSave,
  aiSetActive,
  aiSetCloudAllowed,
  aiSettingsGet,
} from "../api";
import type { AiAction } from "../bindings/AiAction";
import type { ChatView } from "../bindings/ChatView";
import { AiModelsManager } from "./AiModelsManager";
import { AeloFocusProvider, useReportFocus } from "./context";
import { AeloPanel, splitFences } from "./AeloPanel";
import { AeloChatProvider, useWatchedChat } from "./useAeloChat";
import { KeptProvider } from "../tools/kept";
import { keyboardProblems } from "../test/keyboardAudit";

vi.mock("../api", () => ({
  agentShare: vi.fn(),
  agentShared: vi.fn(),
  aiActionDecide: vi.fn(),
  aiAgentStop: vi.fn(),
  aiAgentSandboxCheck: vi.fn(),
  aiChatCancel: vi.fn(),
  aiChatClear: vi.fn(),
  aiChatGet: vi.fn(),
  aiChatSend: vi.fn(),
  // The engine answers a watch only when something changes.
  aiChatWatch: vi.fn(() => new Promise(() => undefined)),
  aiPreviewExchange: vi.fn(),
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
  author: "aelo",
  filled: [],
  route: { way: "direct" },
  scope_revision: 1,
  expires_at: Date.now() + 15 * 60_000,
  state: "pending",
  outcome: null,
  exchange_id: null,
};

function chat(entries: ChatView["entries"] = [], extra: Partial<ChatView> = {}): ChatView {
  const pending = entries.filter((e) => e.action?.state === "pending").length;
  return { entries, busy: false, cloud_allowed: false, revision: 1, pending, agent: null, preparing: null, ...extra };
}

beforeEach(() => {
  vi.mocked(aiSettingsGet).mockResolvedValue({ models: [LOCAL_MODEL], agents: [], active: "m1" });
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

describe("AeloPanel", () => {
  it("says that the chat is gone after a restart, in the empty chat and in its settings", async () => {
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    const log = await screen.findByRole("list", { name: "Conversation" });
    expect(await within(log).findByText(/kept only while Aegis is open.*restart Aegis/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Models and access" }));
    expect(await screen.findByText(/kept only while Aegis is open/)).toBeTruthy();
  });

  it("asks for a project when none is open", async () => {
    render(<AeloPanel projectId={null} projectName={null} tool="decoder" onClose={() => undefined} />);
    expect(await screen.findByText(/Open a project and I can look through its traffic/)).toBeTruthy();
    expect(aiChatGet).not.toHaveBeenCalled();
  });

  it("sends a message with what the open tool reports", async () => {
    vi.mocked(aiChatSend).mockResolvedValue(chat([{ id: 1, role: "user", author: null, text: "hi", at: 1, action: null }]));
    function Tool() {
      useReportFocus({ exchange_id: 42 });
      return null;
    }
    render(
      <AeloFocusProvider>
        <Tool />
        <AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />
      </AeloFocusProvider>,
    );
    const input = await screen.findByLabelText("Message Aelo");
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
    function Tool() {
      useReportFocus({ request_text: "GET / HTTP/1.1" });
      return null;
    }
    render(
      <AeloFocusProvider>
        <Tool />
        <AeloPanel projectId={PROJECT} projectName="Alpha" tool="repeater" onClose={() => undefined} />
      </AeloFocusProvider>,
    );
    fireEvent.click(await screen.findByLabelText("Include what is open in Repeater"));
    fireEvent.change(screen.getByLabelText("Message Aelo"), { target: { value: "hello" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(aiChatSend).toHaveBeenCalledWith(PROJECT, "hello", null));
  });

  it("offers to include what is open only where there is something to include (U-24)", async () => {
    vi.mocked(aiChatSend).mockResolvedValue(chat());
    render(
      <AeloFocusProvider>
        <AeloPanel projectId={PROJECT} projectName="Alpha" tool="scanner" onClose={() => undefined} />
      </AeloFocusProvider>,
    );
    fireEvent.change(await screen.findByLabelText("Message Aelo"), { target: { value: "hello" } });
    expect(screen.queryByText(/Include what is open/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(aiChatSend).toHaveBeenCalledWith(PROJECT, "hello", null));
  });

  it("keeps a half-written message when the panel is closed (U-25)", async () => {
    const page = (open: boolean) => (
      <KeptProvider>
        {open && <AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />}
      </KeptProvider>
    );
    const view = render(page(true));
    fireEvent.change(await screen.findByLabelText("Message Aelo"), { target: { value: "half a thou" } });
    view.rerender(page(false));
    view.rerender(page(true));
    expect(((await screen.findByLabelText("Message Aelo")) as HTMLTextAreaElement).value).toBe("half a thou");
  });

  it("approves an action with the digest it shows", async () => {
    vi.mocked(aiChatGet).mockResolvedValue(
      chat([{ id: 3, role: "aelo", author: null, text: "I can send this.", at: 1, action: ACTION }]),
    );
    vi.mocked(aiActionDecide).mockResolvedValue(
      chat([
        {
          id: 3,
          role: "aelo", author: null,
          text: "I can send this.",
          at: 1,
          action: { ...ACTION, state: "done", outcome: "200 OK", exchange_id: 9 },
        },
      ]),
    );
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    const card = await screen.findByRole("group", { name: "Send request: GET https://app.test/admin" });
    expect(card.textContent).toContain("abababababab");
    fireEvent.click(screen.getByRole("button", { name: "Approve and send" }));
    await waitFor(() => expect(aiActionDecide).toHaveBeenCalledWith(PROJECT, 7, ACTION.digest, true));
    expect(await screen.findByText("Saved in Logger as #9.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Approve and send" })).toBeNull();
  });

  it("treats an approved action that is still being sent as decided", async () => {
    // The engine's state between an approval and its answer.
    const sending = { ...ACTION, state: "sending" as AiAction["state"] };
    vi.mocked(aiChatGet).mockResolvedValue(
      chat([{ id: 3, role: "aelo", author: null, text: "I can send this.", at: 1, action: sending }], { pending: 0 }),
    );
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    const card = await screen.findByRole("group", { name: "Send request: GET https://app.test/admin" });
    expect(card.closest(".aelo-log")).not.toBeNull();
    expect(document.querySelector(".aelo-waiting")).toBeNull();
    expect(within(card).queryAllByRole("button")).toHaveLength(0);
    expect(card.textContent).not.toContain("can be approved until");
    expect(within(card).getByText("Sending")).toBeTruthy();
  });

  it("pins what waits for approval outside the conversation, in the order it came", async () => {
    const waiting = (id: number, title: string) => ({ ...ACTION, id, title, digest: String(id).repeat(64).slice(0, 64) });
    vi.mocked(aiChatGet).mockResolvedValue(
      chat([
        { id: 1, role: "aelo", author: null, text: "Two to check.", at: 1, action: waiting(8, "GET https://app.test/second") },
        { id: 2, role: "aelo", author: null, text: "", at: 2, action: { ...waiting(6, "GET https://app.test/done"), state: "done" } },
        { id: 3, role: "aelo", author: null, text: "", at: 3, action: waiting(7, "GET https://app.test/first") },
        { id: 4, role: "aelo", author: null, text: "More to read.", at: 4, action: null },
      ]),
    );
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    const region = await screen.findByRole("region", { name: "2 actions wait for your approval" });
    const log = screen.getByRole("list", { name: "Conversation" });
    expect(log.contains(region)).toBe(false);
    expect(within(region).getAllByRole("group").map((g) => g.getAttribute("aria-label"))).toEqual([
      "Send request: GET https://app.test/first",
      "Send request: GET https://app.test/second",
    ]);
    // The conversation says where they are, and keeps the card that is decided.
    expect(within(log).queryByRole("button", { name: "Approve and send" })).toBeNull();
    expect(within(log).getAllByText("Send request: waits for your approval below.")).toHaveLength(2);
    expect(within(log).getByRole("group", { name: "Send request: GET https://app.test/done" })).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("rejects an action", async () => {
    vi.mocked(aiChatGet).mockResolvedValue(chat([{ id: 3, role: "notice", author: null, text: "", at: 1, action: ACTION }]));
    vi.mocked(aiActionDecide).mockResolvedValue(
      chat([{ id: 3, role: "notice", author: null, text: "", at: 1, action: { ...ACTION, state: "rejected" } }]),
    );
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    fireEvent.click(await screen.findByRole("button", { name: "Reject" }));
    await waitFor(() => expect(aiActionDecide).toHaveBeenCalledWith(PROJECT, 7, ACTION.digest, false));
    expect(await screen.findByText("Rejected")).toBeTruthy();
  });

  it("warns when a cloud model is picked and cloud is off for the project", async () => {
    vi.mocked(aiSettingsGet).mockResolvedValue({
      models: [{ ...LOCAL_MODEL, id: "c1", name: "OpenAI", local: false, has_key: true }],
      agents: [], active: "c1",
    });
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    expect(await screen.findByText(/^Cloud models are off for this project, so this one will not be asked\./)).toBeTruthy();
  });

  it("says an agent will not start while cloud is off for the project", async () => {
    vi.mocked(aiSettingsGet).mockResolvedValue({
      models: [],
      agents: [{ key: "claude-code", name: "Claude Code", path: "/usr/bin/claude-agent-acp", setup: "", verified: true }],
      active: "agent:claude-code",
    });
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    expect(await screen.findByText(/^Claude Code sends what it reads to its provider, and cloud models are off/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Models and access" }));
    expect(screen.getByText(/your own agents, such as Claude Code, may run here/)).toBeTruthy();
  });

  it("turns on cloud and agent sharing for the project from the options", async () => {
    vi.mocked(aiSetCloudAllowed).mockResolvedValue(chat([], { cloud_allowed: true }));
    vi.mocked(agentShare).mockResolvedValue(PROJECT);
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    await screen.findByLabelText("Message Aelo");
    fireEvent.click(screen.getByRole("button", { name: "Models and access" }));
    const cloud = screen.getByRole("switch", { name: "Allow cloud models" }) as HTMLInputElement;
    expect(cloud.checked).toBe(false);
    fireEvent.click(cloud);
    await waitFor(() => expect(aiSetCloudAllowed).toHaveBeenCalledWith(PROJECT, true));
    await waitFor(() => expect(cloud.checked).toBe(true));
    fireEvent.click(screen.getByRole("switch", { name: "Share with agents" }));
    await waitFor(() => expect(agentShare).toHaveBeenCalledWith(PROJECT));
  });

  it("shows a card the moment it is proposed, with the panel open", async () => {
    let answer: (view: ChatView) => void = () => undefined;
    vi.mocked(aiChatWatch)
      .mockImplementationOnce(() => new Promise<ChatView>((resolve) => (answer = resolve)))
      .mockImplementation(() => new Promise(() => undefined));
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    await screen.findByLabelText("Message Aelo");
    await waitFor(() => expect(aiChatWatch).toHaveBeenCalledWith(PROJECT, 1));
    expect(screen.queryByRole("button", { name: "Approve and send" })).toBeNull();
    answer({
      ...chat([{ id: 4, role: "agent", author: null, text: "An outside agent asks to send this request.", at: 1, action: { ...ACTION, author: "agent" } }]),
      revision: 2,
    });
    expect(await screen.findByRole("button", { name: "Approve and send" })).toBeTruthy();
    expect(screen.getByText("Proposed by an outside agent")).toBeTruthy();
    expect(screen.getByText(/Outside agent\. Its words are its own/)).toBeTruthy();
  });

  it("lists the hidden values Aegis fills in, and shows an expired card without buttons", async () => {
    vi.mocked(aiChatGet).mockResolvedValue(
      chat([
        {
          id: 3,
          role: "aelo", author: null,
          text: "",
          at: 1,
          action: {
            ...ACTION,
            detail: "GET /me HTTP/1.1\r\nCookie: sid={{secret:abcdefghjk}}\r\n\r\n",
            filled: [{ reference: "{{secret:abcdefghjk}}", field: "cookie sid", origin: "https://app.test:443" }],
          },
        },
        { id: 5, role: "aelo", author: null, text: "", at: 2, action: { ...ACTION, id: 8, state: "expired", outcome: "The scope changed after this was proposed, so it can no longer be approved. Nothing was sent." } },
      ]),
    );
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    expect(await screen.findByText(/the cookie sid captured from/)).toBeTruthy();
    expect(screen.getByText("Expired")).toBeTruthy();
    expect(screen.getByText(/scope changed/)).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Approve and send" })).toHaveLength(1);
  });

  it("shows on the card how the request travels, and that a proxy can read plain HTTP", async () => {
    const via = { way: "upstream", name: "jump\u202ehost", kind: "socks5", host: "::1", port: 1080 } as const;
    const filled = [{ reference: "{{secret:abcdefghjk}}", field: "cookie sid", origin: "http://app.test:80" }];
    const entry = (id: number, action: Partial<AiAction>) =>
      ({ id, role: "aelo", author: null, text: "", at: id, action: { ...ACTION, id, title: `card ${id}`, ...action } }) as const;
    vi.mocked(aiChatGet).mockResolvedValue(
      chat([
        entry(1, {}),
        entry(2, { route: { ...via, readable: false } }),
        entry(3, { route: { ...via, readable: true } }),
        entry(4, { route: { ...via, readable: true }, filled }),
        entry(5, { route: null, kind: "add_scope_rule" }),
      ]),
    );
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    const text = async (id: number) => (await screen.findByRole("group", { name: new RegExp(`card ${id}$`) })).textContent;
    expect(await text(1)).toContain("Route: direct, without an upstream proxy.");
    expect(await text(1)).toContain("exactly this request, by this route, in this project");
    expect(await text(2)).toContain("Route: through your upstream proxy jump\\u{202E}host (SOCKS5, [::1]:1080).");
    expect(await text(2)).not.toContain("can read");
    expect(await text(3)).toContain("that proxy can read and change the request and its answer.");
    expect(await text(4)).toContain("its answer, including the hidden values Aegis fills in.");
    expect(await text(5)).not.toContain("oute");
  });

  it("shows direction and invisible characters in a card as visible escapes", async () => {
    vi.mocked(aiChatGet).mockResolvedValue(
      chat([
        {
          id: 3,
          role: "agent", author: null,
          text: "Send this\u202E please",
          at: 1,
          action: {
            ...ACTION,
            author: "agent",
            title: "GET https://app.test/\u202Etxt.nimda",
            detail: "GET /\u202Etxt.nimda HTTP/1.1\r\nX-Saf\u200Be: 1\r\n\r\n",
            filled: [{ reference: "{{secret:abcdefghjk}}", field: "cookie s\u200Bid", origin: "https://app.test:443" }],
          },
        },
      ]),
    );
    const { container } = render(
      <AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />,
    );
    await screen.findByRole("button", { name: "Approve and send" });
    const shown = container.textContent ?? "";
    expect(shown).not.toMatch(/[\u200B\u202E]/);
    expect(screen.getByText("GET https://app.test/\\u{202E}txt.nimda")).toBeTruthy();
    expect(shown).toContain("X-Saf\\u{200B}e: 1");
    expect(shown).toContain("cookie s\\u{200B}id");
    expect(shown).toContain("Send this\\u{202E} please");
  });

  it("offers the operator's agents by their own names, with their state", async () => {
    const agents = [
      { key: "claude-code", name: "Claude Code", path: "/usr/bin/claude-agent-acp", setup: "", verified: true },
      { key: "antigravity", name: "Antigravity", path: "/usr/bin/agy", setup: "", verified: false },
      { key: "codex", name: "Codex", path: null, setup: "Install Codex.", verified: false },
    ];
    vi.mocked(aiSettingsGet).mockResolvedValue({ models: [LOCAL_MODEL], agents, active: "m1" });
    vi.mocked(aiSetActive).mockResolvedValue({ models: [LOCAL_MODEL], agents, active: "agent:claude-code" });
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    const picker = await screen.findByLabelText("Model or agent");
    expect(screen.getByRole("option", { name: "Claude Code" })).toBeTruthy();
    expect(screen.getByRole("option", { name: "Antigravity (not yet verified with Aegis)" })).toBeTruthy();
    expect((screen.getByRole("option", { name: "Codex (not installed)" }) as HTMLOptionElement).disabled).toBe(true);
    fireEvent.change(picker, { target: { value: "agent:claude-code" } });
    await waitFor(() => expect(aiSetActive).toHaveBeenCalledWith("agent:claude-code"));
    expect(await screen.findByText("Claude Code · your agent, in its sandbox")).toBeTruthy();
  });

  it("says each agent's state in words, keeps the unverified warning in view, and frames Aegis's notices", async () => {
    const agents = [
      { key: "claude-code", name: "Claude Code", path: "/usr/bin/claude-agent-acp", setup: "", verified: true },
      { key: "antigravity", name: "Antigravity", path: "/usr/bin/agy", setup: "", verified: false },
      { key: "codex", name: "Codex", path: null, setup: "Install Codex and sign in to it.", verified: false },
    ];
    vi.mocked(aiSettingsGet).mockResolvedValue({ models: [], agents, active: "agent:antigravity" });
    vi.mocked(aiChatGet).mockResolvedValue(
      chat(
        [
          {
            id: 3,
            role: "notice",
            author: null,
            text: "Antigravity has no modes Aegis can set, so it decides for itself when to ask before using its own tools.",
            at: 1,
            action: null,
          },
        ],
        { agent: "Antigravity" },
      ),
    );
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    // Under the picker, in words, not only inside the option's label.
    expect(await screen.findByText("Antigravity is not yet verified with Aegis.")).toBeTruthy();
    const notice = await screen.findByText(/has no modes Aegis can set/);
    expect(notice.closest(".aelo-notice-text")).not.toBeNull();
    expect(screen.getByText("Antigravity is running in its sandbox")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Stop Antigravity" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Models and access" }));
    const list = await screen.findByRole("list", { name: "Your agents" });
    const rows = within(list).getAllByRole("listitem");
    expect(rows.map((r) => r.querySelector(".aelo-agent-state")?.textContent)).toEqual([
      "Found",
      "Not yet verified with Aegis",
      "Not installed",
    ]);
    expect(within(rows[1] as HTMLElement).getByText(/no recorded session with this agent/)).toBeTruthy();
    expect(within(rows[2] as HTMLElement).getByText("Install Codex and sign in to it.")).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("labels a hosted agent's words with its name and stops it", async () => {
    const agents = [
      { key: "claude-code", name: "Claude Code", path: "/usr/bin/claude-agent-acp", setup: "", verified: true },
    ];
    vi.mocked(aiSettingsGet).mockResolvedValue({ models: [], agents, active: "agent:claude-code" });
    vi.mocked(aiChatGet).mockResolvedValue(
      chat([{ id: 2, role: "agent", author: "Claude Code", text: "The login posts to /login.", at: 1, action: null }], {
        agent: "Claude Code",
      }),
    );
    vi.mocked(aiAgentStop).mockResolvedValue(chat([], { agent: null }));
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    expect(await screen.findByText(/^Claude Code\. Its words are its own/)).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: "Stop Claude Code" }));
    await waitFor(() => expect(aiAgentStop).toHaveBeenCalledWith(PROJECT));
  });

  it("closes on Escape", async () => {
    const onClose = vi.fn();
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={onClose} />);
    fireEvent.keyDown(await screen.findByLabelText("Message Aelo"), { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("preparing redaction (re-check W-2)", () => {
  it("shows how far Aegis has got before anything goes to a model or agent", async () => {
    vi.mocked(aiChatGet).mockResolvedValue(chat([], { preparing: { done: 150, total: 4000 } }));
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    expect(await screen.findByText(/preparing this project's redaction: 150 of 4,000/)).toBeTruthy();
    const bar = screen.getByLabelText("Preparing redaction") as HTMLProgressElement;
    expect(bar.value).toBe(150);
    expect(bar.max).toBe(4000);
  });
});

describe("the sandbox check", () => {
  it("runs the check and shows the failing step and its fix", async () => {
    vi.mocked(aiAgentSandboxCheck).mockResolvedValue([
      { label: "bubblewrap is installed", state: "passed", detail: null, fix: null },
      { label: "pasta is installed", state: "failed", detail: "/usr/bin/pasta is missing.", fix: "Install it with: sudo apt install passt" },
      { label: "A sandbox starts", state: "passed", detail: null, fix: null },
      { label: "The sandbox gets its own network", state: "not_run", detail: null, fix: null },
    ]);
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    await screen.findByLabelText("Message Aelo");
    fireEvent.click(screen.getByRole("button", { name: "Models and access" }));
    fireEvent.click(screen.getByRole("button", { name: "Check the sandbox" }));
    expect(await screen.findByText("Install it with: sudo apt install passt")).toBeTruthy();
    expect(screen.getByText(/does not work on this computer yet/)).toBeTruthy();
    expect(screen.getByText("Not run")).toBeTruthy();
    expect(aiAgentSandboxCheck).toHaveBeenCalledTimes(1);
  });

  it("says so when every step passed", async () => {
    vi.mocked(aiAgentSandboxCheck).mockResolvedValue([
      { label: "bubblewrap is installed", state: "passed", detail: null, fix: null },
    ]);
    render(<AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />);
    await screen.findByLabelText("Message Aelo");
    fireEvent.click(screen.getByRole("button", { name: "Models and access" }));
    fireEvent.click(screen.getByRole("button", { name: "Check the sandbox" }));
    expect(await screen.findByText("The sandbox works on this computer.")).toBeTruthy();
  });
});

describe("AiModelsManager", () => {
  it("adds a cloud model with its key and never shows the key again", async () => {
    vi.mocked(aiSettingsGet).mockResolvedValue({ models: [], agents: [], active: null });
    vi.mocked(aiModelSave).mockResolvedValue({
      models: [{ ...LOCAL_MODEL, id: "c1", name: "OpenAI", kind: "openai_compatible", base_url: "https://api.openai.com/v1", model: "gpt-x", local: false, has_key: true }],
      agents: [], active: "c1",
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

describe("AiModelsManager, a moved server (review K-1)", () => {
  it("asks for the key again when the server address moves to another host", async () => {
    const cloud = { ...LOCAL_MODEL, id: "c1", name: "OpenAI", kind: "openai_compatible" as const, base_url: "https://api.openai.com/v1", model: "gpt-x", local: false, has_key: true };
    vi.mocked(aiSettingsGet).mockResolvedValue({ models: [cloud], agents: [], active: "c1" });
    render(<AiModelsManager />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit OpenAI" }));
    const address = screen.getByLabelText("Server address");
    // Another path on the same server keeps the key.
    fireEvent.change(address, { target: { value: "https://api.openai.com/v2" } });
    expect(screen.queryByText(/stored key is not kept/)).toBeNull();
    // Another host does not.
    fireEvent.change(address, { target: { value: "https://elsewhere.example/v1" } });
    expect(screen.getByText(/stored key is not kept/)).toBeTruthy();
    const key = screen.getByLabelText("API key") as HTMLInputElement;
    expect(key.required).toBe(true);
    fireEvent.change(key, { target: { value: "sk-new" } });
    expect(screen.queryByText(/stored key is not kept/)).toBeNull();
  });
});

describe("the watched chat", () => {
  function Shell(props: { open: boolean }) {
    const aelo = useWatchedChat(PROJECT);
    return (
      <>
        <span>pending {aelo.chat?.pending ?? 0}</span>
        {props.open && (
          <AeloChatProvider projectId={PROJECT} value={aelo}>
            <AeloPanel projectId={PROJECT} projectName="Alpha" tool="proxy" onClose={() => undefined} />
          </AeloChatProvider>
        )}
      </>
    );
  }

  it("keeps the pending count while the panel is open, from one watch", async () => {
    vi.mocked(aiChatGet).mockResolvedValue(chat([{ id: 3, role: "aelo", author: null, text: "", at: 1, action: ACTION }]));
    render(<Shell open />);
    expect(await screen.findByText("pending 1")).toBeTruthy();
    expect(await screen.findByRole("button", { name: "Approve and send" })).toBeTruthy();
    // The panel uses the window's chat instead of starting a watch of its own.
    expect(aiChatGet).toHaveBeenCalledTimes(1);
  });
});
