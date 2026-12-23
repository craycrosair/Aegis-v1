// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import App from "./App";
import {
  caStatus,
  projectSummary,
  agentBridgeStatus,
  aiChatGet,
  aiChatWatch,
  appInfo,
  browserOpen,
  browserStatus,
  caCreate,
  historyExchange,
  historyQuery,
  oobPoll,
  oobSettings,
  proxyStart,
  proxyStatus,
  proxyStop,
  projectCreate,
  projectDelete,
  projectLastOpened,
  projectList,
  projectOpen,
  projectRename,
  projectSetArchived,
  projectSetSettings,
  projectVerify,
  scanActive,
  scanFindings,
  scopeAddRule,
  scopeCheck,
  scopeRemoveRule,
} from "./api";
import type { Project } from "./bindings/Project";
import { keyboardProblems } from "./test/keyboardAudit";
import type { ProjectDetail } from "./bindings/ProjectDetail";

vi.mock("./api", () => ({
  DEFAULT_PROXY_PORT: 8080,
  accessRoles: vi.fn(() => Promise.resolve([])),
  sessionCookies: vi.fn(() => Promise.resolve([])),
  sessionMacros: vi.fn(() => Promise.resolve([])),
  sessionRules: vi.fn(() => Promise.resolve([])),
  scanIssueTypes: vi.fn(() => Promise.resolve([])),
  scanOobState: vi.fn(() => Promise.resolve({ on: false, payload_domain: null, reason: "off" })),
  scanFindings: vi.fn(() => Promise.resolve([])),
  scanPassive: vi.fn(() => Promise.resolve([])),
  scanClear: vi.fn(() => Promise.resolve()),
  scanActive: vi.fn(() =>
    Promise.resolve({
      exchanges: 0,
      answered: 0,
      refused: 0,
      failed: 0,
      truncated: false,
      cancelled: false,
      errors: [],
      findings: [],
    oob_planted: 0,
    }),
  ),
  scanCancel: vi.fn(() => Promise.resolve()),
  scanReportSave: vi.fn(() => Promise.resolve("/tmp/aegis-report.html")),
  sequencerRun: vi.fn(() =>
    Promise.resolve({ collected: 0, errors: 0, sample: [], analysis: null, verdict: "", truncated: false }),
  ),
  sequencerCancel: vi.fn(() => Promise.resolve()),
  organizerItems: vi.fn(() => Promise.resolve([])),
  organizerAdd: vi.fn(() => Promise.resolve(null)),
  organizerEdit: vi.fn(() => Promise.resolve(null)),
  organizerRemove: vi.fn(() => Promise.resolve()),
  proxyStatus: vi.fn(() => Promise.resolve({ running: false, address: null, problem: null, intercept_requests: false, intercept_responses: false, intercept_websockets: false, held: 0, ca_needed: false })),
  proxyStart: vi.fn(() => Promise.resolve({ running: true, address: "127.0.0.1:8080", problem: null, intercept_requests: false, intercept_responses: false, intercept_websockets: false, held: 0, ca_needed: false })),
  proxyStop: vi.fn(() => Promise.resolve({ running: false, address: null, problem: null, intercept_requests: false, intercept_responses: false, intercept_websockets: false, held: 0, ca_needed: false })),
  repeaterTabs: vi.fn(() => Promise.resolve([])),
  repeaterSettings: vi.fn(() => Promise.resolve({ follow: "never", cookies: false })),
  repeaterSettingsSet: vi.fn(),
  repeaterFollow: vi.fn(),
  envList: vi.fn(() => Promise.resolve({ active: null, environments: [] })),
  historyQuery: vi.fn(() => Promise.resolve({ rows: [], next: null, total: null })),
  historyExchange: vi.fn(() => new Promise(() => undefined)),
  historyTags: vi.fn(() => Promise.resolve([])),
  siteMap: vi.fn(() => Promise.resolve({ entries: [], truncated: false })),
  matchRules: vi.fn(() => Promise.resolve([])),
  browserStatus: vi.fn(() => Promise.resolve([])),
  caCreate: vi.fn(() =>
    Promise.resolve({ state: "unlocked", protection: "keyring", fingerprint: null, subject: null, not_before: null, not_after: null, root_pem: null }),
  ),
  browserOpen: vi.fn(() => Promise.resolve([])),
  projectSummary: vi.fn(() => Promise.reject({ code: "internal", message: "not mocked" })),
  oobSettings: vi.fn(() => Promise.resolve({ enabled: false, poll_url: "", payload_domain: "", secret_set: false, secret_problem: null })),
  oobInteractions: vi.fn(() => Promise.resolve([])),
  oobSettingsSet: vi.fn(),
  oobPayloadNew: vi.fn(),
  oobPoll: vi.fn(),
  caStatus: vi.fn(() =>
    Promise.resolve({ state: "missing", protection: null, fingerprint: null, subject: null, not_before: null, not_after: null, root_pem: null }),
  ),
  appInfo: vi.fn(),
  agentBridgeStatus: vi.fn(),
  projectList: vi.fn(),
  projectLastOpened: vi.fn(),
  projectCreate: vi.fn(),
  projectOpen: vi.fn(),
  projectRename: vi.fn(),
  projectSetArchived: vi.fn(),
  projectDelete: vi.fn(),
  projectSetSettings: vi.fn(),
  projectVerify: vi.fn(),
  scopeAddRule: vi.fn(),
  scopeRemoveRule: vi.fn(),
  scopeCheck: vi.fn(),
  agentShared: vi.fn(() => Promise.resolve(null)),
  agentShare: vi.fn(() => Promise.resolve(null)),
  aiSettingsGet: vi.fn(() => Promise.resolve({ models: [], agents: [], active: null })),
  aiChatGet: vi.fn(() => Promise.resolve({ entries: [], busy: false, cloud_allowed: false, revision: 1, pending: 0 })),
  aiChatWatch: vi.fn(() => new Promise(() => undefined)),
}));

/** Leaves the start screen with no project open. */
async function startWithoutProject() {
  fireEvent.click(await screen.findByRole("button", { name: "Continue without a project" }));
  await screen.findByText("No project");
}

/** Continues with the last project from the start screen and waits for the tools to open. */
async function continueWith(name: string) {
  fireEvent.click(await screen.findByRole("button", { name: `Continue with ${name}` }));
  await waitFor(() => {
    expect((screen.getByRole("button", { name: "Target" }) as HTMLButtonElement).disabled).toBe(false);
  });
}

const mockAppInfo = vi.mocked(appInfo);
const mockAgentBridgeStatus = vi.mocked(agentBridgeStatus);
const mockProjectList = vi.mocked(projectList);
const mockProjectLastOpened = vi.mocked(projectLastOpened);
const mockProjectCreate = vi.mocked(projectCreate);
const mockProjectOpen = vi.mocked(projectOpen);
const mockProjectRename = vi.mocked(projectRename);
const mockProjectSetArchived = vi.mocked(projectSetArchived);
const mockProjectDelete = vi.mocked(projectDelete);
const mockProjectSetSettings = vi.mocked(projectSetSettings);
const mockScopeAddRule = vi.mocked(scopeAddRule);
const mockScopeRemoveRule = vi.mocked(scopeRemoveRule);
const mockScopeCheck = vi.mocked(scopeCheck);
const mockProjectVerify = vi.mocked(projectVerify);

const PROJECT_A: Project = {
  id: "00000000-0000-4000-8000-000000000001",
  name: "Alpha",
  created_at: 1700000000000,
  archived: false,
};

const PROJECT_B: Project = {
  id: "00000000-0000-4000-8000-000000000002",
  name: "Beta",
  created_at: 1700000001000,
  archived: false,
};

const ARCHIVED_PROJECT: Project = {
  id: "00000000-0000-4000-8000-000000000003",
  name: "Old Target",
  created_at: 1700000002000,
  archived: true,
};

function makeDetail(
  project: Project,
  rules: ProjectDetail["rules"] = [],
): ProjectDetail {
  return {
    project,
    settings: {
      rate_per_sec: 10,
      max_redirects: 5,
      timeout_secs: 30,
    },
    rules,
    scope_revision: 1,
    history_count: 0,
  };
}

describe("Projects and Scope UI", () => {
  beforeEach(() => {
    mockAppInfo.mockResolvedValue({ name: "Aegis", version: "0.1.0" });
    mockAgentBridgeStatus.mockResolvedValue({
      state: "listening",
      detail: null,
    });
    mockProjectList.mockResolvedValue([]);
    mockProjectLastOpened.mockResolvedValue(null);
    mockProjectRename.mockResolvedValue(undefined);
    mockProjectSetArchived.mockResolvedValue(undefined);
    mockProjectDelete.mockResolvedValue(undefined);
    mockProjectSetSettings.mockResolvedValue(undefined);
    mockScopeRemoveRule.mockResolvedValue(makeDetail(PROJECT_A));
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.clearAllMocks();
  });

  it("disables project tools but keeps app-wide Settings when no project is open", async () => {
    render(<App />);
    await startWithoutProject();
    const scopeButton = screen.getByRole("button", {
      name: "Target",
    }) as HTMLButtonElement;
    const settingsButton = screen.getByRole("button", {
      name: "Settings",
    }) as HTMLButtonElement;

    expect(scopeButton.disabled).toBe(true);
    expect(settingsButton.disabled).toBe(false);
    expect(
      screen.getByText(/No project is open/i),
    ).toBeTruthy();

    fireEvent.click(settingsButton);
    expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeTruthy();
    const sections = screen.getByRole("navigation", { name: "Settings sections" });
    expect(within(sections).getByRole("button", { name: "General" })).toBeTruthy();
    expect(within(sections).queryByRole("button", { name: "Data and storage" })).toBeNull();
    expect(within(sections).queryByRole("button", { name: "Scope" })).toBeNull();
  });

  it("creates a project and opens it", async () => {
    mockProjectCreate.mockResolvedValue(PROJECT_A);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));

    render(<App />);
    await startWithoutProject();

    fireEvent.click(screen.getByRole("button", { name: "Projects" }));

    fireEvent.change(screen.getByLabelText("Project name"), {
      target: { value: "Alpha" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    await waitFor(() => {
      expect(mockProjectCreate).toHaveBeenCalledWith("Alpha");
    });

    const openButton = await screen.findByRole("button", { name: "Open Alpha" });
    fireEvent.click(openButton);

    await waitFor(() => {
      expect(mockProjectOpen).toHaveBeenCalledWith(PROJECT_A.id);
    });

    await waitFor(() => {
      expect(
        (screen.getByRole("button", { name: "Target" }) as HTMLButtonElement)
          .disabled,
      ).toBe(false);
    });
    expect(
      (screen.getByRole("button", { name: "Settings" }) as HTMLButtonElement)
        .disabled,
    ).toBe(false);
    expect(
      (screen.getByLabelText("Project") as HTMLSelectElement).value,
    ).toBe(PROJECT_A.id);
  });

  it("polls Collaborator for the open project whichever tool is shown and says how it went in the status bar", async () => {
    const off = { enabled: false, poll_url: "", payload_domain: "", secret_set: false, secret_problem: null };
    vi.mocked(oobSettings).mockResolvedValue({
      enabled: true,
      poll_url: "http://127.0.0.1:8899",
      payload_domain: "cb.example.org",
      secret_set: true,
      secret_problem: null,
    });
    vi.mocked(oobPoll)
      .mockResolvedValueOnce({ added: [], ignored: 0, warnings: [] })
      .mockRejectedValue({ code: "unavailable", message: "connection refused" });
    try {
      mockProjectCreate.mockResolvedValue(PROJECT_A);
      mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
      render(<App />);
      await startWithoutProject();
      expect(oobPoll).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole("button", { name: "Projects" }));
      fireEvent.change(screen.getByLabelText("Project name"), { target: { value: "Alpha" } });
      fireEvent.click(screen.getByRole("button", { name: "Create" }));
      fireEvent.click(await screen.findByRole("button", { name: "Open Alpha" }));
      const status = screen.getByRole("contentinfo", { name: "Status" });
      await waitFor(() => expect(status.textContent).toMatch(/Collaborator: polled at \d\d:\d\d:\d\d/));
      expect(oobPoll).toHaveBeenCalledWith(PROJECT_A.id);
      expect(screen.queryByRole("heading", { name: "Callbacks" })).toBeNull();
    } finally {
      vi.mocked(oobSettings).mockResolvedValue(off);
      vi.mocked(oobPoll).mockReset();
    }
  });

  it("switching projects shows only the new project's rules", async () => {
    const detailA = makeDetail(PROJECT_A, [
      {
        id: 1,
        rule: {
          action: "include",
          scheme: "https",
          host_kind: "exact",
          host: "alpha.example.com",
          port: null,
          path_prefix: null,
          allow_private: false,
          note: null,
        },
      },
    ]);
    const detailB = makeDetail(PROJECT_B, [
      {
        id: 2,
        rule: {
          action: "include",
          scheme: "https",
          host_kind: "exact",
          host: "beta.example.com",
          port: null,
          path_prefix: null,
          allow_private: false,
          note: null,
        },
      },
    ]);

    mockProjectList.mockResolvedValue([PROJECT_A, PROJECT_B]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockImplementation(async (id) =>
      id === PROJECT_A.id ? detailA : detailB,
    );

    render(<App />);
    await continueWith("Alpha");

    fireEvent.click(screen.getByRole("button", { name: "Target" }));
    expect(screen.getByText("alpha.example.com")).toBeTruthy();
    expect(screen.queryByText("beta.example.com")).toBeNull();

    fireEvent.change(screen.getByLabelText("Project"), {
      target: { value: PROJECT_B.id },
    });

    await screen.findByText("beta.example.com");
    expect(screen.queryByText("alpha.example.com")).toBeNull();
  });

  it("ignores a late reply for a previously selected project", async () => {
    let resolveA!: (detail: ProjectDetail) => void;
    const pendingA = new Promise<ProjectDetail>((resolve) => {
      resolveA = resolve;
    });

    const detailA = makeDetail(PROJECT_A, [
      {
        id: 1,
        rule: {
          action: "include",
          scheme: "https",
          host_kind: "exact",
          host: "stale.example.com",
          port: null,
          path_prefix: null,
          allow_private: false,
          note: null,
        },
      },
    ]);
    const detailB = makeDetail(PROJECT_B, [
      {
        id: 2,
        rule: {
          action: "include",
          scheme: "https",
          host_kind: "exact",
          host: "fresh.example.com",
          port: null,
          path_prefix: null,
          allow_private: false,
          note: null,
        },
      },
    ]);

    mockProjectList.mockResolvedValue([PROJECT_A, PROJECT_B]);
    mockProjectLastOpened.mockResolvedValue(null);
    mockProjectOpen.mockImplementation((id) =>
      id === PROJECT_A.id ? pendingA : Promise.resolve(detailB),
    );

    render(<App />);
    await startWithoutProject();

    const projectSelect = screen.getByLabelText("Project") as HTMLSelectElement;
    fireEvent.change(projectSelect, { target: { value: PROJECT_A.id } });
    fireEvent.change(projectSelect, { target: { value: PROJECT_B.id } });

    await waitFor(() => {
      expect(
        (screen.getByRole("button", { name: "Target" }) as HTMLButtonElement)
          .disabled,
      ).toBe(false);
    });
    fireEvent.click(screen.getByRole("button", { name: "Target" }));
    expect(screen.getByText("fresh.example.com")).toBeTruthy();

    await act(async () => {
      resolveA(detailA);
    });

    expect(screen.getByText("fresh.example.com")).toBeTruthy();
    expect(screen.queryByText("stale.example.com")).toBeNull();
    expect(projectSelect.value).toBe(PROJECT_B.id);
  });

  it("sends the exact ScopeRuleInput when adding a rule", async () => {
    const initialDetail = makeDetail(PROJECT_A, []);
    const expectedRule = {
      action: "include" as const,
      scheme: null,
      host_kind: "subdomains" as const,
      host: "example.com",
      port: 8443,
      path_prefix: "/api",
      allow_private: true,
      note: "API scope",
    };
    const updatedDetail = makeDetail(PROJECT_A, [
      { id: 10, rule: expectedRule },
    ]);

    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(initialDetail);
    mockScopeAddRule.mockResolvedValue(updatedDetail);

    render(<App />);
    await continueWith("Alpha");

    fireEvent.click(screen.getByRole("button", { name: "Target" }));

    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "include" },
    });
    fireEvent.change(screen.getByLabelText("Type"), {
      target: { value: "subdomains" },
    });
    fireEvent.change(screen.getByLabelText("Scheme"), {
      target: { value: "" },
    });
    fireEvent.change(screen.getByLabelText("Host"), {
      target: { value: "example.com" },
    });
    fireEvent.change(screen.getByLabelText(/Port/), {
      target: { value: "8443" },
    });
    fireEvent.change(screen.getByLabelText(/Path prefix/), {
      target: { value: "/api" },
    });
    fireEvent.change(screen.getByLabelText(/Note/), {
      target: { value: "API scope" },
    });
    fireEvent.click(
      screen.getByLabelText("Allow private and loopback addresses"),
    );

    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));

    await waitFor(() => {
      expect(mockScopeAddRule).toHaveBeenCalledWith(
        PROJECT_A.id,
        expectedRule,
      );
    });

    expect(await screen.findByText("private allowed")).toBeTruthy();
    expect(screen.getByText("API scope")).toBeTruthy();
  });

  it("shows backend errors from scopeAddRule without validating hosts in TS", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    mockScopeAddRule.mockRejectedValue({
      code: "invalid_input",
      message: "wildcards are not accepted; choose the subdomains rule type",
    });

    render(<App />);
    await continueWith("Alpha");

    fireEvent.click(screen.getByRole("button", { name: "Target" }));
    fireEvent.change(screen.getByLabelText("Host"), {
      target: { value: "*.example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));

    await waitFor(() => {
      expect(mockScopeAddRule).toHaveBeenCalled();
    });

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain(
      "wildcards are not accepted; choose the subdomains rule type",
    );
  });

  it("hides and clears allow_private for exclude rules so allow_private=true cannot be sent", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    mockScopeAddRule.mockResolvedValue(makeDetail(PROJECT_A));

    render(<App />);
    await continueWith("Alpha");

    fireEvent.click(screen.getByRole("button", { name: "Target" }));

    const allowPrivateCheckbox = screen.getByLabelText(
      "Allow private and loopback addresses",
    ) as HTMLInputElement;
    fireEvent.click(allowPrivateCheckbox);
    expect(allowPrivateCheckbox.checked).toBe(true);

    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "exclude" },
    });

    expect(
      screen.queryByLabelText("Allow private and loopback addresses"),
    ).toBeNull();

    fireEvent.change(screen.getByLabelText("Host"), {
      target: { value: "10.0.0.1" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));

    await waitFor(() => {
      expect(mockScopeAddRule).toHaveBeenCalledWith(
        PROJECT_A.id,
        expect.objectContaining({
          action: "exclude",
          allow_private: false,
          host: "10.0.0.1",
        }),
      );
    });

    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "include" },
    });
    expect(
      (
        screen.getByLabelText(
          "Allow private and loopback addresses",
        ) as HTMLInputElement
      ).checked,
    ).toBe(false);
  });

  it("checks a URL and displays the verdict, canonical URL, and reason", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    mockScopeCheck.mockResolvedValue({
      allowed: true,
      canonical: "https://xn--bcher-kva.example/login",
      reason:
        "Allowed by name. Its addresses are checked when a request is made.",
    });

    render(<App />);
    await continueWith("Alpha");

    fireEvent.click(screen.getByRole("button", { name: "Target" }));
    fireEvent.change(screen.getByLabelText("URL"), {
      target: { value: "https://bücher.example/login" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Check URL" }));

    await waitFor(() => {
      expect(mockScopeCheck).toHaveBeenCalledWith(
        PROJECT_A.id,
        "https://bücher.example/login",
      );
    });

    expect(await screen.findByText("Allowed")).toBeTruthy();
    expect(
      screen.getByText("https://xn--bcher-kva.example/login"),
    ).toBeTruthy();
    expect(
      screen.getByText(
        "Allowed by name. Its addresses are checked when a request is made.",
      ),
    ).toBeTruthy();
  });

  it("takes a verdict down once the rules it was asked with change (U-21)", async () => {
    const rule = { action: "include" as const, scheme: "https" as const, host_kind: "exact" as const, host: "new.example.com", port: null, path_prefix: null, allow_private: false, note: null };
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    mockScopeCheck.mockResolvedValue({ allowed: false, canonical: "https://new.example.com/", reason: "No include rule covers it." });
    mockScopeAddRule.mockResolvedValue(makeDetail(PROJECT_A, [{ id: 1, rule }]));
    render(<App />);
    await continueWith("Alpha");
    fireEvent.click(screen.getByRole("button", { name: "Target" }));
    fireEvent.click(screen.getByRole("tab", { name: "Scope" }));
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "https://new.example.com/" } });
    fireEvent.click(screen.getByRole("button", { name: "Check URL" }));
    expect(await screen.findByText("No include rule covers it.")).toBeTruthy();
    fireEvent.change(document.getElementById("scope-host") as HTMLElement, { target: { value: "new.example.com" } });
    fireEvent.submit((document.getElementById("scope-host") as HTMLInputElement).form as HTMLFormElement);
    await screen.findByText("Included new.example.com.");
    expect(screen.queryByText("No include rule covers it.")).toBeNull();
  });

  it("ignores the palette, Aelo and shortcut list on the start screen (U-27)", async () => {
    localStorage.clear();
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    render(<App />);
    await screen.findByRole("button", { name: "Continue with Alpha" });
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    fireEvent.keyDown(window, { key: "l", ctrlKey: true });
    await continueWith("Alpha");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByRole("complementary", { name: "Aelo" })).toBeNull();
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(screen.getByRole("dialog", { name: "Go to" })).toBeTruthy();
  });

  it("keeps permanent delete disabled until the exact project name is typed", async () => {
    mockProjectList.mockResolvedValue([ARCHIVED_PROJECT]);
    mockProjectLastOpened.mockResolvedValue(null);

    render(<App />);
    await startWithoutProject();

    fireEvent.click(screen.getByRole("button", { name: "Projects" }));
    const deleteButton = await screen.findByRole("button", { name: "Delete Old Target" });
    fireEvent.click(deleteButton);
    // The confirmation takes focus; Esc backs out to Delete; Enter confirms once the name matches.
    expect(document.activeElement).toBe(screen.getByLabelText(/Type “Old Target” to confirm/));
    expect(keyboardProblems(document.body)).toEqual([]);
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Escape" });
    expect(screen.queryByText(/Permanent deletion:/i)).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Delete Old Target" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete Old Target" }));

    expect(screen.getByText(/Permanent deletion:/i)).toBeTruthy();
    const confirmDeleteButton = screen.getByRole("button", {
      name: "Delete permanently",
    }) as HTMLButtonElement;
    expect(confirmDeleteButton.disabled).toBe(true);

    const confirmInput = screen.getByLabelText(/Type “Old Target” to confirm/);
    fireEvent.change(confirmInput, { target: { value: "Old target" } });
    expect(confirmDeleteButton.disabled).toBe(true);

    fireEvent.change(confirmInput, { target: { value: "Old Target" } });
    expect(confirmDeleteButton.disabled).toBe(false);

    fireEvent.keyDown(confirmInput, { key: "Enter" });

    await waitFor(() => {
      expect(mockProjectDelete).toHaveBeenCalledWith(
        ARCHIVED_PROJECT.id,
        "Old Target",
      );
    });
  });

  it("shows a hidden character in a project's name as its code, and can still delete it", async () => {
    // Persian and an emoji are written with hidden characters, and stay as they are.
    const real = "می\u200cخواهم ❤\ufe0f shop";
    const name = `${real}\u202Etset`;
    const seen = `${real}\\u{202E}tset`;
    const odd = { ...ARCHIVED_PROJECT, name };
    mockProjectList.mockResolvedValue([{ ...PROJECT_A, name }, odd]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail({ ...PROJECT_A, name }));
    render(<App />);
    await continueWith(seen);
    const raw = () => document.body.innerHTML.includes("\u202E");
    for (const view of ["Dashboard", "Target", "Settings", "Projects"]) {
      fireEvent.click(screen.getByRole("button", { name: view }));
      await waitFor(() => expect(document.body.textContent).toContain(seen));
      expect(raw(), view).toBe(false);
    }
    // The name is typed as it is shown; the engine gets the real one.
    fireEvent.click(await screen.findByRole("button", { name: `Delete ${seen}` }));
    const typed = screen.getByLabelText(`Type “${seen}” to confirm`);
    const confirm = screen.getByRole("button", { name: "Delete permanently" }) as HTMLButtonElement;
    fireEvent.change(typed, { target: { value: `${real}tset` } });
    expect(confirm.disabled).toBe(true);
    fireEvent.change(typed, { target: { value: seen } });
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);
    await waitFor(() => expect(mockProjectDelete).toHaveBeenCalledWith(odd.id, name));
  });

  it("leaves no project open when the current project is archived", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));

    render(<App />);
    await continueWith("Alpha");

    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    fireEvent.click(screen.getByRole("button", { name: "Data and storage" }));
    fireEvent.click(screen.getByRole("button", { name: "Archive project" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm archive" }));

    await waitFor(() => {
      expect(mockProjectSetArchived).toHaveBeenCalledWith(PROJECT_A.id, true);
    });

    await screen.findByText("No project");
    expect(
      (screen.getByRole("button", { name: "Target" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    // Settings stays open with only the app-wide sections.
    expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Data and storage" })).toBeNull();
  });

  it("verifies the current project's database and reports damage", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    mockProjectVerify.mockResolvedValueOnce(undefined);
    render(<App />);
    await continueWith("Alpha");
    const settings = screen.getByRole("button", { name: "Settings" });
    await waitFor(() => expect(settings).toHaveProperty("disabled", false));
    fireEvent.click(settings);
    fireEvent.click(await screen.findByRole("button", { name: "Data and storage" }));
    fireEvent.click(await screen.findByRole("button", { name: "Verify database" }));
    await screen.findByText("No damage found.");
    expect(mockProjectVerify).toHaveBeenCalledWith(PROJECT_A.id);

    mockProjectVerify.mockRejectedValueOnce({ code: "internal", message: "database is corrupt" });
    fireEvent.click(screen.getByRole("button", { name: "Verify database" }));
    await screen.findByText("database is corrupt");
    expect(screen.queryByText("No damage found.")).toBeNull();
  });

  it("gives every tool exactly one top-level heading", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    render(<App />);
    await continueWith("Alpha");
    const bar = screen.getByRole("navigation", { name: "Tools" });
    const names = within(bar)
      .getAllByRole("button")
      .map((b) => b.getAttribute("data-tool") ?? "");
    expect(names.length).toBeGreaterThanOrEqual(16);
    expect(names).not.toContain("");
    for (const id of names) {
      const button = bar.querySelector(`[data-tool="${id}"]`) as HTMLButtonElement;
      await act(async () => {
        fireEvent.click(button);
      });
      const headings = screen.getAllByRole("heading", { level: 1 });
      expect(headings, `tool ${id}`).toHaveLength(1);
    }
  });

  it("names every control and reaches it from the keyboard on every tool and sub-tab", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    render(<App />);
    const problems: string[] = [];
    const audit = (where: string) => {
      for (const p of keyboardProblems(document.body)) problems.push(`${where}: ${p}`);
    };
    await screen.findByRole("button", { name: "Continue with Alpha" });
    audit("start screen");
    await continueWith("Alpha");
    const bar = screen.getByRole("navigation", { name: "Tools" });
    const ids = within(bar)
      .getAllByRole("button")
      .map((b) => b.getAttribute("data-tool") ?? "");
    const visited: string[] = [];
    for (const id of ids) {
      await act(async () => {
        fireEvent.click(bar.querySelector(`[data-tool="${id}"]`) as HTMLButtonElement);
      });
      audit(id);
      // With a project open, no tool asks for one.
      expect(screen.queryByText(/Open a project in the Projects tab/), id).toBeNull();
      const main = document.querySelector("main") as HTMLElement;
      for (const list of within(main).queryAllByRole("tablist")) {
        for (const tab of within(list).queryAllByRole("tab")) {
          await act(async () => {
            fireEvent.click(tab);
          });
          audit(`${id} / ${tab.textContent ?? ""}`);
          visited.push(`${id} / ${tab.textContent ?? ""}`);
        }
      }
    }
    await act(async () => {
      fireEvent.keyDown(window, { key: "l", ctrlKey: true });
    });
    await screen.findByRole("separator", { name: "Aelo panel width" });
    audit("Aelo panel");
    expect([...new Set(problems)]).toEqual([]);
    // The walk reached the sub-tabs, not only the tools.
    expect(visited).toEqual(expect.arrayContaining(["target / Scope", "proxy / HTTP history", "proxy / Proxy settings"]));
  });

  it("says above the tools when nothing is in scope, and offers the fix", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    render(<App />);
    await continueWith("Alpha");
    // The top bar always says what Aegis may touch and whether it is listening.
    const engagement = screen.getByRole("group", { name: "Engagement" });
    expect(within(engagement).getByRole("button", { name: /Scope: no targets yet/ })).toBeTruthy();
    expect(within(engagement).getByRole("button", { name: /Proxy off/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Crawl" }));
    expect(screen.getByRole("status").textContent).toContain("Aegis refuses every request Crawl would send");
    fireEvent.click(screen.getByRole("button", { name: "Proxy" }));
    expect(screen.getByText(/passes every site through without recording it/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Decoder" }));
    expect(screen.queryByText(/Nothing is in scope yet/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Repeater" }));
    fireEvent.click(screen.getByRole("button", { name: "Add targets" }));
    expect(screen.getByRole("heading", { level: 1, name: /Scope/ })).toBeTruthy();
    // The scope screen explains itself, so it carries no notice.
    expect(screen.queryByRole("button", { name: "Add targets" })).toBeNull();
  });

  it("shows no scope notice once a host is included", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(
      makeDetail(PROJECT_A, [
        {
          id: 1,
          rule: {
            action: "include",
            scheme: "https",
            host_kind: "exact",
            host: "alpha.example.com",
            port: null,
            path_prefix: null,
            allow_private: false,
            note: null,
          },
        },
      ]),
    );
    render(<App />);
    await continueWith("Alpha");
    fireEvent.click(screen.getByRole("button", { name: "Crawl" }));
    expect(screen.queryByText(/Nothing is in scope yet/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Scope: 1 target\. Open Target, Scope/ }));
    expect(screen.getByRole("heading", { level: 1, name: /Scope/ })).toBeTruthy();
  });

  it("lists history matches in the palette and opens the picked one in History", async () => {
    mockProjectList.mockResolvedValue([PROJECT_A]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
    const hit = {
      id: 42,
      source: "proxy" as const,
      started_at: 1_700_000_000_000,
      duration_ms: 5,
      hold_ms: null,
      scheme: "https" as const,
      host: "alpha.example.com",
      port: 443,
      remote_ip: null,
      upstream: null,
      http_version: "HTTP/1.1",
      method: "POST",
      path: "/admin/login",
      status: 302,
      mime: null,
      request_size: 10,
      response_size: 0,
      in_scope: true,
      error: null,
      note: null,
      edited: false,
      comment: null,
      highlight: null,
      tags: [],
    };
    vi.mocked(historyQuery).mockImplementation((_id, query) =>
      Promise.resolve({ rows: query.text === "admin" ? [hit] : [], next: null, total: null }),
    );
    render(<App />);
    await continueWith("Alpha");
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const input = screen.getByRole("combobox", { name: "Go to" });
    fireEvent.change(input, { target: { value: "admin" } });
    const option = await screen.findByRole("option", { name: /POST alpha\.example\.com\/admin\/login/ });
    expect(within(screen.getByRole("group", { name: "HTTP history" })).getByText("302")).toBeTruthy();
    expect(historyQuery).toHaveBeenCalledWith(
      PROJECT_A.id,
      expect.objectContaining({ text: "admin", sources: ["proxy", "import"] }),
      null,
      5,
    );
    fireEvent.click(option);
    await waitFor(() => expect(historyExchange).toHaveBeenCalledWith(PROJECT_A.id, 42));
    expect(screen.queryByRole("dialog", { name: "Go to" })).toBeNull();

    // The search is used once: cleared, or with another tool in between, it stays away (U-11).
    const box = () => screen.getByRole("searchbox", { name: /Search URLs/ }) as HTMLInputElement;
    expect(box().value).toBe("admin");
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
    fireEvent.click(screen.getByRole("button", { name: "Proxy" }));
    expect(box().value).toBe("");
  });

  it("does not carry a history search into another project (U-11)", async () => {
    localStorage.clear();
    mockProjectList.mockResolvedValue([PROJECT_A, PROJECT_B]);
    mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
    mockProjectOpen.mockImplementation((id) => Promise.resolve(makeDetail(id === PROJECT_A.id ? PROJECT_A : PROJECT_B)));
    vi.mocked(historyQuery).mockResolvedValue({ rows: [], next: null, total: 0 });
    render(<App />);
    await continueWith("Alpha");
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    fireEvent.change(screen.getByRole("combobox", { name: "Go to" }), { target: { value: "admin" } });
    fireEvent.click(await screen.findByRole("option", { name: /Search HTTP history for/ }));
    await waitFor(() => expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe("admin"));
    fireEvent.change(screen.getByLabelText("Project"), { target: { value: PROJECT_B.id } });
    await waitFor(() => expect(historyQuery).toHaveBeenLastCalledWith(PROJECT_B.id, expect.objectContaining({ text: null }), null, 200));
    expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe("");
  });

  describe("a project with a target", () => {
    // Each test starts with no remembered place, as on a first run.
    beforeEach(() => localStorage.clear());

    const withTarget = () =>
      makeDetail(PROJECT_A, [
        {
          id: 1,
          rule: {
            action: "include",
            scheme: "https",
            host_kind: "exact",
            host: "alpha.example.com",
            port: null,
            path_prefix: null,
            allow_private: false,
            note: null,
          },
        },
      ]);
    const proxy = (over: Partial<{ running: boolean; address: string | null; ca_needed: boolean }>) => ({
      running: false,
      address: null,
      problem: null,
      intercept_requests: false,
      intercept_responses: false,
      intercept_websockets: false,
      held: 0,
      ca_needed: false,
      ...over,
    });

    it("starts the proxy on its own, once, and lands on live traffic", async () => {
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(withTarget());
      render(<App />);
      await continueWith("Alpha");
      await waitFor(() => expect(proxyStart).toHaveBeenCalledWith(PROJECT_A.id, 8080));
      expect(screen.getByRole("tab", { name: "HTTP history" }).getAttribute("aria-selected")).toBe("true");
      await screen.findByRole("button", { name: /Proxy on 127\.0\.0\.1:8080/ });
      // The poll still reports it stopped (as if stopped by hand); no second start.
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      expect(proxyStart).toHaveBeenCalledTimes(1);
    });

    it("starts the proxy again on the way back to a project, unless it was stopped by hand (U-14)", async () => {
      const running = new Map<string, string>();
      vi.mocked(proxyStatus).mockImplementation((id) =>
        Promise.resolve(proxy({ running: running.has(id), address: running.get(id) ?? null })),
      );
      vi.mocked(proxyStart).mockImplementation((id, port) => {
        running.set(id, `127.0.0.1:${port}`);
        return Promise.resolve(proxy({ running: true, address: `127.0.0.1:${port}` }));
      });
      vi.mocked(proxyStop).mockImplementation((id) => {
        running.delete(id);
        return Promise.resolve(proxy({}));
      });
      onTestFinished(() => {
        vi.mocked(proxyStatus).mockResolvedValue(proxy({}));
        vi.mocked(proxyStart).mockResolvedValue(proxy({ running: true, address: "127.0.0.1:8080" }));
        vi.mocked(proxyStop).mockResolvedValue(proxy({}));
      });
      const detail = withTarget();
      mockProjectList.mockResolvedValue([PROJECT_A, PROJECT_B]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockImplementation((id) =>
        Promise.resolve({ ...detail, project: id === PROJECT_A.id ? PROJECT_A : PROJECT_B }),
      );
      const go = async (id: string) => {
        fireEvent.change(screen.getByLabelText("Project"), { target: { value: id } });
        await waitFor(() => expect(mockProjectOpen).toHaveBeenLastCalledWith(id));
      };
      render(<App />);
      await continueWith("Alpha");
      await waitFor(() => expect(running.has(PROJECT_A.id)).toBe(true));
      // Moved to another port by hand: that port is the one it returns to.
      running.set(PROJECT_A.id, "127.0.0.1:9090");
      await go(PROJECT_B.id);
      await waitFor(() => expect(running.has(PROJECT_B.id)).toBe(true));
      expect(running.has(PROJECT_A.id)).toBe(false);
      await go(PROJECT_A.id);
      await waitFor(() => expect(proxyStart).toHaveBeenLastCalledWith(PROJECT_A.id, 9090));

      // Stopped by hand, it stays stopped on the way back.
      running.delete(PROJECT_A.id);
      await go(PROJECT_B.id);
      await waitFor(() => expect(running.has(PROJECT_B.id)).toBe(true));
      const starts = vi.mocked(proxyStart).mock.calls.length;
      await go(PROJECT_A.id);
      await act(async () => {
        await new Promise((r) => setTimeout(r, 50));
      });
      expect(vi.mocked(proxyStart).mock.calls.length).toBe(starts);
    });

    it("shows a scope rule as soon as it is approved in Aelo (U-12)", async () => {
      const before = withTarget();
      const added = { id: 2, rule: { ...(before.rules[0]?.rule as ProjectDetail["rules"][number]["rule"]), host: "api.example.com" } };
      const action = {
        id: 5,
        kind: "add_scope_rule" as const,
        author: "aelo" as const,
        title: "Include api.example.com",
        detail: "",
        filled: [],
        digest: "ab".repeat(32),
        scope_revision: 1,
        expires_at: Date.now() + 60_000,
        state: "pending" as const,
        outcome: null,
        exchange_id: null,
      };
      const chat = (revision: number, state: "pending" | "done") => ({
        entries: [{ id: 1, role: "aelo" as const, author: null, text: "", at: 0, action: { ...action, state } }],
        busy: false,
        cloud_allowed: false,
        revision,
        pending: state === "pending" ? 1 : 0,
        agent: null,
        preparing: null,
      });
      onTestFinished(() => {
        vi.mocked(aiChatGet).mockResolvedValue({ entries: [], busy: false, cloud_allowed: false, revision: 1, pending: 0 } as never);
        vi.mocked(projectSummary).mockRejectedValue({ code: "internal", message: "not mocked" });
      });
      let approve: () => void = () => undefined;
      vi.mocked(aiChatGet).mockResolvedValue(chat(1, "pending") as never);
      vi.mocked(aiChatWatch)
        .mockImplementationOnce(() => new Promise((resolve) => (approve = () => resolve(chat(2, "done") as never))))
        .mockImplementation(() => new Promise(() => undefined));
      vi.mocked(projectSummary).mockResolvedValue({ ...before, rules: [...before.rules, added] });
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(before);
      render(<App />);
      await continueWith("Alpha");
      const status = screen.getByRole("contentinfo", { name: "Status" });
      await waitFor(() => expect(status.textContent).toContain("Aelo: 1 action waits"));
      expect(status.textContent).toContain("1 included");
      const reads = vi.mocked(projectSummary).mock.calls.length;
      act(() => approve());
      await waitFor(() => expect(status.textContent).toContain("2 included"));
      expect(vi.mocked(projectSummary).mock.calls.length).toBe(reads + 1);
    });

    it("does not send a request to Intruder as text that is not the request (U-7)", async () => {
      const row = {
        id: 9, source: "proxy" as const, started_at: 0, duration_ms: 3, hold_ms: null, scheme: "https" as const,
        host: "alpha.example.com", port: 443, remote_ip: null, upstream: null, http_version: "HTTP/1.1", method: "POST",
        path: "/upload", status: 200, mime: "html", request_size: 1, response_size: 1, in_scope: true, error: null,
        note: null, edited: false, comment: null, highlight: null, tags: [],
      };
      vi.mocked(historyQuery).mockResolvedValue({ rows: [row], next: null, total: 1 });
      vi.mocked(historyExchange).mockResolvedValue({
        row,
        request: {
          head: "POST /upload HTTP/1.1\r\nHost: alpha.example.com\r\n\r\n",
          body: { size: 3, truncated: false, stored: true, raw: "\\u{0}\\xff\\xfe", raw_shortened: false, decoded: null, decoded_shortened: false, decode_problem: null, binary: true },
        },
        response: null,
        original_request: null,
        original_response: null,
      });
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(withTarget());
      render(<App />);
      await continueWith("Alpha");
      onTestFinished(() => {
        vi.mocked(historyQuery).mockResolvedValue({ rows: [], next: null, total: null });
        vi.mocked(historyExchange).mockReturnValue(new Promise(() => undefined));
      });
      for (const tool of ["Intruder", "Sequencer"]) {
        fireEvent.click(screen.getByRole("button", { name: "Logger" }));
        fireEvent.contextMenu(await screen.findByText("/upload", { selector: "td, td *" }));
        fireEvent.click(await screen.findByRole("menuitem", { name: `Send to ${tool}` }));
        expect(await screen.findByText(new RegExp(`Not sent to ${tool}: its body is not text`))).toBeTruthy();
        expect(screen.getByRole("heading", { level: 1, name: "Logger" })).toBeTruthy();
      }
    });

    it("does not start the proxy for a project with nothing in scope", async () => {
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
      render(<App />);
      await continueWith("Alpha");
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      expect(proxyStart).not.toHaveBeenCalled();
    });

    it("offers the certificate once the proxy runs without one, and creates it in the keyring", async () => {
      vi.mocked(proxyStatus).mockResolvedValue(proxy({ running: true, ca_needed: true }));
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(withTarget());
      render(<App />);
      await continueWith("Alpha");
      const create = await screen.findByRole("button", { name: "Create certificate" }, { timeout: 4000 });
      expect(screen.getByText(/HTTPS needs the interception certificate/)).toBeTruthy();
      // The button waits for the certificate's state before it can be pressed.
      await waitFor(() => expect((create as HTMLButtonElement).disabled).toBe(false));
      vi.mocked(proxyStatus).mockResolvedValue(proxy({ running: true }));
      fireEvent.click(create);
      await waitFor(() => expect(caCreate).toHaveBeenCalledWith(null));
      await waitFor(() => expect(screen.queryByRole("button", { name: "Create certificate" })).toBeNull(), { timeout: 4000 });
    });

    it("opens a browser through the proxy on the first target from empty history", async () => {
      vi.mocked(proxyStatus).mockResolvedValue(proxy({ running: true }));
      vi.mocked(browserStatus).mockResolvedValue([
        { kind: "chromium", executable: "/usr/bin/chromium", trusts_ca: true, running: false },
      ]);
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(withTarget());
      render(<App />);
      await continueWith("Alpha");
      fireEvent.click(await screen.findByRole("button", { name: "Open Chromium" }, { timeout: 4000 }));
      await waitFor(() =>
        expect(browserOpen).toHaveBeenCalledWith(PROJECT_A.id, "chromium", "https://alpha.example.com/"),
      );
    });

    it("shows the newest traffic, findings and scope live on the Dashboard", async () => {
      vi.mocked(historyQuery).mockResolvedValue({
        rows: [
          {
            id: 9,
            source: "proxy",
            started_at: 0,
            duration_ms: 3,
            hold_ms: null,
            scheme: "https",
            host: "alpha.example.com",
            port: 443,
            remote_ip: null,
            upstream: null,
            http_version: "HTTP/1.1",
            method: "POST",
            path: "/login",
            status: 302,
            mime: "html",
            request_size: 1,
            response_size: 1,
            in_scope: true,
            error: null,
            note: null,
            edited: false,
            comment: null,
            highlight: null,
            tags: [],
          },
        ],
        next: null,
        total: 1204,
      });
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(withTarget());
      render(<App />);
      await continueWith("Alpha");
      vi.mocked(projectSummary).mockResolvedValue({ ...withTarget(), history_count: 1203 });
      fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
      const latest = await screen.findByRole("list", { name: "Newest exchanges first" });
      // F-15: the count comes from the same history read as the rows (the
      // total History shows), not the figure read at open time or a summary.
      expect(await screen.findByText(`${(1204).toLocaleString()} recorded`)).toBeTruthy();
      expect(screen.queryByText(`${(1203).toLocaleString()} recorded`)).toBeNull();
      // It counts what HTTP history lists: proxied and imported traffic.
      expect(vi.mocked(historyQuery)).toHaveBeenCalledWith(
        PROJECT_A.id,
        expect.objectContaining({ source: null, sources: ["proxy", "import"] }),
        null,
        expect.any(Number),
      );
      expect(within(latest).getByText("POST")).toBeTruthy();
      expect(within(latest).getByText("/login")).toBeTruthy();
      expect(screen.getByRole("list", { name: "Included targets" }).textContent).toContain("alpha.example.com");
      expect(within(screen.getByRole("list", { name: "Findings by severity" })).getAllByRole("listitem")).toHaveLength(4);
      // With live data in place, every control is still named and reachable, and
      // each card's link opens its tool.
      expect(keyboardProblems(document.body)).toEqual([]);
      fireEvent.click(screen.getByRole("button", { name: "HTTP history" }));
      expect(screen.getByRole("tab", { name: "HTTP history" }).getAttribute("aria-selected")).toBe("true");
      fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
      fireEvent.click(await screen.findByRole("button", { name: "Edit scope" }));
      expect(screen.getByRole("tab", { name: "Scope" }).getAttribute("aria-selected")).toBe("true");
    });

    it("leaves findings that are not open out of the Dashboard and shows ports (U-19, U-29)", async () => {
      const issue = (id: number, over: object) => ({
        id, kind: "k", severity: "medium", confidence: "certain", title: `Issue ${id}`, detail: "", remediation: "",
        scheme: "http", host: "127.0.0.1", port: 9009, path: "/x", point: null, exchange_id: null, evidence: null,
        occurrences: 1, occurrences_dropped: 0, created_at: 1, last_seen_at: 1, retest_clean_at: null, fixed_at: null, dismissed_at: null,
        evidence_exchange_id: null, evidence_deleted: false, ...over,
      });
      vi.mocked(scanFindings).mockResolvedValue([
        issue(1, { dismissed_at: 5 }), issue(2, {}), issue(3, { fixed_at: 5 }), issue(4, { retest_clean_at: 5 }),
      ] as never);
      onTestFinished(() => {
        vi.mocked(scanFindings).mockResolvedValue([]);
      });
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(withTarget());
      render(<App />);
      await continueWith("Alpha");
      fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
      const counts = await screen.findByRole("list", { name: "Findings by severity" });
      expect(within(counts).getByText("Medium").parentElement?.textContent).toBe("1Medium");
      const top = screen.getByRole("list", { name: "Most severe first" });
      expect(within(top).getAllByRole("listitem")).toHaveLength(1);
      expect(top.textContent).toContain("Issue 2 127.0.0.1:9009/x");

      // The one marked as fixed is found again while another view is shown.
      vi.mocked(scanFindings).mockResolvedValue([issue(3, {}), issue(1, { dismissed_at: 5 })] as never);
      fireEvent.click(screen.getByRole("button", { name: "Edit scope" }));
      fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
      expect(await screen.findByText("1 issue you marked as fixed was found again, so it is open.")).toBeTruthy();
      expect(screen.getByRole("list", { name: "Most severe first" }).textContent).toContain("Issue 3");

      vi.mocked(scanFindings).mockResolvedValue([issue(3, { fixed_at: 9 }), issue(1, { dismissed_at: 5 })] as never);
      fireEvent.click(screen.getByRole("button", { name: "Edit scope" }));
      fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
      expect(await screen.findByText("Nothing open. Marked as fixed: 1. Dismissed: 1.")).toBeTruthy();
      expect(screen.queryByText(/found again/)).toBeNull();
    });

    it("keeps a running scan's Stop when another request is sent to Scanner", async () => {
      const row = {
        id: 9,
        source: "proxy" as const,
        started_at: 0,
        duration_ms: 3,
        hold_ms: null,
        scheme: "https" as const,
        host: "alpha.example.com",
        port: 443,
        remote_ip: null,
        upstream: null,
        http_version: "HTTP/1.1",
        method: "GET",
        path: "/first",
        status: 200,
        mime: "html",
        request_size: 1,
        response_size: 1,
        in_scope: true,
        error: null,
        note: null,
        edited: false,
        comment: null,
        highlight: null,
        tags: [],
      };
      vi.mocked(historyQuery).mockResolvedValue({ rows: [row], next: null, total: 1 });
      vi.mocked(scanActive).mockReturnValue(new Promise(() => undefined));
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(withTarget());
      render(<App />);
      await continueWith("Alpha");
      const sendToScanner = async () => {
        fireEvent.click(screen.getByRole("button", { name: "Logger" }));
        fireEvent.contextMenu(await screen.findByText("/first", { selector: "td, td *" }));
        fireEvent.click(await screen.findByRole("menuitem", { name: /Send to Scanner/ }));
      };
      await sendToScanner();
      fireEvent.click(await screen.findByRole("button", { name: "Active scan this request" }));
      await screen.findByRole("button", { name: "Stop" });
      await sendToScanner();
      expect(screen.getByRole("button", { name: "Stop" })).toBeTruthy();
    });

    it("offers an optional setup that resumes from real state and can be left at any step", async () => {
      mockProjectList.mockResolvedValue([PROJECT_A]);
      mockProjectLastOpened.mockResolvedValue(PROJECT_A.id);
      mockProjectOpen.mockResolvedValue(makeDetail(PROJECT_A));
      mockScopeAddRule.mockResolvedValue(withTarget());
      vi.mocked(proxyStatus).mockResolvedValue(proxy({}));
      vi.mocked(caCreate).mockResolvedValue({
        state: "unlocked",
        protection: "passphrase",
        fingerprint: null,
        subject: null,
        not_before: null,
        not_after: null,
        root_pem: null,
      });
      render(<App />);
      await continueWith("Alpha");
      fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
      fireEvent.click(screen.getByRole("button", { name: "Set up" }));
      expect(screen.getByRole("heading", { level: 1, name: "Set up Alpha" })).toBeTruthy();
      const steps = screen.getByRole("navigation", { name: "Setup steps" });
      expect(within(steps).getAllByRole("button").map((b) => b.textContent)).toEqual([
        "1Scope",
        "2Proxy listener",
        "3Certificate",
        "4Browser",
        "5Project options",
      ]);
      // No field is pre-filled with sample data.
      for (const field of screen.getAllByRole("textbox")) {
        expect((field as HTMLInputElement).placeholder).toBe("");
      }
      expect(keyboardProblems(document.body)).toEqual([]);

      fireEvent.change(screen.getByLabelText("Target to add"), { target: { value: "*.alpha.example.com" } });
      fireEvent.click(screen.getByRole("button", { name: "Add target" }));
      await waitFor(() =>
        expect(mockScopeAddRule).toHaveBeenCalledWith(PROJECT_A.id, expect.objectContaining({ host_kind: "subdomains", host: "alpha.example.com" })),
      );
      // The scope step now reads as done, from the project's own rules.
      await screen.findByText(/, done/);

      // Next lands the keyboard on the new step's heading, not on the changed button.
      fireEvent.click(screen.getByRole("button", { name: "Next: Proxy listener" }));
      await waitFor(() =>
        expect(document.activeElement).toBe(screen.getByRole("heading", { level: 2, name: "Proxy listener" })),
      );

      fireEvent.click(within(steps).getByRole("button", { name: /Certificate/ }));
      fireEvent.click(await screen.findByRole("radio", { name: /A passphrase/ }));
      fireEvent.change(screen.getByLabelText("Passphrase"), { target: { value: "correct horse" } });
      fireEvent.click(screen.getByRole("button", { name: "Create certificate" }));
      await waitFor(() => expect(caCreate).toHaveBeenCalledWith("correct horse"));
      expect(await screen.findByText(/Ready, kept in a passphrase-sealed file/)).toBeTruthy();
      expect(keyboardProblems(document.body)).toEqual([]);

      fireEvent.click(screen.getByRole("button", { name: "Skip the rest" }));
      expect(screen.getByRole("tab", { name: "HTTP history" }).getAttribute("aria-selected")).toBe("true");

      // Settings reopens it.
      fireEvent.click(screen.getByRole("button", { name: "Settings" }));
      fireEvent.click(within(screen.getByRole("navigation", { name: "Settings sections" })).getByRole("button", { name: "Project" }));
      fireEvent.click(screen.getByRole("button", { name: "Open setup" }));
      expect(screen.getByRole("heading", { level: 1, name: "Set up Alpha" })).toBeTruthy();
      expect(vi.mocked(caStatus)).toHaveBeenCalled();
    });
  });
});
