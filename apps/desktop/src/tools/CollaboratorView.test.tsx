// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { oobClear, oobInteractions, oobPayloadNew, oobPoll, oobSettings, oobSettingsSet } from "../api";
import type { OobInteractionView } from "../bindings/OobInteractionView";
import type { OobSettingsView } from "../bindings/OobSettingsView";
import { keyboardProblems } from "../test/keyboardAudit";
import { ToastRegion, clearToasts } from "../ui/toast";
import type { ProjectId } from "../bindings/ProjectId";
import { CollaboratorView, callbackSummary, checkPollAddress, secretProblem } from "./CollaboratorView";
import { useCollaboratorPoller } from "./collaboratorPoller";

/** The view with the project's poller, as the app mounts them. */
function Polled({ projectId }: { projectId: ProjectId }) {
  const poller = useCollaboratorPoller(projectId);
  return <CollaboratorView projectId={projectId} poller={poller} />;
}

vi.mock("../api", () => ({
  oobSettings: vi.fn(),
  oobSettingsSet: vi.fn(),
  oobPayloadNew: vi.fn(),
  oobPoll: vi.fn(),
  oobInteractions: vi.fn(),
  oobClear: vi.fn(),
}));

const OFF: OobSettingsView = {
  enabled: false,
  poll_url: "",
  payload_domain: "",
  secret_set: false,
  secret_problem: null,
};
const ON: OobSettingsView = {
  enabled: true,
  poll_url: "http://127.0.0.1:8899",
  payload_domain: "cb.example.org",
  secret_set: true,
  secret_problem: null,
};

function callback(over: Partial<OobInteractionView>): OobInteractionView {
  return {
    id: 1,
    protocol: "dns",
    at: 1_700_000_000_000,
    source: "198.51.100.7",
    token: "abc",
    detail: "abc.cb.example.org",
    payload: null,
    ...over,
  };
}

beforeEach(() => {
  // The project's poller asks as soon as the client is on.
  vi.mocked(oobPoll).mockResolvedValue({ added: [], ignored: 0, warnings: [] });
});

afterEach(() => {
  cleanup();
  clearToasts();
  vi.clearAllMocks();
});

describe("callbackSummary", () => {
  it("names the payload's purpose, or the token", () => {
    const payload = { id: 4, token: "abc", host: "abc.cb.example.org", created_at: 0, note: "SSRF in /fetch" };
    expect(callbackSummary(callback({ payload }))).toBe("SSRF in /fetch");
    expect(callbackSummary(callback({ payload: { ...payload, note: null } }))).toBe("abc.cb.example.org");
    expect(callbackSummary(callback({}))).toBe("Token abc");
    expect(callbackSummary(callback({ token: null }))).toBe("No token");
  });
});

describe("CollaboratorView", () => {
  it("saves the server settings with the secret and keeps the secret out of the form", async () => {
    vi.mocked(oobSettings).mockResolvedValue(OFF);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobSettingsSet).mockResolvedValue(ON);
    render(<Polled projectId="p1" />);
    await waitFor(() => expect(oobSettings).toHaveBeenCalledWith("p1"));
    expect(keyboardProblems(document.body)).toEqual([]);
    // Off: nothing is handed out or polled.
    expect((screen.getByRole("button", { name: "New payload" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Poll now" }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByRole("checkbox", { name: /Use a callback server/ }));
    fireEvent.change(screen.getByLabelText(/Poll address/), { target: { value: "http://127.0.0.1:8899" } });
    fireEvent.change(screen.getByLabelText(/Payload domain/), { target: { value: "cb.example.org" } });
    fireEvent.change(screen.getByLabelText(/Poll secret/), { target: { value: "s3cret-s3cret-s3cret-s3cret-s3cret" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(oobSettingsSet).toHaveBeenCalledWith("p1", {
        enabled: true,
        poll_url: "http://127.0.0.1:8899",
        payload_domain: "cb.example.org",
        secret: "s3cret-s3cret-s3cret-s3cret-s3cret",
      }),
    );
    expect(await screen.findByText("Saved. The client is on.")).toBeTruthy();
    expect((screen.getByLabelText(/Poll secret/) as HTMLInputElement).value).toBe("");
    expect(screen.getByText(/kept in the keyring/)).toBeTruthy();
  });

  it("shows why a setting was refused", async () => {
    vi.mocked(oobSettings).mockResolvedValue(OFF);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobSettingsSet).mockRejectedValue({
      code: "out_of_scope",
      message: "the poll address is in this project's scope",
    });
    render(<Polled projectId="p1" />);
    await waitFor(() => expect(oobSettings).toHaveBeenCalled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("alert")).textContent).toContain("in this project's scope");
  });

  it("hands out a payload, polls and shows what a callback carried", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobPayloadNew).mockResolvedValue({
      id: 4,
      token: "abc",
      host: "abc.cb.example.org",
      created_at: 0,
      note: "SSRF in /fetch",
    });
    render(<Polled projectId="p1" />);
    const make = await screen.findByRole("button", { name: "New payload" });
    await waitFor(() => expect((make as HTMLButtonElement).disabled).toBe(false));
    fireEvent.change(screen.getByLabelText(/What it is for/), { target: { value: "SSRF in /fetch" } });
    fireEvent.click(make);
    expect(await screen.findByText("abc.cb.example.org")).toBeTruthy();
    expect(oobPayloadNew).toHaveBeenCalledWith("p1", "SSRF in /fetch");

    const payload = { id: 4, token: "abc", host: "abc.cb.example.org", created_at: 0, note: "SSRF in /fetch" };
    vi.mocked(oobPoll).mockResolvedValue({
      added: [callback({ id: 9, protocol: "http", detail: "GET / HTTP/1.1\r\nHost: abc.cb.example.org", payload })],
      ignored: 0,
      warnings: [],
    });
    fireEvent.click(screen.getByRole("button", { name: "Poll now" }));
    expect(await screen.findByText(/: 1 new\./)).toBeTruthy();
    // The callbacks table is one tab stop; arrows pick a row.
    const table = screen.getByRole("region", { name: "Callbacks received" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    const heading = screen.getByRole("heading", { level: 3, name: /HTTP from/ });
    expect(heading.textContent).toBe("HTTP from 198.51.100.7 for abc.cb.example.org");
    expect(screen.getByLabelText("What the callback carried").textContent).toContain("GET / HTTP/1.1");
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("says whether a payload host was copied", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobPayloadNew).mockResolvedValue({ id: 4, token: "abc", host: "abc.cb.example.org", created_at: 0, note: null });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(
      <>
        <Polled projectId="p1" />
        <ToastRegion />
      </>,
    );
    const make = await screen.findByRole("button", { name: "New payload" });
    await waitFor(() => expect((make as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(make);
    fireEvent.click(await screen.findByRole("button", { name: "Copy abc.cb.example.org" }));
    expect(writeText).toHaveBeenCalledWith("abc.cb.example.org");
    expect(await screen.findByText("Copied abc.cb.example.org")).toBeTruthy();

    writeText.mockRejectedValueOnce(new Error("denied"));
    fireEvent.click(screen.getByRole("button", { name: "Copy abc.cb.example.org" }));
    expect(await screen.findByText(/Could not copy/)).toBeTruthy();
  });

  it("explains an empty list by whether the client is on", async () => {
    vi.mocked(oobSettings).mockResolvedValue(OFF);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    render(<Polled projectId="p1" />);
    expect(await screen.findByRole("heading", { name: "The client is off" })).toBeTruthy();
    expect(screen.getByText("Client off")).toBeTruthy();
    cleanup();
    vi.mocked(oobSettings).mockResolvedValue(ON);
    render(<Polled projectId="p1" />);
    expect(await screen.findByRole("heading", { name: "No callbacks yet" })).toBeTruthy();
    expect(screen.getByText("Client on")).toBeTruthy();
  });

  it("says when the server refuses the secret", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobPoll).mockRejectedValue({ code: "permission_denied", message: "the callback server refused the secret" });
    render(<Polled projectId="p1" />);
    const pollNow = await screen.findByRole("button", { name: "Poll now" });
    await waitFor(() => expect((pollNow as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(pollNow);
    expect((await screen.findByRole("alert")).textContent).toContain("refused the secret");
  });

  it("reports callbacks not kept and what the server lost", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobPoll).mockResolvedValue({
      added: [],
      ignored: 3,
      warnings: ["The callback server started again since the last poll; callbacks it held before then are gone."],
    });
    render(<Polled projectId="p1" />);
    const pollNow = await screen.findByRole("button", { name: "Poll now" });
    await waitFor(() => expect((pollNow as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(pollNow);
    expect(await screen.findByText(/3 for other projects or unknown payloads were not kept/)).toBeTruthy();
    expect((await screen.findByRole("alert")).textContent).toContain("started again");
  });

  it("forgets the kept secret and turns the client off", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobSettingsSet).mockResolvedValue({ ...ON, enabled: false, secret_set: false });
    render(<Polled projectId="p1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Forget secret" }));
    await waitFor(() =>
      expect(oobSettingsSet).toHaveBeenCalledWith("p1", {
        enabled: false,
        poll_url: "http://127.0.0.1:8899",
        payload_domain: "cb.example.org",
        secret: "",
      }),
    );
    expect(await screen.findByText(/removed from the keyring/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Forget secret" })).toBeNull();
  });

  it("says when the keyring or the kept callbacks cannot be read", async () => {
    vi.mocked(oobSettings).mockResolvedValue({ ...ON, secret_problem: "the keyring is locked" });
    vi.mocked(oobInteractions).mockRejectedValue({ code: "internal", message: "database is locked" });
    render(<Polled projectId="p1" />);
    expect(await screen.findByText(/The keyring could not be read: the keyring is locked/)).toBeTruthy();
    expect(await screen.findByText(/Kept callbacks could not be loaded/)).toBeTruthy();
  });

  it("shows hidden characters in what a callback carried as escapes", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    const payload = { id: 4, token: "abc", host: "abc.cb.example.org", created_at: 0, note: null };
    vi.mocked(oobInteractions).mockResolvedValue([
      callback({ id: 7, source: "198.51.100.7\u202e", detail: "GET /\u200bok\u0007 HTTP/1.1", payload }),
    ]);
    render(<Polled projectId="p1" />);
    const table = await screen.findByRole("region", { name: "Callbacks received" });
    fireEvent.keyDown(table, { key: "ArrowDown" });
    expect(screen.getByLabelText("What the callback carried").textContent).toBe(
      "GET /\\u{200B}ok\\u{0007} HTTP/1.1",
    );
    const heading = screen.getByRole("heading", { level: 3, name: /DNS from/ });
    expect(heading.textContent).toContain("198.51.100.7\\u{202E}");
  });

  it("asks before clearing kept callbacks, then clears them", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([callback({ id: 5 })]);
    vi.mocked(oobClear).mockResolvedValue(1);
    render(<Polled projectId="p1" />);
    await screen.findByRole("region", { name: "Callbacks received" });
    fireEvent.click(screen.getByRole("button", { name: "Clear callbacks" }));
    const confirm = screen.getByRole("group", { name: "Confirm clearing callbacks" });
    fireEvent.click(within(confirm).getByRole("button", { name: "Keep them" }));
    expect(oobClear).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Clear callbacks" }));
    fireEvent.click(screen.getByRole("button", { name: "Clear them" }));
    await waitFor(() => expect(oobClear).toHaveBeenCalledWith("p1"));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Callbacks received" })).toBeNull());
  });

  it("moves focus into the clear confirmation and back, and Esc keeps the callbacks", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([callback({ id: 5 })]);
    vi.mocked(oobClear).mockResolvedValue(1);
    vi.mocked(oobPoll).mockResolvedValue({ added: [], ignored: 0, warnings: [] });
    render(<Polled projectId="p1" />);
    await screen.findByRole("region", { name: "Callbacks received" });
    // Focus goes to Poll now after clearing only when it can take focus: it is
    // disabled until the settings have loaded (the callbacks can arrive first,
    // which under load made this test depend on which promise settled first).
    // The project's poller asks once when the project opens; Poll now is
    // disabled while that poll waits, so wait for it to be done.
    expect(await screen.findByText(/^Polled at /)).toBeTruthy();
    const pollNow = screen.getByRole("button", { name: "Poll now" }) as HTMLButtonElement;
    await waitFor(() => expect(pollNow.disabled).toBe(false));
    const clearButton = screen.getByRole("button", { name: "Clear callbacks" });
    fireEvent.click(clearButton);
    expect(clearButton.getAttribute("aria-expanded")).toBe("true");
    const confirm = screen.getByRole("group", { name: "Confirm clearing callbacks" });
    expect(document.activeElement).toBe(within(confirm).getByRole("button", { name: "Clear them" }));
    expect(keyboardProblems(document.body)).toEqual([]);
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Escape" });
    expect(screen.queryByRole("group", { name: "Confirm clearing callbacks" })).toBeNull();
    expect(document.activeElement).toBe(clearButton);
    expect(oobClear).not.toHaveBeenCalled();

    // After clearing, focus goes on to Poll now rather than to the page.
    fireEvent.click(clearButton);
    fireEvent.click(screen.getByRole("button", { name: "Clear them" }));
    await waitFor(() => expect(document.activeElement).toBe(pollNow));
  });

  it("collects server warnings in one list that can be dismissed", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobPoll).mockResolvedValue({ added: [], ignored: 0, warnings: ["The callback server started again."] });
    render(<Polled projectId="p1" />);
    // The poller's first poll, made when the project opens, brings the warning.
    const list = await screen.findByRole("list", { name: "Warnings from the callback server" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Dismiss warnings" }));
    expect(screen.queryByRole("list", { name: "Warnings from the callback server" })).toBeNull();
  });

  it("says why a poll secret would be refused, and saves nothing until it fits", async () => {
    vi.mocked(oobSettings).mockResolvedValue(OFF);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobSettingsSet).mockResolvedValue(ON);
    render(<Polled projectId="p1" />);
    await waitFor(() => expect(oobSettings).toHaveBeenCalled());
    const field = screen.getByLabelText("Poll secret") as HTMLInputElement;
    expect(field.value).toBe("");
    // The rule is always under the field.
    expect(screen.getByText(/32 to 512 visible characters, no spaces/)).toBeTruthy();
    // Not said on the first key, only once the field is left.
    fireEvent.change(field, { target: { value: "short" } });
    expect(field.getAttribute("aria-invalid")).toBe("false");
    fireEvent.blur(field);
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByText("5 of at least 32 characters.")).toBeTruthy();
    // Save is held, and focus goes back to the field.
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(oobSettingsSet).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(field);
    fireEvent.change(field, { target: { value: `${"a".repeat(32)} b` } });
    expect(screen.getByText("Use visible ASCII characters only, with no spaces.")).toBeTruthy();
    fireEvent.change(field, { target: { value: "a".repeat(32) } });
    expect(field.getAttribute("aria-invalid")).toBe("false");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(oobSettingsSet).toHaveBeenCalledTimes(1));
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("checks secrets the way the engine does", () => {
    expect(secretProblem("a".repeat(31))).toBe("31 of at least 32 characters.");
    expect(secretProblem("a".repeat(32))).toBeNull();
    expect(secretProblem("a".repeat(512))).toBeNull();
    expect(secretProblem("a".repeat(513))).toBe("At most 512 characters.");
    expect(secretProblem(`${"a".repeat(32)}\u00e9`)).toContain("visible ASCII");
  });

  // F-05: the same table as aegis-core's `poll_addresses_are_accepted_as_aegis_oob_prints_them`.
  it("takes the poll address in the forms aegis-oob prints and the engine keeps", () => {
    const accepted: Array<[string, string]> = [
      ["127.0.0.1:8666", "http://127.0.0.1:8666"],
      [" 127.0.0.1:8899/ ", "http://127.0.0.1:8899"],
      ["[::1]:8666", "http://[::1]:8666"],
      ["localhost:8666", "http://localhost:8666"],
      ["HTTP://127.0.0.1:8666", "http://127.0.0.1:8666"],
      ["https://127.0.0.1:8666", "https://127.0.0.1:8666"],
      ["http://[::1]:8666/", "http://[::1]:8666"],
      ["http://127.0.0.1:8666/oob", "http://127.0.0.1:8666/oob"],
    ];
    for (const [raw, kept] of accepted) {
      expect(checkPollAddress(raw), raw).toEqual({ url: kept });
    }
    const refused: Array<[string, string]> = [
      ["127.0.0.1", "Add the poll port"],
      ["localhost", "Add the poll port"],
      ["::1:8666", "in brackets"],
      ["127.0.0.1:0", "1 to 65535"],
      ["127.0.0.1:70000", "1 to 65535"],
      ["127.0.0.1:8666/x", "plain address"],
      ["tcp://127.0.0.1:8666", "http:// or https://"],
      ["192.0.2.1:8666", "on this machine"],
      ["http://10.0.0.1:8666", "on this machine"],
      ["[2001:db8::1]:8666", "on this machine"],
    ];
    for (const [raw, said] of refused) {
      const got = checkPollAddress(raw);
      expect("problem" in got && got.problem.includes(said), `${raw}: ${JSON.stringify(got)}`).toBe(true);
    }
  });

  it("says why a poll address would be refused before saving, and saves the form aegis-oob prints", async () => {
    vi.mocked(oobSettings).mockResolvedValue(OFF);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobSettingsSet).mockResolvedValue(ON);
    render(<Polled projectId="p1" />);
    await waitFor(() => expect(oobSettings).toHaveBeenCalled());
    const field = screen.getByLabelText("Poll address of your aegis-oob server") as HTMLInputElement;
    expect(screen.getByText(/As aegis-oob prints it when it starts/)).toBeTruthy();
    fireEvent.change(field, { target: { value: "192.0.2.1:8666" } });
    expect(field.getAttribute("aria-invalid")).toBe("false");
    fireEvent.blur(field);
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(document.getElementById("collab-poll-problem")?.textContent).toContain("must be on this machine");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(oobSettingsSet).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(field);
    fireEvent.change(field, { target: { value: "127.0.0.1:8666" } });
    expect(field.getAttribute("aria-invalid")).toBe("false");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(oobSettingsSet).toHaveBeenCalledWith("p1", expect.objectContaining({ poll_url: "127.0.0.1:8666" })),
    );
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("says the settings were not read, keeps Save off and reads them again", async () => {
    vi.mocked(oobSettings)
      .mockRejectedValueOnce({ code: "internal", message: "database is locked" })
      .mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    render(<Polled projectId="p1" />);
    expect(await screen.findByText("Settings not read")).toBeTruthy();
    expect(screen.queryByText("Reading settings…")).toBeNull();
    expect((screen.getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
    const problem = screen.getByText(/settings could not be read/).closest("[role=alert]") as HTMLElement;
    fireEvent.click(within(problem).getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Client on")).toBeTruthy();
    expect(screen.queryByText(/settings could not be read/)).toBeNull();
  });

  it("never says there are no callbacks when they could not be read", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions)
      .mockRejectedValueOnce({ code: "internal", message: "database is locked" })
      .mockResolvedValueOnce([callback({ id: 7 })]);
    render(<Polled projectId="p1" />);
    expect(await screen.findByText(/Kept callbacks could not be loaded/)).toBeTruthy();
    expect(screen.queryByText("No callbacks yet")).toBeNull();
    const problem = screen.getByText(/Kept callbacks could not be loaded/).closest("[role=alert]") as HTMLElement;
    fireEvent.click(within(problem).getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("region", { name: "Callbacks received" })).toBeTruthy();
  });

  it("shows a failed payload under Payloads, not under the server settings", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobPayloadNew).mockRejectedValue({ code: "internal", message: "no room" });
    render(<Polled projectId="p1" />);
    const button = await screen.findByRole("button", { name: "New payload" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    const alert = await screen.findByText(/No payload was made: /);
    const section = alert.closest("section") as HTMLElement;
    expect(within(section).getByRole("heading", { name: "Payloads" })).toBeTruthy();
  });

  it("names the last good poll once a later one fails", async () => {
    vi.mocked(oobSettings).mockResolvedValue(ON);
    vi.mocked(oobInteractions).mockResolvedValue([]);
    vi.mocked(oobPoll)
      .mockResolvedValueOnce({ added: [], ignored: 0, warnings: [] })
      .mockRejectedValueOnce({ code: "unavailable", message: "connection refused" });
    render(<Polled projectId="p1" />);
    const pollNow = await screen.findByRole("button", { name: "Poll now" });
    // The first poll is made when the project opens.
    expect(await screen.findByText(/^Polled at /)).toBeTruthy();
    await waitFor(() => expect((pollNow as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(pollNow);
    expect(await screen.findByText(/^Last good poll at /)).toBeTruthy();
    expect((await screen.findByRole("alert")).textContent).toContain("connection refused");
  });

  it("does not stack a timed poll behind one still waiting", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      vi.mocked(oobSettings).mockResolvedValue(ON);
      vi.mocked(oobInteractions).mockResolvedValue([]);
      vi.mocked(oobPoll).mockReturnValue(new Promise(() => {}));
      render(<Polled projectId="p1" />);
      const pollNow = await screen.findByRole("button", { name: "Poll now" });
      await waitFor(() => expect((pollNow as HTMLButtonElement).disabled).toBe(false));
      fireEvent.click(pollNow);
      await vi.advanceTimersByTimeAsync(35_000);
      expect(oobPoll).toHaveBeenCalledTimes(1);
      expect(screen.getByRole("button", { name: "Polling…" })).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });
});
