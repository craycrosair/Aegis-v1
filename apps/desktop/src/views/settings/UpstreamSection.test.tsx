// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { UpstreamSettings } from "../../bindings/UpstreamSettings";
import { keyboardProblems } from "../../test/keyboardAudit";

const api = vi.hoisted(() => ({
  upstreamSettings: vi.fn(),
  upstreamProxySave: vi.fn(),
  upstreamProxyDelete: vi.fn(),
  upstreamRulesSet: vi.fn(),
}));
vi.mock("../../api", () => api);

import { UpstreamSection } from "./UpstreamSection";

const SAVED: UpstreamSettings = {
  proxies: [
    {
      id: 4,
      proxy: {
        name: "jump host",
        kind: "socks5",
        host: "127.0.0.1",
        port: 1080,
        allow_cleartext_credentials: false,
      },
      has_credentials: true,
    },
  ],
  rules: [{ host_match: "domain", host: "corp.example.test", port: null, upstream: 4, enabled: true }],
};

beforeEach(() => {
  api.upstreamSettings.mockResolvedValue(SAVED);
  api.upstreamProxySave.mockResolvedValue(SAVED.proxies[0]);
  api.upstreamProxyDelete.mockResolvedValue(undefined);
  api.upstreamRulesSet.mockImplementation((_id: string, rules: unknown) => Promise.resolve(rules));
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function shown() {
  render(<UpstreamSection projectId="p1" />);
  await screen.findByText("jump host");
}

describe("Upstream proxy settings (ADR-0044)", () => {
  it("says what an upstream does not change, including where names are looked up", async () => {
    await shown();
    expect(screen.getByText(/looks up every target name on this computer/)).toBeTruthy();
    expect(screen.getByText(/even through a SOCKS jump host/)).toBeTruthy();
    expect(
      screen.getByText(/model calls and the Collaborator poll do not use an upstream proxy/),
    ).toBeTruthy();
    expect(
      screen.getByText(/Requests that Aelo or an agent proposes and you approve use these proxies too/),
    ).toBeTruthy();
    expect(screen.getByText(/desktop keyring only/)).toBeTruthy();
    expect(screen.getByText(/user name and password in the keyring/)).toBeTruthy();
  });

  it("adds a proxy with a password for the keyring, and warns before clear text", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: "Add upstream proxy" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "office" } });
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "http" } });
    fireEvent.change(screen.getByLabelText(/^Host/), { target: { value: "proxy.office.test" } });
    fireEvent.change(screen.getByLabelText("Port"), { target: { value: "3128" } });
    fireEvent.click(screen.getByRole("checkbox", { name: /asks for a user name and password/ }));
    fireEvent.change(screen.getByLabelText("User name"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "s3cret" } });
    expect(screen.getByText(/anyone on the network between this computer and the proxy/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Save upstream proxy" }));
    await waitFor(() => expect(api.upstreamProxySave).toHaveBeenCalledTimes(1));
    expect(api.upstreamProxySave).toHaveBeenCalledWith(
      "p1",
      null,
      {
        name: "office",
        kind: "http",
        host: "proxy.office.test",
        port: 3128,
        allow_cleartext_credentials: false,
      },
      { action: "set", user: "alice", password: "s3cret" },
    );
    await screen.findByText(/Upstream proxy saved/);
  });

  it("offers no clear-text box for an HTTPS upstream and never sends it ticked", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: "Edit jump host" }));
    fireEvent.click(screen.getByRole("checkbox", { name: /Send the user name and password unencrypted/ }));
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "https" } });
    expect(screen.queryByRole("checkbox", { name: /unencrypted/ })).toBeNull();
    // Another kind is another upstream: its password is not kept.
    fireEvent.click(screen.getByRole("radio", { name: "Remove them from the keyring" }));
    fireEvent.click(screen.getByRole("button", { name: "Save upstream proxy" }));
    await waitFor(() => expect(api.upstreamProxySave).toHaveBeenCalledTimes(1));
    const [, id, proxy, credentials] = api.upstreamProxySave.mock.calls[0] as unknown[];
    expect(id).toBe(4);
    expect(proxy).toMatchObject({ kind: "https", allow_cleartext_credentials: false });
    expect(credentials).toEqual({ action: "clear" });
  });

  it("asks for the password again when the upstream moves", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: "Edit jump host" }));
    expect(screen.getByRole("radio", { name: "Keep the ones in the keyring" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText(/^Host/), { target: { value: "10.0.0.9" } });
    expect(screen.queryByRole("radio", { name: "Keep the ones in the keyring" })).toBeNull();
    expect(screen.getByText(/stored user name and password are not\s+kept/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Save upstream proxy" }));
    await screen.findByText(/Enter both the user name and the password/);
    expect(api.upstreamProxySave).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("User name"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "new" } });
    fireEvent.click(screen.getByRole("button", { name: "Save upstream proxy" }));
    await waitFor(() => expect(api.upstreamProxySave).toHaveBeenCalledTimes(1));
    expect(api.upstreamProxySave.mock.calls[0]?.[3]).toEqual({ action: "set", user: "alice", password: "new" });
  });

  it("shows the engine's refusal as it is", async () => {
    api.upstreamProxyDelete.mockRejectedValueOnce({
      code: "invalid_input",
      message: "a rule still uses this upstream proxy; change or remove that rule first",
    });
    await shown();
    fireEvent.click(screen.getByRole("button", { name: "Delete jump host" }));
    await screen.findByText(/a rule still uses this upstream proxy/);
  });

  it("saves rules in order with ports as numbers and refuses a bad port first", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    fireEvent.change(screen.getByLabelText("Rule 2 goes"), { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Rule 2 port, empty for any"), { target: { value: "99999" } });
    fireEvent.click(screen.getByRole("button", { name: "Save rules" }));
    await screen.findByText(/Rule 2: enter a port from 1 to 65535/);
    expect(api.upstreamRulesSet).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Rule 2 port, empty for any"), { target: { value: "8443" } });
    fireEvent.click(screen.getByRole("button", { name: "Move rule 2 up" }));
    // A rule can be turned off without being removed.
    fireEvent.click(screen.getByRole("checkbox", { name: "Rule 2 on" }));
    fireEvent.click(screen.getByRole("button", { name: "Save rules" }));
    await waitFor(() => expect(api.upstreamRulesSet).toHaveBeenCalledTimes(1));
    expect(api.upstreamRulesSet).toHaveBeenCalledWith("p1", [
      { host_match: "any", host: "", port: 8443, upstream: null, enabled: true },
      { host_match: "domain", host: "corp.example.test", port: null, upstream: 4, enabled: false },
    ]);
    await screen.findByText(/Rules saved/);
  });

  it("can be used from the keyboard", async () => {
    await shown();
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("keeps rules that are not saved yet when a proxy is saved or deleted (U-18)", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    fireEvent.change(screen.getByLabelText("Rule 2 matches"), { target: { value: "exact" } });
    fireEvent.change(screen.getByLabelText("Rule 2 host"), { target: { value: "new.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Add upstream proxy" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "office" } });
    fireEvent.change(screen.getByLabelText(/^Host/), { target: { value: "proxy.office.test" } });
    fireEvent.change(screen.getByLabelText("Port"), { target: { value: "3128" } });
    fireEvent.click(screen.getByRole("button", { name: "Save upstream proxy" }));
    await screen.findByText(/Upstream proxy saved/);
    await waitFor(() => expect(api.upstreamSettings).toHaveBeenCalledTimes(2));
    expect((screen.getByLabelText("Rule 2 host") as HTMLInputElement).value).toBe("new.example.test");
    // Saving them makes the engine's list the one shown again.
    fireEvent.click(screen.getByRole("button", { name: "Save rules" }));
    await waitFor(() => expect(api.upstreamRulesSet).toHaveBeenCalledTimes(1));
    expect(api.upstreamRulesSet.mock.calls[0]?.[1]).toHaveLength(2);
  });

  it("shows a hidden character in a proxy's name as its code", async () => {
    const [saved] = SAVED.proxies;
    if (saved === undefined) throw new Error("no proxy");
    const name = "corp\u202Eyxorp";
    api.upstreamSettings.mockResolvedValue({ ...SAVED, proxies: [{ ...saved, proxy: { ...saved.proxy, name } }] });
    const { container } = render(<UpstreamSection projectId="p1" />);
    expect(await screen.findByText("corp\\u{202E}yxorp")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Delete corp\\u{202E}yxorp" })).toBeTruthy();
    expect(container.innerHTML).not.toContain("\u202E");
  });

  it("does not turn a rule for a deleted proxy into a direct connection", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    api.upstreamSettings.mockResolvedValue({ proxies: [], rules: [] });
    fireEvent.click(screen.getByRole("button", { name: /Delete/ }));
    const confirm = screen.queryAllByRole("button", { name: /^Delete/ });
    if (api.upstreamProxyDelete.mock.calls.length === 0) fireEvent.click(confirm[confirm.length - 1] as HTMLElement);
    await waitFor(() => expect(screen.getAllByText("Deleted proxy")).toHaveLength(2));
    fireEvent.click(screen.getByRole("button", { name: "Save rules" }));
    expect((await screen.findByRole("alert")).textContent).toContain("its proxy was deleted");
    expect(api.upstreamRulesSet).not.toHaveBeenCalled();
  });
});
