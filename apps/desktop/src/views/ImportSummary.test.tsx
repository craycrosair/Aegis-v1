// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { BROUGHT } from "../test/imported";
import { ImportSummary } from "./ImportSummary";

afterEach(cleanup);

describe("ImportSummary", () => {
  it("lists what the archive brought and says what is off and where to turn it on", () => {
    render(<ImportSummary imported={BROUGHT} />);
    const scope = screen.getByRole("list", { name: "Scope rules" });
    expect(within(scope).getByText("Include https://acme.test and its subdomains")).toBeTruthy();
    expect(screen.getByText(/Scope, in force as saved/)).toBeTruthy();
    expect(screen.getByRole("list", { name: "Match and replace rules" }).textContent).toContain("User-Agent: x");
    // Each upstream is named with the host it would send traffic to.
    expect(screen.getByRole("list", { name: "Upstream proxies" }).textContent).toBe("their box: SOCKS5 at 203.0.113.9:1080");
    expect(screen.getByText(/1 rule choosing them, turned off/)).toBeTruthy();
    expect(screen.getByText(/refresh login/)).toBeTruthy();
    expect(screen.getByText("https://oob.example.net")).toBeTruthy();
    expect(screen.getByText(/Nothing turned off acts on your traffic/).textContent).toContain(
      "match and replace rules in Proxy, Match and replace, upstream rules in Settings, Upstream proxies, session rules in Session and the Collaborator server in Collaborator",
    );
  });

  it("says plainly when an archive brought nothing that changes traffic", () => {
    render(
      <ImportSummary
        imported={{ ...BROUGHT, scope: [], match_rules: [], upstream: { proxies: [], rules: [] }, session_rules: [], collaborator: null }}
      />,
    );
    expect(screen.getByText(/no rules, so nothing is in scope/)).toBeTruthy();
    expect(screen.getByText(/It brought no match and replace rules/)).toBeTruthy();
    expect(screen.queryByText(/Nothing turned off/)).toBeNull();
  });
});
