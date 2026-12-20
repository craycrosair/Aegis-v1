// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { isPrivateHost, parseTarget, ruleUrl } from "./target";

function rule(text: string) {
  const r = parseTarget(text);
  if ("error" in r) throw new Error(r.error);
  return r.rule;
}

describe("parseTarget", () => {
  it("takes a bare host as both schemes, any port", () => {
    expect(rule("App.Test.")).toEqual({
      action: "include",
      scheme: null,
      host_kind: "exact",
      host: "app.test",
      port: null,
      path_prefix: null,
      allow_private: false,
      note: null,
    });
  });

  it("keeps a URL's scheme, port and path, and drops its query", () => {
    expect(rule("https://shop.test:8443/api/v2?x=1#top")).toMatchObject({
      scheme: "https",
      host: "shop.test",
      port: 8443,
      path_prefix: "/api/v2",
    });
  });

  it("reads *. as the host and its subdomains", () => {
    expect(rule("*.corp.test")).toMatchObject({ host_kind: "subdomains", host: "corp.test" });
  });

  it("marks local and private addresses so the engine allows them", () => {
    expect(rule("http://127.0.0.1:3000")).toMatchObject({ scheme: "http", port: 3000, allow_private: true });
    expect(rule("[::1]:8080")).toMatchObject({ host: "::1", port: 8080, allow_private: true });
    expect(isPrivateHost("10.2.3.4")).toBe(true);
    expect(isPrivateHost("172.20.0.1")).toBe(true);
    expect(isPrivateHost("172.32.0.1")).toBe(false);
    expect(isPrivateHost("juice.local")).toBe(true);
    expect(isPrivateHost("fd.shop.test")).toBe(false);
  });

  it("says what is wrong instead of guessing", () => {
    expect(parseTarget("  ")).toEqual({ error: "Type a host, an address or a URL." });
    expect(parseTarget("ftp://files.test")).toEqual({ error: "Only http and https targets can be tested." });
    expect(parseTarget("https://me@app.test")).toEqual({ error: "Leave the user name out of the target." });
    expect(parseTarget("app.test:70000")).toEqual({ error: "The port must be between 1 and 65535." });
  });

  it("gives the address a browser should open", () => {
    expect(ruleUrl(rule("app.test"))).toBe("https://app.test/");
    expect(ruleUrl(rule("http://[::1]:8080/admin"))).toBe("http://[::1]:8080/admin");
  });
});
