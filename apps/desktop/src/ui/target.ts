// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// One field for a target: a host, an address or a URL, as an operator would
// paste it from a brief. It becomes one include rule. The engine validates the
// rule again (validate_rule), so this only reads the operator's words; it never
// decides what is allowed.
import type { ScopeRuleInput } from "../bindings/ScopeRuleInput";

export type TargetResult = { rule: ScopeRuleInput } | { error: string };

/** Hosts on this computer or a private network: they need allow_private. */
export function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return true;
  if (h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:")) return h.includes(":");
  const parts = h.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p))) return false;
  const [a, b] = parts.map(Number) as [number, number, number, number];
  return (
    a === 10 ||
    a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  );
}

/**
 * Reads "app.test", "https://app.test:8443/api", "*.app.test" or
 * "192.168.1.20". A scheme in the text limits the rule to it; without one the
 * rule covers both. A path becomes the rule's path prefix.
 */
export function parseTarget(text: string): TargetResult {
  let rest = text.trim();
  if (rest === "") return { error: "Type a host, an address or a URL." };
  let scheme: ScopeRuleInput["scheme"] = null;
  const schemeMatch = /^(https?):\/\//i.exec(rest);
  if (schemeMatch?.[1] !== undefined) {
    scheme = schemeMatch[1].toLowerCase() as "http" | "https";
    rest = rest.slice(schemeMatch[0].length);
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rest)) {
    return { error: "Only http and https targets can be tested." };
  }
  let subdomains = false;
  if (rest.startsWith("*.")) {
    subdomains = true;
    rest = rest.slice(2);
  }
  const slash = rest.search(/[/?#]/);
  const authority = slash < 0 ? rest : rest.slice(0, slash);
  const tail = slash < 0 ? "" : rest.slice(slash);
  if (authority.includes("@")) return { error: "Leave the user name out of the target." };
  let host = authority;
  let port: number | null = null;
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(authority);
  if (bracketed?.[1] !== undefined) {
    host = bracketed[1];
    port = bracketed[2] !== undefined ? Number(bracketed[2]) : null;
  } else {
    const hostPort = /^([^:]+):(\d+)$/.exec(authority);
    if (hostPort?.[1] !== undefined && hostPort[2] !== undefined) {
      host = hostPort[1];
      port = Number(hostPort[2]);
    }
  }
  if (host === "") return { error: "Type a host, an address or a URL." };
  if (port !== null && (port < 1 || port > 65535)) return { error: "The port must be between 1 and 65535." };
  const path = tail.split(/[?#]/)[0] ?? "";
  return {
    rule: {
      action: "include",
      scheme,
      host_kind: subdomains ? "subdomains" : "exact",
      host: host.toLowerCase().replace(/\.$/, ""),
      port,
      path_prefix: path === "" || path === "/" ? null : path,
      allow_private: isPrivateHost(host),
      note: null,
    },
  };
}

/** The address a browser opens for a rule: its scheme (https when any), host, port and path. */
export function ruleUrl(rule: ScopeRuleInput): string | null {
  if (rule.host_kind === "cidr") return null;
  const host = rule.host.includes(":") ? `[${rule.host}]` : rule.host;
  const port = rule.port !== null ? `:${rule.port}` : "";
  return `${rule.scheme ?? "https"}://${host}${port}${rule.path_prefix ?? "/"}`;
}
