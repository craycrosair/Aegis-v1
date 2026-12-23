// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// How an upstream proxy (ADR-0044) is named wherever one is shown.
import type { UpstreamKind } from "./bindings/UpstreamKind";

export const UPSTREAM_KIND_LABELS: Record<UpstreamKind, string> = {
  http: "HTTP proxy",
  https: "HTTPS proxy (TLS to the proxy)",
  socks5: "SOCKS5",
};

/** `host:port`, with an IPv6 address in brackets. */
export function upstreamAddress(proxy: { host: string; port: number }): string {
  return `${proxy.host.includes(":") ? `[${proxy.host}]` : proxy.host}:${proxy.port}`;
}
