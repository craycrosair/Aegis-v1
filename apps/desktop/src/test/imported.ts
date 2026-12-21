// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import type { ImportedProject } from "../bindings/ImportedProject";

/** An imported archive that brought one of everything that changes traffic. */
export const BROUGHT: ImportedProject = {
  project: { id: "p9", name: "acme (2)", created_at: 1, archived: false },
  scope: [
    {
      id: 1,
      rule: {
        action: "include",
        scheme: "https",
        host_kind: "subdomains",
        host: "acme.test",
        port: null,
        path_prefix: null,
        allow_private: false,
        note: null,
      },
    },
  ],
  match_rules: [
    {
      enabled: false,
      target: "request_head",
      regex: false,
      pattern: "User-Agent: x",
      replacement: "User-Agent: y",
      comment: "agent",
    },
  ],
  upstream: {
    proxies: [
      {
        id: 3,
        proxy: { name: "their box", kind: "socks5", host: "203.0.113.9", port: 1080, allow_cleartext_credentials: false },
        has_credentials: false,
      },
    ],
    rules: [{ host_match: "any", host: "", port: null, upstream: 3, enabled: false }],
  },
  session_rules: ["refresh login"],
  collaborator: "https://oob.example.net",
};
