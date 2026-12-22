// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
// Shared by e2e/ui.mjs and e2e/a11y.mjs: serves the built frontend under the production
// CSP and provides the mocked Tauri IPC. Nothing here talks to a network host.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, "..", "dist");
export const shots = path.join(here, "..", "..", "..", "docs", "ui", "evidence");
fs.mkdirSync(shots, { recursive: true });

// Serve with the production CSP from tauri.conf.json, so a violation shows up as a console error.
const csp = JSON.parse(fs.readFileSync(path.join(here, "..", "src-tauri", "tauri.conf.json"), "utf8")).app.security.csp;
assert.ok(typeof csp === "string" && csp.includes("style-src 'self'"), "production CSP not found");

const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png" };
const server = http.createServer((req, res) => {
  const rel = new URL(req.url, "http://x").pathname.replace(/^\/+/, "") || "index.html";
  const file = path.join(dist, path.normalize(rel).replace(/^(\.\.[/\\])+/, ""));
  if (rel === "favicon.ico") {
    res.writeHead(204).end(); // a browser asks; the desktop webview does not
    return;
  }
  if (!file.startsWith(dist) || !fs.existsSync(file)) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, {
    "content-type": TYPES[path.extname(file)] ?? "application/octet-stream",
    "content-security-policy": csp,
  });
  fs.createReadStream(file).pipe(res);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
export const origin = `http://127.0.0.1:${server.address().port}`;
export const closeServer = () => server.close();

/** Every command the app is allowed to call. A new one fails the run until it is reviewed. */
export const KNOWN_COMMANDS = new Set([
  "app_info", "agent_bridge_status", "project_list", "project_last_opened", "project_create",
  "project_open", "project_rename", "project_set_archived", "project_delete",
  "project_set_settings", "scope_add_rule", "scope_remove_rule", "project_verify", "scope_check",
  "ca_status", "ca_create", "ca_unlock", "ca_lock", "ca_delete",
  "proxy_status", "proxy_start", "proxy_stop",
  "intercept_set", "intercept_list", "intercept_get", "intercept_decide",
  "history_query", "history_exchange", "history_annotate", "history_tags", "organizer_remove", "organizer_edit", "organizer_items", "organizer_add", "crawl_cancel", "crawl_progress", "crawl_run", "sequencer_cancel", "sequencer_run", "scan_report", "scan_cancel", "scan_pause", "scan_issue_dismiss", "scan_progress", "active_runs", "scan_issue_types", "scan_oob_state", "scan_active", "scan_clear", "scan_findings", "scan_occurrences", "scan_passive", "intruder_cancel", "intruder_run", "intruder_preview", "match_rules_test", "match_rules_set", "match_rules", "site_map",
  "env_list", "env_save", "env_delete", "env_set_active", "import_parse",
  "access_roles", "access_role_save", "access_role_delete", "access_run",
  "repeater_tabs", "repeater_save", "repeater_delete", "repeater_from_exchange", "repeater_send",
  "browser_status", "browser_open", "browser_remove_trust",
  "ai_settings_get", "ai_model_save", "ai_model_delete", "ai_set_active", "ai_models_discover",
  "ai_set_cloud_allowed", "ai_chat_get", "ai_chat_send", "ai_chat_clear", "ai_action_decide",
  "agent_share", "agent_shared",
]);

export function initScript(scenario) {
  const proj = { id: "p1", name: "Sample engagement", created_at: 1765000000000, archived: false };
  const detail = (rules) => ({
    project: proj,
    settings: { rate_per_sec: 5, max_redirects: 5, timeout_secs: 30 },
    rules,
    scope_revision: rules.length,
    history_count: 0,
  });
  const rule = (id, host) => ({
    id,
    rule: { action: "include", scheme: "https", host_kind: "exact", host, port: null, path_prefix: null, allow_private: false, note: null },
  });
  return `(() => {
    const scenario = ${JSON.stringify(scenario)};
    const proj = ${JSON.stringify(proj)};
    const rich = [
      { id: 1, rule: { action: "include", scheme: "https", host_kind: "subdomains", host: "internal-staging.engineering.platform.example.test", port: null, path_prefix: null, allow_private: false, note: "Primary staging environment for the platform team, approved in the 2026 test plan" } },
      { id: 2, rule: { action: "include", scheme: null, host_kind: "exact", host: "api.example.test", port: 8443, path_prefix: "/v2/customers/accounts/transactions/export/archive/2026", allow_private: false, note: null } },
      { id: 3, rule: { action: "include", scheme: "http", host_kind: "cidr", host: "10.20.30.0/24", port: null, path_prefix: null, allow_private: true, note: "Lab VLAN" } },
      { id: 4, rule: { action: "exclude", scheme: null, host_kind: "exact", host: "billing.internal-staging.engineering.platform.example.test", port: null, path_prefix: "/admin", allow_private: false, note: "Never touch billing" } },
      { id: 5, rule: { action: "include", scheme: "https", host_kind: "cidr", host: "2001:db8:abcd:0012:0000:0000:0000:0000/64", port: 443, path_prefix: null, allow_private: false, note: null } },
    ];
    let rules = scenario === "project" ? [(${rule})(1, "app.example.test")] : scenario === "scoperich" ? rich : [];
    let created = scenario === "project" || scenario === "scoperich";
    const detail = (r) => (${detail})(r);
    window.__calls = [];
    window.__TAURI_INTERNALS__ = {
      transformCallback: () => 0,
      invoke: async (cmd, args) => {
        window.__calls.push(cmd);
        switch (cmd) {
          case "app_info": return { name: "Aegis", version: "0.1.0" };
          case "agent_bridge_status": return { state: "listening", detail: null };
          case "project_list": return created ? [proj] : [];
          case "project_last_opened": return created ? "p1" : null;
          case "project_create": created = true; return proj;
          case "project_open": return detail(rules);
          case "project_set_settings": case "project_verify": case "project_rename": case "project_set_archived": return null;
          case "scope_remove_rule": rules = rules.filter((r) => r.id !== args.ruleId && r.id !== args.rule_id); return detail(rules);
          case "scope_add_rule": rules = [...rules, (${rule})(rules.length + 1, args.rule.host)]; return detail(rules);
          case "proxy_status": return { running: false, address: null, problem: null, intercept_requests: false, intercept_responses: false, held: 0, ca_needed: false };
          case "proxy_stop": return null;
          case "intercept_list": return [];
          case "history_query": return { rows: [], next: null };
          case "history_tags": return [];
          case "site_map": return { entries: [], truncated: false };
          case "match_rules": return [];
          case "match_rules_set": return args.rules;
          case "match_rules_test": return { changed: null };
          case "env_list": return { active: null, environments: [] };
          case "access_roles": return [];
          case "intruder_preview": return { total: 0, positions: 0, match_terms: [], extract_terms: [], rows: [], truncated: false };
          case "intruder_run": return { total: 0, positions: 0, match_terms: [], extract_terms: [], rows: [], truncated: false };
          case "intruder_cancel": return null;
          case "scan_passive": return [];
          case "scan_findings": return [];
          case "scan_occurrences": return [];
          case "scan_clear": return null;
          case "scan_active": return [];
          case "scan_cancel": return null;
          case "scan_pause": return true;
          case "scan_issue_dismiss": return null;
          case "scan_progress": return null;
          case "active_runs": return { scan: false, crawl: false, intruder: false, sequencer: false };
          case "scan_issue_types": return [];
          case "scan_oob_state": return { on: false, payload_domain: null, reason: "the out-of-band client is off for this project; turn it on in Collaborator settings" };
          case "scan_report": return "<!doctype html><html></html>";
          case "sequencer_run": return { collected: 0, errors: 0, sample: [], analysis: null, verdict: "", truncated: false };
          case "sequencer_cancel": return null;
          case "crawl_run": return { pages_fetched: 0, links_found: 0, truncated: false, findings: [], exchange_ids: [] };
          case "crawl_cancel": return null;
          case "crawl_progress": return null;
          case "organizer_add": return { id: 1, exchange_id: null, scheme: "https", method: "GET", host: "", path: "/", status: null, title: "", note: "", state: "open", created_at: 0 };
          case "organizer_items": return [];
          case "organizer_edit": return { id: 1, exchange_id: null, scheme: "https", method: "GET", host: "", path: "/", status: null, title: "", note: "", state: "open", created_at: 0 };
          case "organizer_remove": return null;
          case "repeater_tabs": return [];
          case "browser_status": return [];
          case "ca_status": return { state: "missing", protection: null, fingerprint: null, subject: null, not_before: null, not_after: null, root_pem: null };
          case "ai_settings_get": return { models: [], active: null };
          case "ai_chat_get": return { entries: [], busy: false, cloud_allowed: false };
          case "agent_shared": return null;
          case "agent_share": return args.id ?? null;
          case "scope_check": return { allowed: rules.length > 0, canonical: args.url, reason: rules.length > 0 ? "Matches include rule 1" : "No include rule matches" };
          default: throw { code: "unknown", message: "unmocked command " + cmd };
        }
      },
    };
  })();`;
}
