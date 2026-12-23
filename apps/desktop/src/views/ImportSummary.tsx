// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import type { ImportedProject } from "../bindings/ImportedProject";
import type { ScopeRule } from "../bindings/ScopeRule";
import { visibleText, visibleName } from "../tools/text";

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

function scopeLine(rule: ScopeRule["rule"]): string {
  const scheme = rule.scheme === null ? "" : `${rule.scheme}://`;
  const host =
    rule.host_kind === "subdomains" ? `${rule.host} and its subdomains` : rule.host_kind === "cidr" ? `addresses in ${rule.host}` : rule.host;
  const port = rule.port === null ? "" : `, port ${rule.port}`;
  const path = rule.path_prefix === null ? "" : `, paths under ${rule.path_prefix}`;
  return visibleText(`${rule.action === "include" ? "Include" : "Exclude"} ${scheme}${host}${port}${path}`);
}

/**
 * What an imported project archive brought that decides what Aegis sends or
 * where (ADR-0041 rule 6), shown before the project is opened. Scope is in
 * force as saved; everything else listed arrived turned off.
 */
export function ImportSummary({ imported }: { imported: ImportedProject }) {
  const { scope, match_rules: match, upstream, session_rules: sessions, collaborator } = imported;
  const turnedOff: string[] = [];
  if (match.length > 0) turnedOff.push("match and replace rules in Proxy, Match and replace");
  if (upstream.rules.length > 0) turnedOff.push("upstream rules in Settings, Upstream proxies");
  if (sessions.length > 0) turnedOff.push("session rules in Session");
  if (collaborator !== null) turnedOff.push("the Collaborator server in Collaborator");
  const nothingElse = turnedOff.length === 0 && upstream.proxies.length === 0;

  return (
    <section className="import-summary" aria-labelledby="import-summary-title">
      <h3 id="import-summary-title">What the archive brought</h3>
      <p>
        <strong>Scope, in force as saved:</strong>{" "}
        {scope.length === 0 ? "no rules, so nothing is in scope until you add some." : plural(scope.length, "rule")}
      </p>
      {scope.length > 0 && (
        <ul aria-label="Scope rules">
          {scope.map((r) => (
            <li key={r.id}>{scopeLine(r.rule)}</li>
          ))}
        </ul>
      )}
      {match.length > 0 && (
        <>
          <p>
            <strong>Match and replace, turned off:</strong> {plural(match.length, "rule")}
          </p>
          <ul aria-label="Match and replace rules">
            {match.map((r, i) => (
              <li key={i}>
                {r.comment !== "" ? `${visibleName(r.comment)}: ` : ""}
                <code>{visibleText(r.pattern)}</code> becomes <code>{r.replacement === "" ? "(nothing)" : visibleText(r.replacement)}</code>
              </li>
            ))}
          </ul>
        </>
      )}
      {upstream.proxies.length > 0 && (
        <>
          <p>
            <strong>Upstream proxies:</strong> {plural(upstream.proxies.length, "proxy", "proxies")}, with{" "}
            {upstream.rules.length === 0
              ? "no rules choosing them, so nothing goes through them."
              : `${plural(upstream.rules.length, "rule")} choosing them, turned off.`}{" "}
            Passwords are not in archives.
          </p>
          <ul aria-label="Upstream proxies">
            {upstream.proxies.map((p) => (
              <li key={p.id}>
                {visibleName(p.proxy.name)}: {p.proxy.kind.toUpperCase()} at{" "}
                <code>
                  {p.proxy.host.includes(":") ? `[${visibleText(p.proxy.host)}]` : visibleText(p.proxy.host)}:{p.proxy.port}
                </code>
              </li>
            ))}
          </ul>
        </>
      )}
      {sessions.length > 0 && (
        <p>
          <strong>Session rules, turned off:</strong> {sessions.join(", ")}
        </p>
      )}
      {collaborator !== null && (
        <p>
          <strong>Collaborator server, turned off:</strong> <code>{collaborator}</code>
        </p>
      )}
      {nothingElse ? (
        <p className="muted">It brought no match and replace rules, upstream proxies, session rules or Collaborator server.</p>
      ) : turnedOff.length > 0 ? (
        <p className="muted">
          Nothing turned off acts on your traffic until you turn it on. When you trust it, turn on{" "}
          {turnedOff.length === 1 ? turnedOff[0] : `${turnedOff.slice(0, -1).join(", ")} and ${turnedOff[turnedOff.length - 1]}`}.
        </p>
      ) : null}
    </section>
  );
}
