// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { primaryActionKey } from "../ui/primaryAction";
import { useCallback, useMemo, useState } from "react";
import { formatError } from "../App";
import { sequencerCancel, sequencerRun } from "../api";
import type { ProjectId } from "../bindings/ProjectId";
import type { Scheme } from "../bindings/Scheme";
import type { SequencerReport } from "../bindings/SequencerReport";
import type { TokenSource } from "../bindings/TokenSource";
import { EmptyState } from "../ui/primitives";
import "./workbench.css";
import { MessageEditor } from "../ui/MessageEditor";

/** The largest run the engine accepts, mirrored so the form can say so. */
export const MAX_SEQUENCER_REQUESTS = 2000;

/** What a History row seeds the view with when sent to Sequencer. */
export interface SequencerSeed {
  scheme: Scheme;
  host: string;
  port: number;
  request: string;
}

type SourceKind = "cookie" | "header" | "delimited" | "regex";

const SOURCE_WORDS: Record<SourceKind, string> = {
  cookie: "Set-Cookie value",
  header: "Response header",
  delimited: "Between delimiters",
  regex: "Regex capture",
};

export function SequencerView(props: { projectId: ProjectId; seed?: SequencerSeed | null }) {
  const seed = props.seed ?? null;
  const [scheme, setScheme] = useState<Scheme>(seed?.scheme ?? "https");
  const [host, setHost] = useState(seed?.host ?? "");
  const [port, setPort] = useState(seed?.port ?? 443);
  const [http2, setHttp2] = useState(false);
  const [request, setRequest] = useState(seed?.request ?? "");
  const [count, setCount] = useState(200);

  const [sourceKind, setSourceKind] = useState<SourceKind>("cookie");
  const [cookieName, setCookieName] = useState("");
  const [headerName, setHeaderName] = useState("");
  const [after, setAfter] = useState("");
  const [before, setBefore] = useState("");
  const [pattern, setPattern] = useState("");
  const [group, setGroup] = useState(1);

  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<SequencerReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  const source = useMemo((): TokenSource => {
    switch (sourceKind) {
      case "header":
        return { header: { name: headerName } };
      case "delimited":
        return { delimited: { after, before } };
      case "regex":
        return { regex: { pattern, group } };
      default:
        return { cookie: { name: cookieName } };
    }
  }, [sourceKind, cookieName, headerName, after, before, pattern, group]);

  const problem = useMemo(() => {
    if (host.trim() === "") return "Set the target host.";
    if (request.trim() === "") return "Write the base request, or send one here from HTTP history.";
    if (count < 1) return "Collect at least one token.";
    if (sourceKind === "cookie" && cookieName.trim() === "") return "Name the cookie to read.";
    if (sourceKind === "header" && headerName.trim() === "") return "Name the response header.";
    if (sourceKind === "delimited" && after === "") return "Set the text the token comes after.";
    if (sourceKind === "regex" && pattern === "") return "Write the capture pattern.";
    return null;
  }, [host, request, count, sourceKind, cookieName, headerName, after, pattern]);

  const run = useCallback(async () => {
    if (problem !== null) return;
    setBusy(true);
    setError(null);
    try {
      setReport(
        await sequencerRun(props.projectId, {
          scheme,
          host: host.trim(),
          port,
          http2,
          request,
          count: Math.min(count, MAX_SEQUENCER_REQUESTS),
          source,
        }),
      );
    } catch (e) {
      setError(formatError(e));
    } finally {
      setBusy(false);
    }
  }, [problem, props.projectId, scheme, host, port, http2, request, count, source]);

  const stop = useCallback(() => {
    sequencerCancel(props.projectId).catch((e) => setError(formatError(e)));
  }, [props.projectId]);

  const maxBits = useMemo(() => {
    const bits = report?.analysis?.per_position_bits ?? [];
    return bits.length > 0 ? Math.max(...bits) : 0;
  }, [report]);

  return (
    <div className="sequencer-view" onKeyDown={primaryActionKey(() => void run(), !busy && problem === null)}>
      <header className="view-header">
        <h1>Sequencer</h1>
        <p className="view-sub">
          Sends the request many times through the scope gate, takes a token from each response, and
          estimates how much the tokens vary (their Shannon entropy). Use it on session or anti-CSRF
          tokens.
        </p>
      </header>

      <div className="sequencer-grid">
        <section className="sequencer-config">
          <div className="form-row">
            <label className="form-field">
              <span className="form-label">Target scheme</span>
              <select
                className="text-input"
                value={scheme}
                onChange={(e) => setScheme(e.target.value as Scheme)}
              >
                <option value="https">https</option>
                <option value="http">http</option>
              </select>
            </label>
            <label className="form-field grow">
              <span className="form-label">Target host</span>
              <input className="text-input mono" value={host} onChange={(e) => setHost(e.target.value)} />
            </label>
            <label className="form-field">
              <span className="form-label">Target port</span>
              <input
                className="text-input"
                type="number"
                value={port}
                onChange={(e) => setPort(Number(e.target.value) || 0)}
              />
            </label>
          </div>

          <div className="form-field">
            <span className="form-label" aria-hidden="true">
              Base request
            </span>
            <MessageEditor label="Base request" value={request} onChange={setRequest} minLines={10} />
          </div>

          <div className="form-row">
            <label className="form-field">
              <span className="form-label">Tokens to collect</span>
              <input
                className="text-input"
                type="number"
                min={1}
                max={MAX_SEQUENCER_REQUESTS}
                value={count}
                onChange={(e) => setCount(Number(e.target.value) || 0)}
              />
            </label>
            <label className="form-check">
              <input type="checkbox" checked={http2} onChange={(e) => setHttp2(e.target.checked)} /> HTTP/2
            </label>
          </div>

          <label className="form-field">
            <span className="form-label">Token location</span>
            <select
              className="text-input"
              value={sourceKind}
              onChange={(e) => setSourceKind(e.target.value as SourceKind)}
            >
              {(Object.keys(SOURCE_WORDS) as SourceKind[]).map((k) => (
                <option key={k} value={k}>
                  {SOURCE_WORDS[k]}
                </option>
              ))}
            </select>
          </label>

          {sourceKind === "cookie" && (
            <label className="form-field">
              <span className="form-label">Cookie name</span>
              <input className="text-input mono" value={cookieName} onChange={(e) => setCookieName(e.target.value)} />
            </label>
          )}
          {sourceKind === "header" && (
            <label className="form-field">
              <span className="form-label">Header name</span>
              <input className="text-input mono" value={headerName} onChange={(e) => setHeaderName(e.target.value)} />
            </label>
          )}
          {sourceKind === "delimited" && (
            <div className="form-row">
              <label className="form-field grow">
                <span className="form-label">After</span>
                <input className="text-input mono" value={after} onChange={(e) => setAfter(e.target.value)} />
              </label>
              <label className="form-field grow">
                <span className="form-label">Before</span>
                <input className="text-input mono" value={before} onChange={(e) => setBefore(e.target.value)} />
              </label>
            </div>
          )}
          {sourceKind === "regex" && (
            <div className="form-row">
              <label className="form-field grow">
                <span className="form-label">Pattern</span>
                <input className="text-input mono" value={pattern} onChange={(e) => setPattern(e.target.value)} />
              </label>
              <label className="form-field">
                <span className="form-label">Group</span>
                <input className="text-input" type="number" min={0} value={group} onChange={(e) => setGroup(Number(e.target.value) || 0)} />
              </label>
            </div>
          )}

          <div className="sequencer-actions">
            <button type="button" className="btn btn-primary" onClick={run} disabled={busy || problem !== null}>
              {busy ? "Collecting…" : "Start collection"}
            </button>
            {busy && (
              <button type="button" className="btn btn-danger" onClick={stop}>
                Stop
              </button>
            )}
            {problem !== null && <span className="sequencer-problem">{problem}</span>}
          </div>
        </section>

        <section className="sequencer-result">
          {error !== null && (
            <div className="notice notice-error ws-alert" role="status">
              {error}
            </div>
          )}
          {report === null ? (
            <EmptyState icon="list" title="No sample yet." level={2}>
              Set the target and token location, then collect a sample. More tokens give a surer
              estimate; 200 or more is a good start.
            </EmptyState>
          ) : (
            <>
              <p className="sequencer-verdict">{report.verdict}</p>
              <dl className="sequencer-stats">
                <div>
                  <dt>Collected</dt>
                  <dd>{report.collected}</dd>
                </div>
                <div>
                  <dt>Misses</dt>
                  <dd>{report.errors}</dd>
                </div>
                {report.analysis !== null && (
                  <>
                    <div>
                      <dt>Distinct</dt>
                      <dd>
                        {report.analysis.distinct} / {report.analysis.count}
                      </dd>
                    </div>
                    <div>
                      <dt>Length</dt>
                      <dd>
                        {report.analysis.min_len === report.analysis.max_len
                          ? report.analysis.min_len
                          : `${report.analysis.min_len}–${report.analysis.max_len}`}
                      </dd>
                    </div>
                    <div>
                      <dt>Characters used</dt>
                      <dd>{report.analysis.charset_size}</dd>
                    </div>
                    <div>
                      <dt>Variation by position</dt>
                      <dd title="The sum of each position's entropy. Positions are measured one at a time, so this is an upper bound: a hash of a predictable value scores as high as a random token.">
                        up to {report.analysis.total_bits.toFixed(1)} bits
                      </dd>
                    </div>
                  </>
                )}
              </dl>
              {report.truncated && (
                <p className="view-sub">Stopped at the {MAX_SEQUENCER_REQUESTS}-request cap.</p>
              )}

              {report.analysis !== null && report.analysis.per_position_bits.length > 0 && (
                <div className="sequencer-entropy">
                  <h2>Entropy by character position</h2>
                  <div className="entropy-bars">
                    {report.analysis.per_position_bits.map((b, i) => (
                      <div key={i} className="entropy-bar" title={`Position ${i + 1}: ${b.toFixed(2)} bits`}>
                        <div
                          className="entropy-fill"
                          style={{ height: `${maxBits > 0 ? (b / maxBits) * 100 : 0}%` }}
                        />
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {report.sample.length > 0 && (
                <div className="sequencer-sample">
                  <h2>Sample tokens</h2>
                  <pre className="mono">{report.sample.join("\n")}</pre>
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
}
