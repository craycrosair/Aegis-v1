// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import type { ReactNode } from "react";
import { markHidden } from "./MarkedText";

/**
 * Raw HTTP text with line numbers and light syntax colour. Text only: never
 * parsed as HTML. Hidden characters show as `\u{…}` codes (MarkedText).
 */
export function HttpView({ raw, label }: { raw: string; label: string }) {
  const lines = raw.split("\n");
  const blank = lines.indexOf("");
  const bodyStart = blank === -1 ? lines.length : blank;
  return (
    <pre className="http" aria-label={label} tabIndex={0}>
      {lines.map((line, i) => {
        let content: ReactNode = markHidden(line);
        if (i < bodyStart) {
          if (i === 0) {
            const req = /^([A-Z]+)( .*)$/.exec(line);
            const res = /^(HTTP\/[\d.]+ )(\d)(\d\d.*)$/.exec(line);
            if (req) {
              content = (
                <>
                  <span className="m">{markHidden(req[1] ?? "")}</span>
                  {markHidden(req[2] ?? "")}
                </>
              );
            } else if (res) {
              content = (
                <>
                  {markHidden(res[1] ?? "")}
                  <span className={`s${res[2]}`}>
                    {res[2]}
                    {markHidden(res[3] ?? "")}
                  </span>
                </>
              );
            }
          } else {
            const colon = line.indexOf(":");
            if (colon > 0) {
              content = (
                <>
                  <span className="hn">{markHidden(line.slice(0, colon))}</span>:
                  <span className="hv">{markHidden(line.slice(colon + 1))}</span>
                </>
              );
            }
          }
        }
        return (
          <div className="http-line" key={i}>
            <span className="http-ln" aria-hidden="true">
              {i + 1}
            </span>
            <span>{content === "" ? "​" : content}</span>
          </div>
        );
      })}
    </pre>
  );
}
