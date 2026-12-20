// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// Offers the interception certificate at the moment it matters: the proxy is
// running and in-scope HTTPS would pass through unread without it. One press
// creates it in the desktop keyring, or unlocks a keyring certificate; a
// passphrase-sealed one is unlocked in Proxy settings, where the passphrase is
// asked for.
import { useEffect, useState } from "react";
import { caCreate, caStatus, caUnlock } from "../api";
import { formatError } from "../App";
import type { CaStatus } from "../bindings/CaStatus";
import { notify } from "./toast";

export function CertificateNotice(props: {
  workspace: boolean;
  /** Called once the certificate exists and is unlocked, to re-read the proxy. */
  onReady: () => void;
  onOpenSettings: () => void;
}) {
  const [ca, setCa] = useState<CaStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    caStatus().then(
      (status) => {
        if (!cancelled) setCa(status);
      },
      (err: unknown) => {
        if (!cancelled) setError(formatError(err));
      },
    );
    return () => {
      cancelled = true;
    };
  }, []);

  const act = async (work: () => Promise<CaStatus>, done: string) => {
    setBusy(true);
    setError(null);
    try {
      const status = await work();
      setCa(status);
      if (status.state === "unlocked") {
        notify("ok", done);
        props.onReady();
      }
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  };

  const locked = ca?.state === "locked";
  const sealed = locked && ca?.protection === "passphrase";
  return (
    <div
      className={`notice notice-inline certificate-notice ${props.workspace ? "ws-alert" : "section-alert"}`}
      role="status"
    >
      <span>
        <strong>{locked ? "The interception certificate is locked," : "HTTPS needs the interception certificate."}</strong>{" "}
        {locked
          ? "so HTTPS to your targets passes through unread."
          : "Until Aegis has one, HTTPS to your targets passes through unread. Only the browsers Aegis opens will trust it."}
        {error !== null && <span className="certificate-error"> {error}</span>}
      </span>
      <span className="certificate-actions">
        {sealed ? (
          <button type="button" className="btn btn-sm btn-primary" onClick={props.onOpenSettings}>
            Unlock with passphrase
          </button>
        ) : locked ? (
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={busy}
            onClick={() => void act(() => caUnlock(null), "Certificate unlocked. In-scope HTTPS is read and recorded again.")}
          >
            {busy ? "Unlocking…" : "Unlock"}
          </button>
        ) : (
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={busy || ca === null}
            onClick={() =>
              void act(
                () => caCreate(null),
                "Certificate created in the desktop keyring. Browsers Aegis opens from now on trust it.",
              )
            }
          >
            {busy ? "Creating…" : "Create certificate"}
          </button>
        )}
        {!sealed && (
          <button type="button" className="btn btn-sm btn-ghost" onClick={props.onOpenSettings}>
            {locked ? "Proxy settings" : "Use a passphrase"}
          </button>
        )}
      </span>
    </div>
  );
}
