// Launch sequence: the animation is CSS only; this file holds the loading screen
// until the two read-only commands the app already allows have answered.
import { useEffect, useRef, useState } from "react";
import emblem from "../../../../assets/branding/generated/aegis-emblem.png";
import "../../../../assets/branding/startup/startup.css";
import App, { formatError, type LoadState } from "../App";
import { agentBridgeStatus, appInfo } from "../api";
import type { AppInfo } from "../bindings/AppInfo";
import type { BridgeStatus } from "../bindings/BridgeStatus";

/** Earliest hand-over: the animation, then a short rest on the finished logo. */
export const INTRO_MS = 1800;
export const REDUCED_INTRO_MS = 700;
/** Must match the fade-out in startup.css. */
export const FADE_MS = 450;
/** A command that has not answered by now is reported as failed. */
export const COMMAND_TIMEOUT_MS = 10_000;

/** Start anyway if no frame is reported, for example in a hidden window. */
export const PAINT_FALLBACK_MS = 4000;

const LOADING = { status: "loading" } as const;

function withTimeout<T>(promise: Promise<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(
      () => reject(new Error("No answer from the Rust backend")),
      COMMAND_TIMEOUT_MS,
    );
    promise.then(resolve, reject).finally(() => window.clearTimeout(timer));
  });
}

function settle<T>(
  command: () => Promise<T>,
  done: (state: LoadState<T>) => void,
) {
  withTimeout(command()).then(
    (data) => done({ status: "ready", data }),
    (err: unknown) => done({ status: "error", message: formatError(err) }),
  );
}

export function Startup() {
  const [attempt, setAttempt] = useState(0);
  const [backend, setBackend] = useState<LoadState<AppInfo>>(LOADING);
  const [agent, setAgent] = useState<LoadState<BridgeStatus>>(LOADING);
  const [playing, setPlaying] = useState(false);
  const emblemRef = useRef<HTMLImageElement>(null);
  const [introDone, setIntroDone] = useState(false);
  const [splashGone, setSplashGone] = useState(false);

  // The first paint can lag the window by seconds (software rendering). The
  // animation waits for it, or the sweep would play unseen.
  useEffect(() => {
    let cancelled = false;
    let frame = 0;
    const play = () => {
      if (!cancelled) setPlaying(true);
    };
    const fallback = window.setTimeout(play, PAINT_FALLBACK_MS);
    const decoded = emblemRef.current?.decode?.() ?? Promise.resolve();
    void decoded
      .catch(() => undefined)
      .then(() => {
        if (cancelled) return;
        frame = window.requestAnimationFrame(() => {
          frame = window.requestAnimationFrame(play);
        });
      });
    return () => {
      cancelled = true;
      window.clearTimeout(fallback);
      window.cancelAnimationFrame(frame);
    };
  }, []);

  useEffect(() => {
    if (!playing) return;
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    const timer = window.setTimeout(
      () => setIntroDone(true),
      reduced ? REDUCED_INTRO_MS : INTRO_MS,
    );
    return () => window.clearTimeout(timer);
  }, [playing]);

  useEffect(() => {
    let cancelled = false;
    settle(appInfo, (state) => {
      if (!cancelled) setBackend(state);
    });
    settle(agentBridgeStatus, (state) => {
      if (!cancelled) setAgent(state);
    });
    return () => {
      cancelled = true;
    };
  }, [attempt]);

  const open = introDone && backend.status === "ready" && agent.status !== "loading";

  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => setSplashGone(true), FADE_MS);
    return () => window.clearTimeout(timer);
  }, [open]);

  const retry = () => {
    setBackend(LOADING);
    setAgent(LOADING);
    setAttempt((n) => n + 1);
  };

  const failure = introDone && backend.status === "error" ? backend.message : null;

  return (
    <>
      {open && <App initial={{ info: backend.data, bridge: agent }} />}
      {!splashGone && (
        <div
          className={`startup${playing ? " startup-playing" : ""}${open ? " startup-leaving" : ""}${failure ? " startup-failed" : ""}`}
          aria-hidden={open || undefined}
        >
          <div className="startup-stage">
            <div className="startup-logo">
              <img
                ref={emblemRef}
                className="startup-emblem"
                src={emblem}
                alt=""
                draggable={false}
              />
            </div>
            <h1 className="startup-name">Aegis</h1>
            <div className="startup-panel">
              {failure === null && (
                <div className="startup-loader" role="progressbar" aria-label="Starting Aegis" />
              )}
              {failure !== null && (
                <div className="startup-error" role="alert">
                  <p className="startup-error-title">Aegis could not start</p>
                  <p className="startup-error-detail">{failure}</p>
                  <button type="button" className="startup-retry" onClick={retry}>
                    Retry
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
