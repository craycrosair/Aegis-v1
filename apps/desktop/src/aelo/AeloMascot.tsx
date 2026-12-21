// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import {
  AELO_BLUE,
  AELO_BODY,
  AeloOLLAR,
  AELO_EYES_CONTENT,
  AELO_EYES_FOCUSED,
  AELO_EYES_IDLE,
  AELO_EYES_ROUND,
  AELO_EYES_SLEEPY,
  AELO_FOOT_LEFT,
  AELO_FOOT_RIGHT,
  AELO_GLINTS,
  AELO_INK,
  AELO_PUPILS,
  AELO_RIM,
  AELO_SLEEP_MARK,
  AELO_SWEAT,
  AELO_WHITE,
  type AeloMood,
} from "./mascot";

const EYES: Record<AeloMood, string> = {
  idle: AELO_EYES_IDLE,
  content: AELO_EYES_CONTENT,
  curious: AELO_EYES_ROUND,
  sleepy: AELO_EYES_SLEEPY,
  focused: AELO_EYES_FOCUSED,
  worried: AELO_EYES_ROUND,
};

/**
 * Aelo. Decorative unless `label` is given: then it is announced as an image
 * with that name.
 */
export function AeloMascot({
  mood = "idle",
  size = 48,
  label,
}: {
  mood?: AeloMood;
  size?: number;
  label?: string;
}) {
  const round = mood === "curious" || mood === "worried";
  return (
    <svg
      className="aelo-mascot"
      data-mood={mood}
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role={label === undefined ? undefined : "img"}
      aria-label={label}
      aria-hidden={label === undefined ? "true" : undefined}
      focusable="false"
    >
      <g fill={AELO_WHITE} stroke={AELO_RIM} strokeWidth={1.1} strokeLinejoin="round">
        <path d={AELO_FOOT_LEFT} />
        <path d={AELO_FOOT_RIGHT} />
        <path d={AELO_BODY} />
      </g>
      <path d={AeloOLLAR} fill={AELO_BLUE} />
      <path d={EYES[mood]} fill={AELO_INK} />
      {round && <path d={AELO_PUPILS} fill={AELO_BLUE} />}
      {round && <path d={AELO_GLINTS} fill="#FFFFFF" />}
      {mood === "worried" && <path d={AELO_SWEAT} fill="#9A92FF" />}
      {mood === "sleepy" && (
        <path
          d={AELO_SLEEP_MARK}
          fill="none"
          stroke="#9A92FF"
          strokeWidth={1.4}
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      )}
    </svg>
  );
}
