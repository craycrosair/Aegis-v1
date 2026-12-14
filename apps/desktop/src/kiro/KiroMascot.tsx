// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
import {
  KIRO_BLUE,
  KIRO_BODY,
  KIRO_COLLAR,
  KIRO_EYES_CONTENT,
  KIRO_EYES_FOCUSED,
  KIRO_EYES_IDLE,
  KIRO_EYES_ROUND,
  KIRO_EYES_SLEEPY,
  KIRO_FOOT_LEFT,
  KIRO_FOOT_RIGHT,
  KIRO_GLINTS,
  KIRO_INK,
  KIRO_PUPILS,
  KIRO_RIM,
  KIRO_SLEEP_MARK,
  KIRO_SWEAT,
  KIRO_WHITE,
  type KiroMood,
} from "./mascot";

const EYES: Record<KiroMood, string> = {
  idle: KIRO_EYES_IDLE,
  content: KIRO_EYES_CONTENT,
  curious: KIRO_EYES_ROUND,
  sleepy: KIRO_EYES_SLEEPY,
  focused: KIRO_EYES_FOCUSED,
  worried: KIRO_EYES_ROUND,
};

/**
 * Kiro. Decorative unless `label` is given: then it is announced as an image
 * with that name.
 */
export function KiroMascot({
  mood = "idle",
  size = 48,
  label,
}: {
  mood?: KiroMood;
  size?: number;
  label?: string;
}) {
  const round = mood === "curious" || mood === "worried";
  return (
    <svg
      className="kiro-mascot"
      data-mood={mood}
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role={label === undefined ? undefined : "img"}
      aria-label={label}
      aria-hidden={label === undefined ? "true" : undefined}
      focusable="false"
    >
      <g fill={KIRO_WHITE} stroke={KIRO_RIM} strokeWidth={1.1} strokeLinejoin="round">
        <path d={KIRO_FOOT_LEFT} />
        <path d={KIRO_FOOT_RIGHT} />
        <path d={KIRO_BODY} />
      </g>
      <path d={KIRO_COLLAR} fill={KIRO_BLUE} />
      <path d={EYES[mood]} fill={KIRO_INK} />
      {round && <path d={KIRO_PUPILS} fill={KIRO_BLUE} />}
      {round && <path d={KIRO_GLINTS} fill="#FFFFFF" />}
      {mood === "worried" && <path d={KIRO_SWEAT} fill="#9A92FF" />}
      {mood === "sleepy" && (
        <path
          d={KIRO_SLEEP_MARK}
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
