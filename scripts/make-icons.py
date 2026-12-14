#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
"""Draw the Aegis app icons: Kiro on a blue tile, at the freedesktop sizes.

Kiro's shapes come from apps/desktop/src/kiro/mascot.ts, the same strings the
window draws as SVG, so the icon and the app always show the same Kiro. The
path reader below handles the commands that file uses: M, L, Q, A and Z.

Needs Pillow only. Run, then commit the outputs:

    python3 -I scripts/make-icons.py
"""

import math
import pathlib
import re
import sys

from PIL import Image, ImageChops, ImageDraw, ImageFilter

ROOT = pathlib.Path(__file__).resolve().parent.parent
MASCOT = ROOT / "apps/desktop/src/kiro/mascot.ts"
TAURI_ICONS = ROOT / "apps/desktop/src-tauri/icons"
SIZES = (16, 24, 32, 48, 64, 128, 256, 512, 1024)
GRID = 64  # mascot.ts draws on a 64 by 64 grid

TILE_CENTRE = (74, 56, 255)  # Kiro sheen
TILE_MID = (27, 0, 255)  # Kiro blue
TILE_EDGE = (16, 8, 92)
GLOW = (255, 255, 255)


def hex_rgb(value: str) -> tuple[int, int, int]:
    value = value.lstrip("#")
    return (int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16))


def read_mascot() -> dict[str, str]:
    text = MASCOT.read_text(encoding="utf-8")
    found = dict(re.findall(r'^export const (KIRO_\w+) = "([^"]*)";$', text, re.MULTILINE))
    needed = ("KIRO_BODY", "KIRO_FOOT_LEFT", "KIRO_FOOT_RIGHT", "KIRO_COLLAR", "KIRO_EYES_CONTENT",
              "KIRO_WHITE", "KIRO_INK", "KIRO_BLUE")
    missing = [name for name in needed if name not in found]
    if missing:
        raise SystemExit(f"{MASCOT.relative_to(ROOT)} lacks {', '.join(missing)}")
    return found


def _arc(x1, y1, rx, ry, large, sweep, x2, y2, steps=32):
    """Points along an SVG elliptical arc with no rotation, excluding the start."""
    if rx == 0 or ry == 0:
        return [(x2, y2)]
    hx, hy = (x1 - x2) / 2, (y1 - y2) / 2
    scale = (hx * hx) / (rx * rx) + (hy * hy) / (ry * ry)
    if scale > 1:
        rx, ry = rx * math.sqrt(scale), ry * math.sqrt(scale)
    num = rx * rx * ry * ry - rx * rx * hy * hy - ry * ry * hx * hx
    den = rx * rx * hy * hy + ry * ry * hx * hx
    co = math.sqrt(max(0.0, num / den)) if den else 0.0
    if large == sweep:
        co = -co
    cxp, cyp = co * rx * hy / ry, -co * ry * hx / rx
    cx, cy = cxp + (x1 + x2) / 2, cyp + (y1 + y2) / 2

    def angle(ux, uy, vx, vy):
        return math.atan2(ux * vy - uy * vx, ux * vx + uy * vy)

    start = angle(1, 0, (hx - cxp) / rx, (hy - cyp) / ry)
    delta = angle((hx - cxp) / rx, (hy - cyp) / ry, (-hx - cxp) / rx, (-hy - cyp) / ry)
    if not sweep and delta > 0:
        delta -= 2 * math.pi
    if sweep and delta < 0:
        delta += 2 * math.pi
    return [(cx + rx * math.cos(start + delta * i / steps), cy + ry * math.sin(start + delta * i / steps))
            for i in range(1, steps + 1)]


def flatten(path: str) -> list[list[tuple[float, float]]]:
    """Turns a path into closed polygons in grid units."""
    tokens = re.findall(r"[MLQAZ]|-?\d*\.?\d+", path)
    shapes: list[list[tuple[float, float]]] = []
    current: list[tuple[float, float]] = []
    x = y = 0.0
    i = 0
    command = ""

    def number() -> float:
        nonlocal i
        value = float(tokens[i])
        i += 1
        return value

    while i < len(tokens):
        if tokens[i] in "MLQAZ":
            command = tokens[i]
            i += 1
        if command == "M":
            if current:
                shapes.append(current)
            x, y = number(), number()
            current = [(x, y)]
            command = "L"
        elif command == "L":
            x, y = number(), number()
            current.append((x, y))
        elif command == "Q":
            cx, cy, nx, ny = number(), number(), number(), number()
            for k in range(1, 25):
                s = k / 24
                current.append(((1 - s) ** 2 * x + 2 * (1 - s) * s * cx + s * s * nx,
                                (1 - s) ** 2 * y + 2 * (1 - s) * s * cy + s * s * ny))
            x, y = nx, ny
        elif command == "A":
            rx, ry, _rotation, large, sweep, nx, ny = (number() for _ in range(7))
            current += _arc(x, y, rx, ry, int(large), int(sweep), nx, ny)
            x, y = nx, ny
        elif command == "Z":
            if current:
                shapes.append(current)
            current = []
            command = ""
        else:
            raise SystemExit(f"unsupported path data near token {i}: {tokens[i]!r}")
    if current:
        shapes.append(current)
    return shapes


def tile(big: int) -> tuple[Image.Image, Image.Image]:
    """The blue rounded tile and its mask."""
    margin = round(big * 0.06)
    mask = Image.new("L", (big, big), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (margin, margin, big - margin - 1, big - margin - 1), radius=round(big * 0.22), fill=255)
    # Radial gradient, brightest above the middle, drawn as rings.
    gradient = Image.new("RGB", (big, big), TILE_EDGE)
    paint = ImageDraw.Draw(gradient)
    cx, cy = big / 2, big * 0.38
    reach = big * 0.78
    rings = 96
    for k in range(rings, 0, -1):
        t = k / rings
        if t < 0.45:
            a, b, s = TILE_CENTRE, TILE_MID, t / 0.45
        else:
            a, b, s = TILE_MID, TILE_EDGE, (t - 0.45) / 0.55
        colour = tuple(round(a[j] + (b[j] - a[j]) * s) for j in range(3))
        r = reach * t
        paint.ellipse((cx - r, cy - r, cx + r, cy + r), fill=colour)
    gradient = gradient.filter(ImageFilter.GaussianBlur(big / 200))
    out = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    out.paste(gradient, (0, 0), mask)
    return out, mask


def draw(size: int, kiro: dict[str, str]) -> Image.Image:
    sample = 8 if size <= 64 else 4
    big = size * sample
    image, mask = tile(big)

    # Kiro spans about x 9..58 and y 4..61 of its grid; fit that box into the tile.
    left, top, right, bottom = 9.0, 4.0, 58.0, 61.0
    unit = big * 0.74 / max(right - left, bottom - top)
    ox = (big - (right - left) * unit) / 2 - left * unit
    oy = (big - (bottom - top) * unit) / 2 - top * unit + big * 0.015

    def points(shape):
        return [(ox + px * unit, oy + py * unit) for px, py in shape]

    white = hex_rgb(kiro["KIRO_WHITE"])
    ink = hex_rgb(kiro["KIRO_INK"])
    blue = hex_rgb(kiro["KIRO_BLUE"])

    # A soft light behind Kiro so the white reads against the blue.
    glow = Image.new("L", (big, big), 0)
    glow_paint = ImageDraw.Draw(glow)
    for key in ("KIRO_FOOT_LEFT", "KIRO_FOOT_RIGHT", "KIRO_BODY"):
        for shape in flatten(kiro[key]):
            glow_paint.polygon(points(shape), fill=150)
    glow = glow.filter(ImageFilter.GaussianBlur(big * 0.035))
    glow = ImageChops.multiply(glow, mask)
    image.paste(Image.new("RGBA", (big, big), GLOW + (255,)), (0, 0), glow.point(lambda v: v // 3))

    paint = ImageDraw.Draw(image)
    outline = max(1, round(unit * 0.9)) if size >= 32 else 0
    for key in ("KIRO_FOOT_LEFT", "KIRO_FOOT_RIGHT", "KIRO_BODY"):
        for shape in flatten(kiro[key]):
            pts = points(shape)
            paint.polygon(pts, fill=white)
            if outline:
                paint.line(pts + [pts[0]], fill=ink, width=outline, joint="curve")
    for shape in flatten(kiro["KIRO_COLLAR"]):
        paint.polygon(points(shape), fill=blue)
    for shape in flatten(kiro["KIRO_EYES_CONTENT"]):
        paint.polygon(points(shape), fill=ink)
    return image.resize((size, size), Image.Resampling.LANCZOS)


def main() -> int:
    kiro = read_mascot()
    TAURI_ICONS.mkdir(parents=True, exist_ok=True)
    for size in SIZES:
        draw(size, kiro).save(TAURI_ICONS / f"{size}x{size}.png", optimize=True)
    draw(512, kiro).save(TAURI_ICONS / "icon.png", optimize=True)
    print(f"wrote {len(SIZES) + 1} icons to {TAURI_ICONS.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
