#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
"""Draw the plain Aegis text-mark icons at the freedesktop sizes.

The mark is a neutral rounded square with the word "Aegis" in Inter Bold. Below
48 px the word is not legible, so those sizes carry the letter "A" only. This is
the interim mark until the product icon is designed (see docs/ui/DESIGN_SYSTEM.md).

Needs Pillow and the Inter font (Debian: fonts-inter). Run, then commit the
outputs:

    python3 -I scripts/make-icons.py
"""

import pathlib
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
TAURI_ICONS = ROOT / "apps/desktop/src-tauri/icons"
FONT = pathlib.Path("/usr/share/fonts/opentype/inter/Inter-Bold.otf")
SIZES = (16, 24, 32, 48, 64, 128, 256, 512, 1024)
BACKGROUND = (43, 47, 54, 255)
INK = (245, 246, 248, 255)
SCALE = 4  # drawn larger, then reduced, for smooth edges


def draw(size: int) -> Image.Image:
    big = size * SCALE
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    paint = ImageDraw.Draw(image)
    margin = round(big * 0.06)
    paint.rounded_rectangle(
        (margin, margin, big - margin - 1, big - margin - 1),
        radius=round(big * 0.2),
        fill=BACKGROUND,
    )
    text = "Aegis" if size >= 48 else "A"
    width_share = 0.72 if text == "Aegis" else 0.5
    points = big
    font = ImageFont.truetype(str(FONT), points)
    while points > 4:
        font = ImageFont.truetype(str(FONT), points)
        left, top, right, bottom = paint.textbbox((0, 0), text, font=font)
        if right - left <= big * width_share and bottom - top <= big * 0.6:
            break
        points -= max(1, points // 40)
    left, top, right, bottom = paint.textbbox((0, 0), text, font=font)
    x = (big - (right - left)) / 2 - left
    y = (big - (bottom - top)) / 2 - top
    paint.text((x, y), text, font=font, fill=INK)
    return image.resize((size, size), Image.Resampling.LANCZOS)


def main() -> int:
    if not FONT.is_file():
        print(f"missing font: {FONT} (install fonts-inter)", file=sys.stderr)
        return 1
    TAURI_ICONS.mkdir(parents=True, exist_ok=True)
    for size in SIZES:
        draw(size).save(TAURI_ICONS / f"{size}x{size}.png", optimize=True)
    draw(512).save(TAURI_ICONS / "icon.png", optimize=True)
    print(f"wrote {len(SIZES) + 1} icons to {TAURI_ICONS.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
