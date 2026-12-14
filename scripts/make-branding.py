#!/usr/bin/env python3
"""Generate every Aegis icon from the approved logo. Never redraws the artwork.

Needs Pillow and NumPy. Run after the approved source changes, then commit the
outputs:

    python3 -I scripts/make-branding.py

The white background becomes transparent: everything connected to the image
border, and the enclosed diamond (the owner does not want it filled).
"""

import hashlib
import pathlib
import sys

import numpy as np
from PIL import Image, ImageFilter

ROOT = pathlib.Path(__file__).resolve().parent.parent
BRANDING = ROOT / "assets/branding"
SOURCE = BRANDING / "source/aegis-logo-approved.png"
SOURCE_SHA256 = (BRANDING / "source/SHA256SUMS").read_text().split()[0]
GENERATED = BRANDING / "generated"
TAURI_ICONS = ROOT / "apps/desktop/src-tauri/icons"

SIZES = (16, 24, 32, 48, 64, 128, 256, 512, 1024)
WHITE = 235  # every channel above this is background, not emblem
DIAMOND = (365, 631)  # (row, column) inside the enclosed diamond
EDGE_PX = 5  # filter size covering the anti-aliased rim (2 px each side)


def background_mask(white: np.ndarray) -> np.ndarray:
    """White connected to the border or the diamond (4-neighbour flood fill)."""
    height, width = white.shape
    seen = np.zeros_like(white)
    stack = [(0, 0), DIAMOND]
    seen[0, 0] = seen[DIAMOND] = True
    while stack:
        y, x = stack.pop()
        for v, u in ((y + 1, x), (y - 1, x), (y, x + 1), (y, x - 1)):
            if 0 <= v < height and 0 <= u < width and white[v, u] and not seen[v, u]:
                seen[v, u] = True
                stack.append((v, u))
    return seen


def grow(mask: np.ndarray) -> np.ndarray:
    image = Image.fromarray(mask.astype(np.uint8) * 255)
    return np.array(image.filter(ImageFilter.MaxFilter(EDGE_PX))) > 0


def cut_out(rgb: np.ndarray) -> np.ndarray:
    """RGBA: original pixels inside, estimated coverage on the rim only."""
    outside = background_mask(rgb.min(axis=2) > WHITE)
    near_outside = grow(outside)
    near_emblem = grow(~outside)
    solid = ~near_outside
    rim = near_outside & near_emblem

    out = np.dstack([rgb, np.where(solid, 255, 0)]).astype(np.float64)

    # The gradient runs vertically, so a rim pixel's true colour is the colour
    # of the solid pixels in its row (or the nearest row that has some).
    rows = np.flatnonzero((solid & (rgb.min(axis=2) <= 200)).any(axis=1))
    colours = np.array(
        [np.median(rgb[y][solid[y] & (rgb[y].min(axis=1) <= 200)], axis=0) for y in rows]
    )
    for y in np.flatnonzero(rim.any(axis=1)):
        colour = colours[np.abs(rows - y).argmin()]
        ink = 255.0 - colour
        alpha = np.clip((255.0 - rgb[y][rim[y]]) @ ink / (ink @ ink), 0.0, 1.0)
        out[y][rim[y]] = np.column_stack([np.tile(colour, (alpha.size, 1)), alpha * 255])
    return out.round().astype(np.uint8)


def square(emblem: Image.Image, size: int, fill: float) -> Image.Image:
    """Centre the emblem on a transparent square, `fill` of its width."""
    side = round(emblem.width / fill)
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.paste(emblem, ((side - emblem.width) // 2, (side - emblem.height) // 2))
    # Resize premultiplied, so transparent pixels cannot bleed into the edges.
    return canvas.convert("RGBa").resize((size, size), Image.Resampling.LANCZOS).convert("RGBA")


def main() -> int:
    if hashlib.sha256(SOURCE.read_bytes()).hexdigest() != SOURCE_SHA256:
        print("make-branding: the source logo is not the approved file", file=sys.stderr)
        return 1
    rgb = np.array(Image.open(SOURCE).convert("RGB"))
    transparent = Image.fromarray(cut_out(rgb), "RGBA")
    emblem = transparent.crop(transparent.getbbox())

    # Compositing back onto white must give the approved artwork again.
    white = Image.new("RGBA", transparent.size, "white")
    white.alpha_composite(transparent)
    error = np.abs(np.array(white.convert("RGB"), dtype=int) - rgb.astype(int)).max(axis=2)
    print(f"round trip on white: mean error {error.mean():.4f}, "
          f"pixels off by more than 24: {(error > 24).sum()} of {error.size}")

    for directory in (GENERATED / "icons", TAURI_ICONS):
        directory.mkdir(parents=True, exist_ok=True)
    transparent.save(GENERATED / "aegis-logo-transparent.png", optimize=True)
    square(emblem, 1024, 0.90).save(GENERATED / "aegis-app-icon-source.png", optimize=True)
    # The in-app emblem: tightly framed, sharp at 2x on the startup screen.
    square(emblem, 640, 0.98).save(GENERATED / "aegis-emblem.png", optimize=True)

    for size in SIZES:
        # Small icons get less padding so the strokes stay legible.
        icon = square(emblem, size, 0.96 if size <= 32 else 0.90)
        icon.save(GENERATED / "icons" / f"aegis-{size}.png", optimize=True)
        icon.save(TAURI_ICONS / f"{size}x{size}.png", optimize=True)
    # Tauri takes the window icon from the first PNG listed in tauri.conf.json.
    square(emblem, 256, 0.90).save(TAURI_ICONS / "icon.png", optimize=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
