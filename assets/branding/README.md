# Aegis branding

The approved logo is locked. Never redraw, recolour or simplify it.

| Path | What it is |
|---|---|
| `source/aegis-logo-approved.png` | Approved source (1264×1264, on white). Byte copy of `Untitled Design.png`; checksum in `source/SHA256SUMS` |
| `generated/aegis-logo-transparent.png` | Same size, white background removed, including inside the top diamond (owner decision) |
| `generated/aegis-app-icon-source.png` | 1024×1024 padded icon source |
| `generated/aegis-emblem.png` | 640×640 emblem used inside the app |
| `generated/icons/` | 16 to 1024 px icons (copies go to `apps/desktop/src-tauri/icons/`) |
| `startup/startup.css` | Launch animation. Logic: `apps/desktop/src/startup/Startup.tsx` |

Regenerate with `python3 -I scripts/make-branding.py` (Pillow and NumPy). It
refuses a source file whose checksum differs.

The other files in this directory are the originals as supplied, plus two
1024 px exports that were already here. The build uses none of them.
