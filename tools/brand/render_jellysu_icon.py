"""Render JellySU launcher and splash artwork from the checked-in icon source.

The source is the owner-supplied square portrait. Launcher foregrounds are full-bleed;
splash assets are rounded tiles centred on a transparent canvas so the system can frame
them without introducing another background colour.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "docs/assets/brand/jellysu_icon_source.jpg"
RES = ROOT / "manager/src/main/res"

# Android density buckets: (resource directory, pixels per 108 dp).
DENSITIES = (("mdpi", 1.0), ("hdpi", 1.5), ("xhdpi", 2.0), ("xxhdpi", 3.0), ("xxxhdpi", 4.0))

# Canvas sizes already used by the splash theme.
SPLASH_BRAND_CANVAS = {"mdpi": 288, "hdpi": 432, "xhdpi": 576, "xxhdpi": 864, "xxxhdpi": 1152}


def load_source() -> Image.Image:
    with Image.open(SOURCE) as image:
        return image.convert("RGB")


def rounded_tile(source: Image.Image, canvas_size: int, content_size: int) -> Image.Image:
    """Centred rounded-square portrait with transparent margins."""
    canvas = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    tile = source.resize((content_size, content_size), Image.Resampling.LANCZOS).convert("RGBA")
    mask = Image.new("L", (content_size, content_size), 0)
    radius = round(content_size * 0.22)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, content_size - 1, content_size - 1), radius, fill=255)
    tile.putalpha(mask)
    offset = (canvas_size - content_size) // 2
    canvas.alpha_composite(tile, (offset, offset))
    return canvas


def write_png(image: Image.Image, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    image.save(path, format="PNG", optimize=True)


def write_release_marks(source: Image.Image) -> None:
    # Keep a compact square copy for repository hosts and README headers.
    write_png(source.resize((640, 640), Image.Resampling.LANCZOS),
              ROOT / "docs/assets/brand/jellysu-icon.png")


def render() -> None:
    source = load_source()
    for bucket, scale in DENSITIES:
        foreground = round(108 * scale)
        # Full-bleed adaptive foreground; the launcher applies its own shape mask.
        adaptive = source.resize((foreground, foreground), Image.Resampling.LANCZOS)
        write_png(adaptive, RES / f"drawable-{bucket}/ic_launcher_foreground.png")
        legacy_size = round(108 * scale)
        legacy = rounded_tile(source, legacy_size, round(legacy_size * 0.84))
        write_png(legacy, RES / f"drawable-{bucket}/ic_launcher_splash.png")
        brand_canvas = SPLASH_BRAND_CANVAS[bucket]
        brand = rounded_tile(source, brand_canvas, round(brand_canvas * 2 / 3))
        write_png(brand, RES / f"drawable-{bucket}/maplesu_splash_brand.png")
    write_release_marks(source)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report source/output identity only")
    args = parser.parse_args()
    if args.check:
        print(f"source {SOURCE.relative_to(ROOT)} {SOURCE.stat().st_size} bytes")
        return 0
    render()
    print("rendered JellySU adaptive icon, splash tile and release mark")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
