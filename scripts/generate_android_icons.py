#!/usr/bin/env python3
"""Generate Android launcher icons and the in-app DEHOUND logo from SVG."""

from pathlib import Path
import sys

try:
    import cairosvg
    from PIL import Image
except ImportError as exc:
    print(f"Missing dependency: {exc}", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "Assets" / "Dehound.svg"
RES = ROOT / "app" / "src" / "main" / "res"

if not SVG.is_file():
    raise SystemExit(f"DEHOUND logo not found: {SVG}")

# Render the original SVG at high resolution without modifying the source.
temp_png = ROOT / "dehound-logo-temp.png"
cairosvg.svg2png(
    url=str(SVG),
    write_to=str(temp_png),
    output_width=1024,
    output_height=1024,
)

with Image.open(temp_png) as image:
    logo = image.convert("RGBA")

# Logo used inside the native Android app.
drawable = RES / "drawable"
drawable.mkdir(parents=True, exist_ok=True)
logo.save(drawable / "dehound_logo.png", optimize=True)

# Adaptive icon foreground: transparent canvas and generous safe-zone padding.
foreground = Image.new("RGBA", (432, 432), (0, 0, 0, 0))
mark = logo.copy()
mark.thumbnail((300, 300), Image.Resampling.LANCZOS)
foreground.alpha_composite(
    mark,
    ((432 - mark.width) // 2, (432 - mark.height) // 2),
)
foreground.save(
    drawable / "dehound_launcher_foreground.png",
    optimize=True,
)

# Legacy launcher icons for older Android launchers.
densities = {
    "mdpi": 48,
    "hdpi": 72,
    "xhdpi": 96,
    "xxhdpi": 144,
    "xxxhdpi": 192,
}
background_color = (243, 241, 234, 255)

for density, size in densities.items():
    folder = RES / f"mipmap-{density}"
    folder.mkdir(parents=True, exist_ok=True)

    canvas = Image.new("RGBA", (size, size), background_color)
    icon = logo.copy()
    icon.thumbnail(
        (int(size * 0.76), int(size * 0.76)),
        Image.Resampling.LANCZOS,
    )
    canvas.alpha_composite(
        icon,
        ((size - icon.width) // 2, (size - icon.height) // 2),
    )

    canvas.save(folder / "ic_launcher.png", optimize=True)
    canvas.save(folder / "ic_launcher_round.png", optimize=True)

# Android 8+ adaptive launcher icon definitions.
adaptive = RES / "mipmap-anydpi-v26"
adaptive.mkdir(parents=True, exist_ok=True)

adaptive_xml = """<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@color/dehound_launcher_background" />
    <foreground android:drawable="@drawable/dehound_launcher_foreground" />
</adaptive-icon>
"""

(adaptive / "ic_launcher.xml").write_text(adaptive_xml, encoding="utf-8")
(adaptive / "ic_launcher_round.xml").write_text(
    adaptive_xml,
    encoding="utf-8",
)

# Add the icon background color without overwriting existing colors.
values = RES / "values"
values.mkdir(parents=True, exist_ok=True)
colors_file = values / "colors.xml"

if colors_file.exists():
    colors = colors_file.read_text(encoding="utf-8")
    if "dehound_launcher_background" not in colors:
        colors = colors.replace(
            "</resources>",
            '    <color name="dehound_launcher_background">#F3F1EA</color>\n'
            "</resources>",
        )
        colors_file.write_text(colors, encoding="utf-8")
else:
    colors_file.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <color name="dehound_launcher_background">#F3F1EA</color>
</resources>
""",
        encoding="utf-8",
    )

temp_png.unlink(missing_ok=True)
print("DEHOUND Android icon resources generated successfully.")