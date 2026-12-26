#!/usr/bin/env python3
"""Draws the app icon: a watchman whose head and body are a keyhole.

Run it after a change: apple/icon/draw.py. It needs rsvg-convert (librsvg) and
writes the pictures that Xcode reads."""
import json
import pathlib
import subprocess

APPLE = pathlib.Path(__file__).parent.parent

KEYHOLE = "M412 694 A184 184 0 1 1 612 694 L682 874 Q692 910 656 910 H368 Q332 910 342 874 Z"
CROWN = "M330 376 C244 334 196 292 222 242 C262 168 390 134 512 134 C634 134 762 168 802 242 C828 292 780 334 694 376 Z"
BAND = "M320 360 Q512 312 704 360 L700 440 Q512 392 324 440 Z"
PEAK = "M320 434 Q512 386 704 434 C744 484 734 526 684 530 Q512 466 340 530 C290 526 280 484 320 434 Z"


def svg(back, light, cap, band, peak, badge):
    ground = '<rect width="1024" height="1024" fill="url(#g)"/>' if back else ""
    top, bottom = back or ("#000", "#000")
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
<defs>
<linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{top}"/><stop offset="1" stop-color="{bottom}"/></linearGradient>
<linearGradient id="l" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{light[0]}"/><stop offset="1" stop-color="{light[1]}"/></linearGradient>
</defs>
{ground}
<path d="{KEYHOLE}" fill="url(#l)"/>
<path d="{CROWN}" fill="{cap}"/>
<path d="{BAND}" fill="{band}"/>
<path d="{PEAK}" fill="{peak}"/>
<circle cx="512" cy="240" r="42" fill="{badge}"/>
</svg>"""


LOOKS = {
    None: svg(("#2F6B5E", "#14382F"), ("#FFE7A3", "#F5B83D"), "#F4EFE3", "#C8452F", "#1B1F1E", "#F5B83D"),
    "dark": svg(("#1B2A27", "#0B1211"), ("#FFE08A", "#E0A02B"), "#D9D3C5", "#B23C28", "#000000", "#E0A02B"),
    # iOS gives this one its color, so it holds only light and shade.
    "tinted": svg(("#1A1A1A", "#000000"), ("#FFFFFF", "#C8C8C8"), "#E6E6E6", "#6E6E6E", "#2A2A2A", "#6E6E6E"),
}



def mac(drawing):
    """macOS draws the picture as it is, so it has its own round corners and
    the space around them."""
    inner = drawing.split(">", 1)[1].rsplit("</svg>", 1)[0]
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
<clipPath id="c"><rect width="1024" height="1024" rx="230"/></clipPath>
<g transform="translate(100 100) scale(0.8047)"><g clip-path="url(#c)">{inner}</g></g>
</svg>"""


def write(app, pictures):
    """pictures: file name, pixels, drawing, and what Xcode reads about it."""
    out = APPLE / app / "Assets.xcassets"
    icons = out / "AppIcon.appiconset"
    icons.mkdir(parents=True, exist_ok=True)
    for name, pixels, drawing, _ in pictures:
        subprocess.run(["rsvg-convert", "-w", str(pixels), "-h", str(pixels), "-o", icons / name], input=drawing.encode(), check=True)
    info = {"author": "xcode", "version": 1}
    images = [{"filename": name, **about} for name, _, _, about in pictures]
    (out / "Contents.json").write_text(json.dumps({"info": info}, indent=2) + "\n")
    (icons / "Contents.json").write_text(json.dumps({"images": images, "info": info}, indent=2) + "\n")


phone = []
for look, drawing in LOOKS.items():
    about = {"idiom": "universal", "platform": "ios", "size": "1024x1024"}
    if look:
        about["appearances"] = [{"appearance": "luminosity", "value": look}]
    phone.append((f"icon{'-' + look if look else ''}.png", 1024, drawing, about))
write("iOS", phone)
write("Mac", [
    (f"icon-{points}@{scale}x.png", points * scale, mac(LOOKS[None]), {"idiom": "mac", "scale": f"{scale}x", "size": f"{points}x{points}"})
    for points in (16, 32, 128, 256, 512) for scale in (1, 2)
])
