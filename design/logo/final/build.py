"""Build the Packetide 0x7E logo set. Run from this folder: python3 build.py"""
import math, os
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

AMBER, INK, WHITE = "#F2B22E", "#1A1408", "#FFFFFF"

def tilde(x0=11, x1=53, amp=6.5, w=11.0, cy=32.0, n=80):
    """One sine period, stroked with butt-cut (chisel) ends. Returns SVG path attributes."""
    L = x1 - x0
    pts = [(x0 + L * i / n, cy - amp * math.sin(2 * math.pi * i / n)) for i in range(n + 1)]
    d = "M" + " L".join(f"{x:.2f} {y:.2f}" for x, y in pts)
    return f'd="{d}" fill="none" stroke-width="{w}" stroke-linecap="butt" stroke-linejoin="round"'

def tile_svg(path, size=64, rx=14):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="{size}" height="{size}">'
            f'<rect width="64" height="64" rx="{rx}" fill="{AMBER}"/><path {path} stroke="{INK}"/></svg>\n')

def mark_svg(path, fill):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="6 16 52 32"><path {path} stroke="{fill}"/></svg>\n'

STD = tilde()
SMALL = tilde(x0=8, x1=56, amp=6.5, w=14)  # for 32 px and below

def wordmark_path(text="Packetide", font="MartianMono.woff2", size=40):
    f = TTFont(font); gs = f.getGlyphSet(); cmap = f.getBestCmap()
    upm = f["head"].unitsPerEm; s = size / upm; asc = f["hhea"].ascent
    x, d = 0.0, []
    for ch in text:
        g = cmap[ord(ch)]; pen = SVGPathPen(gs)
        gs[g].draw(TransformPen(pen, (s, 0, 0, -s, x, asc * s)))
        d.append(pen.getCommands()); x += gs[g].width * s
    return " ".join(d), x, asc * s

def write(name, text):
    with open(name, "w") as fh: fh.write(text)

os.makedirs("png", exist_ok=True)
write("packetide-icon.svg", tile_svg(STD))
write("packetide-icon-small.svg", tile_svg(SMALL))
write("packetide-mark-black.svg", mark_svg(STD, INK))
write("packetide-mark-white.svg", mark_svg(STD, WHITE))
wd, ww, wh = wordmark_path()
H = 64; ty = (H - 40) / 2 + 2
for name, col in (("packetide-lockup.svg", INK), ("packetide-lockup-dark.svg", WHITE)):
    write(name, f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {64 + 16 + ww:.0f} {H}">'
                f'<rect width="64" height="64" rx="14" fill="{AMBER}"/><path {STD} stroke="{INK}"/>'
                f'<path transform="translate(80 {ty:.1f})" d="{wd}" fill="{col}"/></svg>\n')
print("svg done, wordmark width", round(ww))
