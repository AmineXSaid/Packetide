# Packetide logo (0x7E)

The mark is a tilde. Byte 0x7E is `~`, and it's also the frame flag in HDLC and PPP: one byte that is both a wave and a packet boundary.

## Files

| File | Use |
| --- | --- |
| `packetide-icon.svg` | App icon, 48 px and up |
| `packetide-icon-small.svg` | App icon, 32 px and below (heavier stroke) |
| `png/icon-*.png` | 16 to 1024 px exports |
| `favicon.ico` | 16, 32 and 48 px |
| `packetide-lockup.svg` | Icon and wordmark on light backgrounds |
| `packetide-lockup-dark.svg` | Icon and wordmark on dark backgrounds |
| `packetide-mark-black.svg`, `packetide-mark-white.svg` | Tilde only, one colour |

## Colours

- Amber `#F2B22E`: icon tile
- Ink `#1A1408`: tilde, wordmark on light
- White `#FFFFFF`: wordmark and mark on dark

## Type

The wordmark is Martian Mono Bold at 112% width, outlined to paths, so no font is needed to use it.

## Rules

- Keep the chisel-cut ends. They're what separates this tilde from a generic wave.
- Use the small icon at 32 px and below.
- Don't recolour the tile or add gradients or shadows.

## Rebuild

```bash
python3 build.py
node export.js
```

`build.py` needs `fonttools` and `brotli`. `export.js` needs Playwright. Rebuild `favicon.ico` from `png/icon-16/32/48.png` with Pillow.
