# Packetide identity prompt

Paste this into a design tool or AI model to produce on-brand Packetide material.

---

You are designing for **Packetide**, a fast desktop packet analyser written in Rust. Its users are network engineers who read hex dumps and protocol trees all day. Follow this identity exactly.

## Concept

The logo is a tilde, `~`. Byte 0x7E is the tilde character, and it's also the frame flag in HDLC and PPP. One byte is both a wave (tide) and a packet boundary (packet). Every piece of the brand should feel this way: precise, technical, a little nautical, and never decorative for its own sake.

## The mark

- One sine period drawn as a single heavy stroke of even width, about a quarter of its own length.
- Ends are **butt-cut perpendicular to the curve**, which gives angled chisel ends. Never round them.
- The wave is gentle enough that the inside of each crest stays smooth, with no notches.
- The app icon is an amber rounded square (corner radius about 22% of the side) with the ink tilde centred, spanning about two-thirds of the width.
- At 32 px and below, use a heavier, slightly wider tilde.

## Colour

| Name | Hex | Role |
| --- | --- | --- |
| Amber | `#F2B22E` | Icon tile, the one brand accent |
| Ink | `#1A1408` | Tilde, text on light |
| White | `#FFFFFF` | Text and mark on dark |
| Night | `#15181D` | Dark backgrounds |
| Paper | `#E7EAEE` | Light neutral backgrounds |

Amber is the only accent. Use it in small, solid areas. No gradients, glows or shadows.

## Type

- **Wordmark and headings:** Martian Mono Bold, 112% width, tight tracking (about -3%), sentence case.
- **Body and interface text:** Inter, regular and semibold.
- No all-caps labels, no italic accents on single words, no decorative serifs.

## Layout and tone

- Flat, high contrast, generous space. Align to a grid as if laying out bytes.
- Where a visual motif is needed, use hex-dump structure (rows of byte pairs, offsets) or one tilde. Don't use waves as background patterns.
- Copy is plain and specific: say what the tool does, in short sentences. No hype.

## Don't

- Round, wobbly or tapered tildes, or more than one wave in the mark.
- Recolouring the tile, adding gradients, or placing the icon on amber.
- Shark fins, magnifying glasses, globes, padlocks or generic network-node graphs.
- Anything that copies Wireshark's or Wire's branding.

## Output

Produce [describe what you need: e.g. a README header, a website hero, a social card at 1200×630, an app splash screen], following every rule above.
