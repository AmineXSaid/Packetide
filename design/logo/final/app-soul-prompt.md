# Packetide app soul prompt

Paste this into a design tool or AI model before any UI work on the main app.

---

Design the interface of **Packetide**, a packet analyser for people who read network traffic for a living. Its logo is a heavy ink tilde with chisel-cut ends on an amber tile. The tilde is byte 0x7E: both a wave and a packet boundary.

**The soul:** a calm instrument. Think of a ship's chart table at night: dark, quiet, exact, with one warm lamp. The data is the hero; the interface steps back. Nothing glows, nothing bounces, nothing shouts. When the app speaks, it's short and precise.

**Colour:**
- Night `#15181D` base, with surfaces only a step or two lighter (`#1C2027`, `#242932`).
- Text in soft white `#E6E8EB`, secondary text in muted grey `#8B929C`.
- Amber `#F2B22E` is the one warm lamp. Use it only for what needs attention right now: the selected row, keyboard focus, the active filter. Never as decoration.
- Status colours are muted and earthy, never neon: green `#7FA68A`, red `#C9705F`, blue `#7C9CBF`.
- The light theme mirrors this: Paper `#E7EAEE` base, Ink `#1A1408` text, the same amber.

**Type:**
- Inter for the interface.
- A clear monospace for data, aligned like a hex dump.
- Martian Mono Bold only for the wordmark and rare large headings.
- Sentence case everywhere. No all-caps labels.

**Shape and space:**
- Flat surfaces, thin dividers instead of boxes, small corner radii (4–6 px).
- No gradients, shadows or glass.
- Dense but breathable: tight rows for data, generous margins around them.
- Everything sits on a strict grid, like bytes in a row.

**Motion:** almost none. Instant response to every action. If something moves, it's under 120 ms and shows what changed.

**Feel in one line:** precise like a hex dump, calm like still water, with one amber light showing where you are.
