# Tide: the Packetide design system

This is the design system for the Packetide desktop app (GPUI, Windows, DirectX 11). It grows from the 0x7E logo: a heavy ink tilde with chisel-cut ends on an amber tile.

Colour values live in `tokens.py`, which writes `tokens.json` and the contrast report in `contrast.txt`. `theme.rs` shows how the tokens map into GPUI. Edit the tokens in `tokens.py` only, then run `python3 tokens.py`.

---

## 1. Principles

1. **The data is the hero.** Chrome recedes. Packets, fields and bytes get the contrast, the space and the best type.
2. **One warm light.** Amber marks only what needs attention now: selection, focus, the active filter, provisional data. If everything is amber, nothing is.
3. **Exact, like a hex dump.** Everything snaps to a 4 px grid. Columns align, numbers are tabular, and nothing is approximately placed.
4. **Never block, never hide.** No modal waits, no silent shortcuts. If data is provisional, bounded or quarantined, the UI says so in place.
5. **Muscle memory first.** Wireshark's layout, menus, shortcuts and context menus stay where analysts expect them. Tide changes how things look, never where they are.

---

## 2. Colour

### 2.1 Semantic tokens

Always use semantic tokens in code. Never use raw hex values.

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| `bg.app` | `#000000` | `#E7EAEE` | Window background, menu bar, toolbar |
| `bg.surface` | `#0A0A0A` | `#FFFFFF` | Panes: packet list, details, bytes |
| `bg.raised` | `#141414` | `#F6F7F9` | Column headers, menus, popovers, dialogs |
| `bg.row-alt` | `#070707` | `#F7F8FA` | Alternating rows (off by default) |
| `bg.hover` | `#1A1A1A` | `#ECEFF3` | Hovered rows, menu items, buttons |
| `bg.selected` | `#2E2510` | `#FBE8BC` | Selected row in the focused pane |
| `bg.selected-unfocused` | `#1F1F1F` | `#E3E6EB` | Selected row when its pane isn't focused |
| `bg.input` | `#050505` | `#FFFFFF` | Filter bar and text fields |
| `border.subtle` | `#1F1F1F` | `#E1E4E9` | Pane dividers, row separators, menu edges |
| `border.strong` | `#2E2E2E` | `#C6CBD3` | Input borders, splitter handles on hover |
| `text.primary` | `#EDEDED` | `#1A1408` | Data, labels, menu text |
| `text.secondary` | `#A3A3A3` | `#545C66` | Column headers, offsets, hints, status text |
| `text.disabled` | `#6B6B6B` | `#868D97` | Disabled items only, never on selected rows |
| `accent` | `#F2B22E` | `#F2B22E` | Fills: selection bar, active toggle, primary button |
| `accent.text` | `#F2B22E` | `#8A5A00` | Amber text and links |
| `on-accent` | `#1A1408` | `#1A1408` | Text and icons on amber fills |
| `focus` | `#F2B22E` | `#A87400` | Keyboard focus ring |
| `success` | `#86B092` | `#2F6E44` | Valid filter, capture running |
| `danger` | `#DE8573` | `#A8402E` | Invalid filter, errors, quarantine |
| `info` | `#8EAACB` | `#3A6390` | Bounded-RAM mode, neutral notices |
| `filter.valid` | `#0E1C12` | `#E3F3E7` | Filter bar background: valid |
| `filter.invalid` | `#2A120F` | `#FBE3DE` | Filter bar background: invalid |
| `filter.warn` | `#271E0C` | `#FCF0D2` | Filter bar background: deprecated or slow |
| `hex.highlight` | `#3E3013` | `#F8DE9E` | Bytes of the selected tree field |
| `hex.hover` | `#1B2129` | `#E4EAF2` | Bytes of the hovered tree field |
| `series.1` to `series.4` | `#5B93DC` `#C9743A` `#2FAF87` `#B07CC6` | `#2F6FB7` `#B8621B` `#14907A` `#8A4FA8` | Lines of a graph, always in this order. Told apart with every kind of colour vision; never more than four |

Every text token passes WCAG AA (4.5:1) on `bg.surface`, `bg.raised`, `bg.hover` and `bg.selected` in both themes. See `contrast.txt`.

### 2.2 Packet colouring rules

Wireshark's colouring rules stay, but their colours are rebuilt as quiet tints, so a full screen of colourised rows stays readable. Text on a tint is always `text.primary`.

| Tint | Dark | Light | Default rules mapped |
| --- | --- | --- | --- |
| `tint.tcp` | `#111823` | `#E8EEF7` | TCP |
| `tint.udp` | `#0E1D1F` | `#E3F2F2` | UDP, DNS |
| `tint.web` | `#141E10` | `#ECF4E2` | HTTP, TLS, QUIC |
| `tint.smb-rpc` | `#191522` | `#EEEAF6` | SMB, DCERPC, NFS |
| `tint.icmp` | `#1F1423` | `#F3E7F5` | ICMP, ICMPv6 |
| `tint.arp-broadcast` | `#1E1910` | `#F6F0E3` | ARP, broadcast, system events |
| `tint.routing` | `#1C1C10` | `#F4F3DF` | OSPF, BGP, RIP, spanning tree, HSRP |
| `tint.syn-fin` | `#17181A` | `#E8EAEE` | TCP SYN/FIN |
| `tint.rst-abort` | `#28130F` | `#F8E0DA` | TCP RST, SCTP ABORT |
| `tint.expert-warn` | `#271E0C` | `#FBEFD3` | TTL low, expert warnings |
| `packet-error` | bg `#2E110E`, text `#F2A898` | bg `#5A1C14`, text `#FFE1DA` | Bad TCP, checksum errors |

- `packet-error` is the only rule that changes text colour. It must stand out like Wireshark's black-and-red rows.
- User-defined colouring rules keep their own colours. Tide only replaces the defaults.
- On a selected row, the tint is replaced by `bg.selected`. The rule shows as a 3 px left stripe in the tint's base colour, so it isn't lost.

### 2.3 Amber budget

Amber may appear only here:

- The selection bar (2 px left edge on the selected row) and the `bg.selected` fill.
- Focus rings.
- The active display filter's "applied" marker.
- `Provisional` badges.
- The primary button in a dialog (one per dialog at most).
- The app icon.

Amber never appears in icons, column headers, dividers, charts' default series, or as decoration.

---

## 3. Typography

| Role | Font | Size / line height | Weight | Use |
| --- | --- | --- | --- | --- |
| Display | Martian Mono, 112% width | 24 / 32 | Bold | Start page wordmark, About dialog only |
| Title | Inter | 15 / 20 | Semibold | Dialog titles |
| Body | Inter | 13 / 18 | Regular | Menus, dialogs, tree labels, buttons |
| Label | Inter | 12 / 16 | Medium | Column headers, status bar, badges |
| Caption | Inter | 11 / 14 | Regular | Hints, shortcut keys in menus |
| Data | JetBrains Mono | 12.5 / 20 | Regular | Packet list, hex view, tree values, filter bar |
| Data strong | JetBrains Mono | 12.5 / 20 | Semibold | Matched filter field, selected hex bytes |

Rules:

- **Sentence case everywhere:** menus, buttons, titles. Wireshark's menu names (`File`, `Edit`, `Analyze`) stay as they are.
- **No all-caps labels.** Column headers are sentence case in `text.secondary`.
- **Tabular figures** (`tnum`) for all numbers in Inter. Data text is already monospace.
- **One data font size per pane.** Zoom (`Ctrl+=` / `Ctrl+-`) scales the data font in 0.5 px steps, from 10 to 20 px. UI text doesn't zoom.
- The data font must stay monospace. The packet list's ASCII glyph-advance cache depends on it.
- Ship both fonts with the app (both are SIL OFL). Don't rely on system fonts.

---

## 4. Space, size and density

**Grid:** 4 px. Spacing tokens are `space.1` = 4, `space.2` = 8, `space.3` = 12, `space.4` = 16, `space.6` = 24, `space.8` = 32.

**Density modes** (View → Density):

| Element | Compact | Default | Comfortable |
| --- | --- | --- | --- |
| Packet list row | 18 px | 20 px | 24 px |
| Tree row | 18 px | 20 px | 24 px |
| Hex row | 18 px | 20 px | 22 px |
| Menu item | 24 px | 28 px | 32 px |
| Toolbar | 32 px | 36 px | 40 px |
| Filter bar | 28 px | 32 px | 36 px |
| Status bar | 22 px | 24 px | 28 px |

- Cell padding is `space.2` horizontally in every mode.
- Row heights are whole physical pixels at 100%, 125%, 150% and 175% scaling. Round row heights to the device pixel, never fractional, to keep scrolling free of jitter.

---

## 5. Shape, borders and depth

| Token | Value | Use |
| --- | --- | --- |
| `radius.none` | 0 | Panes, rows, table cells, hex cells |
| `radius.sm` | 3 px | Badges, tree disclosure hit areas, checkboxes |
| `radius.md` | 5 px | Buttons, inputs, filter bar, menus, tooltips |
| `radius.lg` | 8 px | Dialogs, the start page card |

- **Depth comes from surface steps and borders, not shadows.** Menus and popovers use `bg.raised` plus a 1 px `border.subtle`.
- The one exception is floating windows (dialogs, the Follow Stream window), which may use one shadow: `0 8px 24px rgba(0,0,0,.35)` in dark mode, `rgba(20,24,30,.12)` in light mode.
- No gradients or blur anywhere.
- Panes are divided by 1 px `border.subtle` lines. Splitters have a 6 px invisible hit area, and the 1 px line turns `border.strong` on hover.

---

## 6. Iconography

- Draw on a 16 px grid, with 1.5 px strokes and **butt caps and mitred corners**, echoing the logo's chisel ends. No rounded caps.
- Icons are `text.secondary` at rest, `text.primary` on hover and `on-accent` on amber fills. Never amber.
- Toolbar icons keep Wireshark's meanings and order: start, stop and restart capture, open, save, close, reload, find, go back and forward, go to packet, first and last, auto-scroll, colourise, zoom, resize columns.
- Start capture is the one filled icon: a solid circle, like a record button. Don't use a shark fin.
- Every icon-only button has a tooltip with its name and shortcut.

---

## 7. Motion

| Token | Value | Use |
| --- | --- | --- |
| `motion.instant` | 0 ms | Selection, scrolling, typing, row hover |
| `motion.quick` | 80 ms, ease-out | Menu and tooltip appear, tree expand |
| `motion.calm` | 120 ms, ease-out | Panel or dialog appear, badge enter |

- **Nothing animates while scrolling or scrubbing.** The 120 FPS budget belongs to the data.
- Never animate row height or layout in the virtualised panes.
- Progress for indexing and filtering is a 2 px bar under the filter bar, with a determinate fill wherever the total is known.
- Respect Windows "Show animations" off: every duration becomes 0.

---

## 8. Components

### 8.1 Window frame

- Top to bottom: menu bar, main toolbar, filter bar, the three panes, status bar. Order and placement match Wireshark.
- The title bar shows `capture-name.pcapng — Packetide`. The menu bar and toolbar sit on `bg.app`; panes sit on `bg.surface`, so the data reads as one lit area.

### 8.2 Display filter bar

| State | Background | Left edge (3 px) | Message |
| --- | --- | --- | --- |
| Empty | `bg.input` | none | Placeholder: "Apply a display filter… Ctrl+/" |
| Typing, valid | `filter.valid` | `success` | none |
| Invalid | `filter.invalid` | `danger` | Inline error under the bar, with a caret at the failing token |
| Deprecated or slow | `filter.warn` | `accent` | Short hint, for example "Unindexed field: results will stream" |
| Applied | `bg.input` | `accent` | The bookmark icon shows the filter is active |
| Running | as above | as above | 2 px progress bar under the bar. `Esc` cancels. |

- Text is Data size. Syntax colouring: fields `text.primary`, operators `text.secondary`, literals `info`, functions `accent.text`.
- The autocomplete list uses `bg.raised`, one field per row, with the field's description in `text.secondary`.

### 8.3 Packet list

- The header row is `bg.raised`, Label type in `text.secondary`, with sort arrows only on the sorted column.
- Rows are Data type. Numbers right-aligned, text left-aligned, the No. column in `text.secondary`.
- **Selected:** `bg.selected` with a 2 px `accent` left bar. **Unfocused selected:** `bg.selected-unfocused`, no bar.
- **Marked packets:** a 6 px `accent` square in the No. column. **Ignored packets:** `text.disabled` with strikethrough. **Time reference:** `*REF*` in `accent.text`.
- **Related-packet indicators** (Wireshark's left gutter lines) use `text.secondary`, and `accent` for the selected conversation.
- Provisional rows show a dotted 1 px `accent` left edge until Pass 1 confirms them.

### 8.4 Packet details (protocol tree)

- Each indent level is 16 px. Disclosure chevrons are 10 px in `text.secondary`.
- Protocol rows (depth 0) use Body Semibold. Fields use Data type: `name:` in `text.secondary`, value in `text.primary`.
- Expert info rows get a 3 px left stripe: `danger` for error, `accent` for warning, `info` for note and chat.
- Hovering a field paints its bytes with `hex.hover`. Selecting it paints them with `hex.highlight` and scrolls the hex view to them.
- Truncated values end with "…" and offer "Copy full value" in the context menu.

### 8.5 Packet bytes (hex view)

- There are three columns: offset in `text.secondary`, hex in `text.primary`, ASCII in `text.secondary`.
- Use a 4-character gap after every 8 bytes and 2 spaces between the hex and ASCII columns.
- Non-printable bytes show as `·` in `text.disabled`.
- Selected field bytes: `hex.highlight` fill, Data strong. Hover: `hex.hover` fill.
- Multiple data sources (reassembled, decrypted) appear as tabs under the hex view, with the active tab marked by a 2 px `accent` underline.

### 8.6 Status bar

- Left: expert info severity dot and the selected field's name and byte range. Middle: packet counts, `Packets: 12,004,331 · Displayed: 8,120 (0.1%)`. Right: profile switcher.
- Text is Label type in `text.secondary`, with counts in tabular figures.

### 8.7 Badges

Badges are pills: `radius.sm`, Label type, 18 px tall, `space.2` horizontal padding, a 1 px border and a tinted fill.

| Badge | Colour | Where | Text |
| --- | --- | --- | --- |
| Provisional | `accent` | Status bar, affected tree root | "Provisional" — tooltip: "Shown before full analysis. Will update." |
| Bounded-RAM | `info` | Status bar, right of the counts | "Bounded RAM" — tooltip names what's turned off |
| Quarantined | `danger` | Status bar and the faulted packet's row | "Quarantined frame #K" |
| Capturing | `success` | Status bar, left | "Capturing on Ethernet 2" with a pulsing 6 px dot (the only looping animation) |

Badges are never only colour: each always has text.

### 8.8 Menus and context menus

- Menus use `bg.raised`, `radius.md`, a 1 px `border.subtle` and 4 px inner padding. Items are Body type, with shortcuts right-aligned in Caption `text.secondary`.
- The hovered item uses `bg.hover`. Disabled items use `text.disabled`. Separators are 1 px `border.subtle` with 4 px margin.
- Context menu items keep Wireshark's names and order: Apply as Filter, Prepare as Filter, Conversation Filter, Colorize Conversation, Follow, Copy, Decode As.

### 8.9 Buttons and inputs

| Variant | Fill | Text | Use |
| --- | --- | --- | --- |
| Primary | `accent` | `on-accent` | The one main action in a dialog |
| Secondary | `bg.raised` + `border.strong` | `text.primary` | Every other action |
| Ghost | none | `text.primary` | Toolbars, inline actions |
| Danger | `bg.raised` + `danger` border | `danger` | Delete, discard capture |

- Heights follow density (28 px default), `radius.md`, `space.3` horizontal padding.
- Inputs use `bg.input`, a 1 px `border.strong` and `radius.md`. On focus, the border is replaced by a 2 px `focus` ring.

### 8.10 Dialogs and windows

- Dialogs are non-modal wherever possible (Wireshark parity windows such as Follow Stream, Conversations and Expert Info are separate windows).
- Dialogs use `bg.raised`, `radius.lg` and `space.6` padding. The title is Title type. Buttons go bottom-right, with the primary button on the right.
- No dialog may block indexing, filtering or capture.

### 8.11 Scrollbars and splitters

- Scrollbars are 10 px wide: a transparent track, and a thumb in `border.strong` that turns `text.secondary` on hover. The thumb is never shorter than 24 px, even across 60M rows.
- The packet list scrollbar shows a minimap: 2 px marks for marked packets in `accent` and for errors in `danger`.

### 8.12 Empty and start states

- **Start page:** the Martian Mono wordmark, recent files, then capture interfaces with live sparklines in `text.secondary`.
- **No packets match:** the message is "No packets match `tcp.port == 8443`." with an action button, "Clear filter".
- **Capture empty:** "Waiting for packets on Ethernet 2." Nothing else.

---

## 9. Focus and keyboard

- Every interactive element is reachable by keyboard. Pane focus moves with `F6` / `Shift+F6`.
- Focus is a 2 px `focus` ring outside the element. In the panes, the focused pane gets a 1 px `focus` line along its top edge instead of a ring.
- Wireshark's shortcuts stay as they are: `Ctrl+/` filter, `Ctrl+G` go to packet, `Ctrl+M` mark, `Ctrl+Alt+Shift+T` follow TCP stream, `Ctrl+Down` / `Ctrl+Up` next and previous packet, `Alt+Left` / `Alt+Right` back and forward in history.

---

## 10. Writing

- Name things by what the analyst sees, not the internals. Say "Showing early results" rather than "Pass 1 frontier".
- Sentence case and plain verbs. Buttons say what happens: "Apply filter", "Stop capture", "Export packets".
- Errors say what happened and how to fix it: "Unknown field `tcp.prot`. Did you mean `tcp.port`?" No apologies.
- Numbers always use thousands separators and units: `1,204,331 packets`, `5.6 GB`.

---

## 11. Accessibility

- Text tokens meet WCAG AA on every surface they're allowed on (see `contrast.txt`). Focus rings meet 3:1.
- Colour never carries meaning alone: badges have text, filter states have messages, expert rows have icons as well as stripes.
- Respect Windows high contrast: switch to system colours and drop colouring-rule tints.
- Support Windows text scaling and 100–200% display scaling without clipping.

---

## 12. Brand in the app

- The app icon is `design/logo/final/packetide-icon.svg`, and the small variant is used at 32 px and below.
- The wordmark appears only on the start page and in About. Never in the toolbar or title bar.
- Logo files and rules are in `design/logo/final/README.md`.
