# Packetide — Core Goals & Non-Negotiable Invariants

> Check this file **before and after** every milestone, pull request, and architectural decision. Any design that violates an item here must be fixed or explicitly flagged before shipping. See [`plan.md`](plan.md) for the full technical blueprint.

---

## Core Goals

1. **Target Platform & UI (`Windows` + `Rust` + `GPUI`):**
   Native Windows desktop application written in Rust using **GPUI (`gpui = "=0.3.0"`, DirectX 11 + DirectWrite)**, sustaining **120 FPS (`<8.33 ms`/frame)** across all three panes (Packet List, Protocol Tree, Hex/Bytes View).

2. **Huge Capture Speed (`5–6 GB`+ Captures):**
   Opening **5–6 GB `.pcapng` (and `.pcap`) files** takes seconds (with `<200 ms` cached reopens), filtering completes in milliseconds-to-sub-second for selective queries, and neither UI responsiveness nor RAM collapses under 12M–60M+ packets.

3. **Day-One Dual Mode (Unified Offline + Live Pipeline):**
   **Both** offline 5–6 GB capture analysis **and** live network capture (via Npcap + `dumpcap.exe`) work from day one through a single unified append-only `.pcapng` architecture.

4. **100% Protocol-General:**
   Zero focus on any single protocol or custom workload. Must support **all 3,000+ Wireshark protocols and 300,000+ display filter fields**, including generic Follow Stream, Decryption, Export Objects, Statistics/Conversations/Expert Taps, Coloring Rules, and Custom Columns.

5. **Every Packet Visible (No Sampling):**
   No log-only summaries, flow aggregation, or packet sampling. Analysts can freely scroll **every single packet** and **every packet matching any filter** just like Wireshark to spot rare anomalies.

6. **Non-Blocking C Engine:**
   Wireshark's `libwireshark` runs strictly **out-of-process** (`worker\packetide-worker.exe`) and must **never** freeze, block, or crash the Rust UI process.

7. **Forensic-Grade Trust:**
   - **Zero false negatives** on display filters: `TSharkMatches(F) ⊆ PrunerUpperBound(F)` is an absolute invariant.
   - Accurate stateful TCP/L7 reassembly, decryption, and `2-pass`-consistent behavior.
   - **Explicit UI badges** whenever displayed rows are `Provisional` (pre-Pass-1 peek) or running under a `Bounded-RAM` profile, or if a dissector fault quarantined a malformed frame.
   - Automated differential parity tests against `tshark` (run with the Linux worker, and with the Windows worker under Wine; not yet on Windows itself).

8. **License (`GPL-2.0-or-later` Compatible):**
   Full GPLv2+ compatibility is accepted, enabling clean CMake source builds and deep integration with `libwireshark` / `libwiretap` / `libwsutil`.

9. **Wireshark Feature & Layout Parity + Better UI/UX:**
   Keep every Wireshark feature in the **exact same places** analysts know by muscle memory — top menu structure (`File / Edit / View / Go / Capture / Analyze / Statistics / Telephony / Wireless / Tools / Help`), capture & navigation toolbar, display filter bar, stacked 3-pane layout (Packet List → Packet Details → Packet Bytes), standard right-click context menus (`Apply as Filter`, `Prepare as Filter`, `Follow`, `Decode As`, `Copy`), bottom status bar (selected field info, total/displayed packet counts, bottom-right Profile switcher), and classic Wireshark keyboard shortcuts — while delivering cleaner visual design, crisp typography, responsive theming, instant non-blocking feedback, and frictionless ergonomics.

---

## Pre- / Post-Change Verification Checklist

Before finalizing any change, confirm all seven checks pass:

- [ ] **UI Responsiveness:** Does this keep GPUI strictly non-blocking (`<8.33 ms`/frame) without synchronous disk I/O, IPC stalls, or full `DirectWrite` / Taffy rebuilds on scroll?
- [ ] **Zero False Negatives:** Does every filter optimization, bitmap index, or pre-filter preserve `TSharkMatches(F) ⊆ Upper(F)` across cross-protocol fields, `same_name_next` aliases, `!=`/`!==`/`!`, `${ref}`, functions, and `tree == NULL` paths?
- [ ] **Protocol Generality:** Does this work automatically for all 3,000+ Wireshark dissectors (no hardcoded TCP/UDP/TLS-only assumptions)?
- [ ] **Windows & Concurrency Safety:** Are file handles free of `CreateFileMapping` live-tail traps (`OVERLAPPED` `ReadFile` instead), protected by Win32 Job Objects + scoped `HANDLE` inheritance, and free of cross-process read/write races?
- [ ] **Bounded Memory & Crash Resilience:** Is per-packet memory flat or explicitly accounted for (`cols.lz4`, chunked `protos.roarchunk`, `wmem` monitoring), and can worker crashes recover without corrupting sidecars?
- [ ] **Trust Transparency:** If any shortcut, provisional dissection, or RAM-saving trade-off is active, is it visibly badged in the UI and verified against `tshark`?
- [ ] **Wireshark Muscle-Memory & UX Upgrade:** Is the feature placed in the same menu, toolbar, pane, context menu, status bar slot, and keyboard shortcut where Wireshark users expect it — with cleaner layout, modern GPUI polish, and zero legacy clutter?
