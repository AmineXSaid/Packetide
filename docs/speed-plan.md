# Speed plan

Proposal, nothing here is started. Goal: clearly faster than Wireshark on first load, with the same results.

## Where the time goes (measured, Linux, 1.2 million packets)

| Step | Time | You wait for it? |
|---|---|---|
| Analysis (first load) | 24-35 s | Partly: rows appear as it goes |
| Background pass (filter index, colors) | about 60 s | No, but scrollbar marks and fastest filters do |
| tshark, same file | 30-37 s | |

- **The benchmark isn't like real traffic.** It is mostly TCP data no protocol claims, so Wireshark tries many protocols on each packet: 45% of the work. In a real-protocol test capture (`challenge01_ooo_stream`) that is 9%.
- **Memory allocation (`malloc`) is under 2%** of the work.
- **Compressed files cost little:** 200,000 packets take 10.2 s as `.gz`, 9.8 s plain, background pass included.

Gains below marked "guess" are not measured.

## 0. Finish the current change and fix the benchmark

- **What:** run the 12M capture, the filter fuzzing and the Windows checks. Make a second benchmark with real protocols (TLS, HTTP/2, QUIC, DNS, SMB) in realistic shares.
- **Gain:** none itself, but every number after it can be trusted.
- **Risk:** none. **Effort:** about a day.
- **Stop if:** never; all the rest depends on it.

## 1. Compiler optimization (LTO, then PGO)

- **What:** build Wireshark's engine optimized as one unit (LTO), then with a profile of real captures (PGO). It is a plain `-O2` build today.
- **Gain:** guess 10-25% on both passes.
- **Speed for the user:** first load, filters, details: everything the engine does.
- **Risk:** low. Results should not change, but old C code can break under stronger optimization. The 365-capture comparison checks it, against a tshark built as today.
- **Costs:** longer builds. For Windows the profile must come from a Windows build run under Wine or in CI, or be reused from a Linux clang build if that works.
- **Effort:** LTO half a day, PGO 1-2 days.
- **Stop if:** LTO gives under 3%: go straight to PGO. PGO under 8%: drop it.

## 2. Cheaper protocol guessing

- **What:** when Wireshark tries a protocol that says "not mine", it still adds and removes it from the packet's layer list. Do that bookkeeping only if the protocol looks at it or accepts.
- **Gain:** up to about 15% on the present benchmark, a few percent on real traffic.
- **Risk:** medium: protocols can read that list while being tried. A small, wrong shortcut changes results quietly.
- **Costs:** a larger patch to carry to every Wireshark version.
- **Effort:** 1-2 days.
- **Stop if:** the new benchmark shows under 5%. I expect that.

## 3. Keep Windows from slowing the engine

- **What:** turn off power throttling for the worker, and prefer the fast cores.
- **Gain:** guess 0 on a desktop, possibly a lot on laptops with slow and fast cores.
- **Risk:** very low for results. More battery use, so only while a file is loading; the background pass stays economical on battery.
- **Costs:** can't be measured here: needs your PC. No fixed core pinning: let Windows choose, with a hint.
- **Effort:** half a day, plus your test.
- **Stop if:** no difference on your PC: keep only the throttling switch.

## 4. Faster background pass

- **What:** it is the largest block of time.
  - Test only the coloring rules that can match the protocols found in the packet. This is the proof the filter shortcuts already use.
  - Record a packet's severity when Wireshark raises it, not by searching the finished tree.
  - Show scrollbar marks as they are found, not all at the end.
- **Gain:** guess 20-35% of the pass; marks appear from the first seconds.
- **Risk:** low to medium. Rules on text or frame fields must always be tested. The comparison with tshark covers color and severity of every row.
- **Effort:** 2-3 days.
- **Stop if:** a profile of this pass shows the rules cost under 15%. That profile comes first; I couldn't get it yet.

## 5. Memory on a normal PC

- **What:** measure Packetide and Wireshark on 12M packets with 8 and 16 GB.
- **Expected:** about 9 GB of analysis state in full mode, 2.2 GB in Bounded-RAM mode. Wireshark has no such mode, so this may be our clearest win.
- **Risk:** none for results. Bounded mode shows less TCP analysis and says so.
- **Costs:** a real test needs Windows. A memory limit here gives a first idea.
- **Effort:** half a day here, an hour of your PC.
- **Then decide:** whether the compact packet table (plan.md section 6) is worth it.

## 6. Several cores, the exact way

- **What:** splitting the file between workers gives wrong results, because each lacks what came before. Instead, **every** worker reads the whole file, then they share out the background pass and long filters.
- **Gain:** guess 2-3 times on the background pass and on slow filters. **None on the first load**.
- **Risk:** low for results: each worker has the full state. A mismatch between workers can be tested directly.
- **Costs:** memory times the number of workers, so only for files that fit (guess: up to 2-3 million packets on 16 GB). The first load gets slower while others read too: three at once took 37 s instead of 24 s in one test, so the helpers must start after it.
- **Effort:** 1-2 weeks.
- **Stop if:** 1 and 4 already make the background pass short enough. The helpers' own read costs as much as a first load, which eats most of the gain.

## Not worth doing now

| Idea | Why |
|---|---|
| Faster memory allocator | Under 2% to win here; perhaps a little more on Windows |
| Decompress once, or on another thread | About 4% on `.gz`, and only there |
| Shared memory instead of a pipe | Over 90% of the analysis is the engine itself |
| Splitting by conversation or position | Wrong results without any error |
| "Cheap" index during the first load | Filters could silently miss packets |
| Index only at the first filter | It now finds the colors too, and gives way to anything you do |

## Suggested order

1. **0**, so that we measure the right thing.
2. **1 and 3** together: one new Windows build for you to test.
3. **4**, after its profile.
4. **5**, whenever your PC is free.
5. **2 and 6** only if the numbers ask for them.

## To decide

- Which matters more: the first load, or how soon everything is ready?
- What are your files like: size, protocols, compressed or not?
- Which PC should it be fast on: memory, laptop or desktop?
