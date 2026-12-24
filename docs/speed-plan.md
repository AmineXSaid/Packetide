# Speed plan

Goal: clearly faster than Wireshark on first load, and everything ready sooner, on all PCs, with the same results. The captures that matter are car network traffic: DoIP, SOME/IP, TLS, IPsec, MACsec and more, not compressed.

Step 0's benchmark and steps 1 and 3 are done; the rest isn't started.

## The benchmark: car network traffic (measured, Linux)

`cargo xtask bench` makes the capture (300,000 packets) and times both programs in turns, 5 rounds each. The mix is a guess, written down in `crates/packetide-core/examples/gen_automotive/traffic.rs`.

| Best time (middle) | SOME/IP not set up | SOME/IP set up |
|---|---|---|
| Packetide, packets analyzed | **2.6 s** (2.8) | **2.5 s** (2.7) |
| the same before step 1 | 4.0 s (4.4) | 3.6 s (3.7) |
| Packetide, index and colors too | **8.8 s** (9.2) | **8.3 s** (10.4) |
| the same before step 1 | 12.9 s (14.8) | 11.7 s (12.4) |
| tshark, packet list | 4.7 s (4.8) | 3.8 s (4.0) |
| Protocol guessing, share of the first load (before step 1) | 39% | 13% |

- **First load: 33 to 43% less time than tshark,** which was built with gcc at its usual `-O2`. The Wireshark one installs on Windows is built with Microsoft's compiler: that comparison has to be made there.
- The background pass is about 70% of the time until everything is ready.
- **Wireshark knows no SOME/IP by default,** not even service discovery: all of it is plain UDP and TCP until `someip.ports.udp` has port 30490 or the services' ports. The app uses the settings of the installed Wireshark's default profile.
- **Same results as tshark:** 8,000 packets of this traffic, with both settings, are now part of `cargo xtask oracle`.
- One run of a program varies by up to 50% on this machine, so only runs in turns count.

## The older benchmark (measured, Linux, 1.2 million packets of TCP)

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

## 1. Compiler optimization (done)

- **What:** the Windows worker is built as one program (LTO) and for what real captures make it do (PGO). `build.sh --windows` always does, `build.sh --lto` does on Linux.
- **Gain** (Linux, best times, car traffic and a TCP capture the profile wasn't made from):

  | | Packets analyzed | Index and colors too |
  |---|---|---|
  | clang instead of gcc | -9% | -12% |
  | and LTO | -17 to -21% | -20 to -22% |
  | and the profile | -34 to -36% | -32 to -35% |

  The Windows worker was built with clang before, so expect about a quarter less time there, not a third.
- **The profile** is `worker/packetide-worker/profile/worker.profdata.xz` (250 KB), made on Linux by `profile.sh` from car traffic and Wireshark's own captures, and used for Windows too. Protocols that aren't in those captures are built as before. Make it again after a new Wireshark version.
- **Cost:** the Windows worker's build takes about twice as long.

## 2. Cheaper protocol guessing

- **What:** when Wireshark tries a protocol that says "not mine", it still adds and removes it from the packet's layer list. Do that bookkeeping only if the protocol looks at it or accepts.
- **Gain:** up to about 15% on the present benchmark, a few percent on real traffic.
- **Risk:** medium: protocols can read that list while being tried. A small, wrong shortcut changes results quietly.
- **Costs:** a larger patch to carry to every Wireshark version.
- **Effort:** 1-2 days.
- **Benchmark says:** worth doing. Guessing is 39% of the first load without SOME/IP set up, about half of it this bookkeeping; 13% with it set up.

## 3. Keep Windows from slowing the engine (done, not measured)

- **What:** the worker tells Windows that somebody waits for it, so that Windows doesn't run it slower or on the slow cores. The background pass on battery is the exception: Windows decides.
- **Gain:** none on most desktops, possibly a lot on laptops. It needs a real Windows PC: see `windows-tests.md`.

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
- **Costs:** memory times the number of workers, so only for files that fit (guess: up to 2-3 million packets on 16 GB). The first load probably gets slower while others read too (not measured), so the helpers should start after it.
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

## Order

1. ~~**0**, the benchmark.~~ Still open from it: the 12-million-packet run, the filter fuzzing and the Windows checks of the change that made the first load faster.
2. ~~**1 and 3** together~~, to be tried on Windows.
3. **2**, for traffic without SOME/IP set up most of all.
4. **4**, the largest block of time, after its profile.
5. **5**, on a PC with 8 GB and one with 16.
6. **6** isn't planned: it multiplies memory, which PCs with little of it can't give.
