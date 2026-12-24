# Speed plan

Goal: clearly faster than Wireshark on first load, and everything ready sooner, on all PCs, with the same results. The captures that matter are car network traffic: DoIP, SOME/IP, TLS, IPsec, MACsec and more, not compressed.

Step 0's benchmark and steps 1 to 5 are done on Linux. What needs a Windows PC is in `docs/windows-tests.md`.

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

## 2. Cheaper protocol guessing (done)

- **What:** without a known port, Wireshark tries about 45 protocols on a packet. Each was added to the packet's list of layers and removed again. Now the next one takes the place of the one before. Every protocol still finds the same list, so nothing it could look at has changed.
- **Gain** (Linux, best of 6 rounds in turns with the build before):

  | | Packets analyzed | Index and colors too |
  |---|---|---|
  | Car traffic, SOME/IP not set up | -9% | -7% |
  | Car traffic, SOME/IP set up | -3% | -1% |
  | TCP nobody claims | -13% | -6% |

- **Against tshark**, `cargo xtask bench` on that day: 2.0 s to 3.8 s without SOME/IP set up, 1.9 s to 3.0 s with it. The machine was faster than for the table above: only times taken in turns compare.
- **What's left:** guessing is still 34% of the first load without SOME/IP set up, but it is the protocols' own checks and many small steps. Leaving protocols out would change results.

## 3. Keep Windows from slowing the engine (done, not measured)

- **What:** the worker tells Windows that somebody waits for it, so that Windows doesn't run it slower or on the slow cores. The background pass on battery is the exception: Windows decides.
- **Gain:** none on most desktops, possibly a lot on laptops. It needs a real Windows PC: see `windows-tests.md`.

## 4. Faster background pass (done)

A profile came first: this pass was three times the work of the first load, and the coloring rules were 24% of it.

- **What:**
  - A rule that needs a protocol the packet doesn't have isn't tested, and testing stops at the first rule that matches. This is the proof the filter shortcuts already use; rules on text, columns or frame fields are always tested.
  - What the rules look for is asked for once, not for every packet, and lists are reused between packets.
  - The marks beside the scroll bar appear as they are found, not all at the end.
- **Gain** (Linux, best of 6 rounds in turns with the build before; the first load didn't change):

  | | Index and colors too | The background pass alone |
  |---|---|---|
  | Car traffic, SOME/IP not set up | 6.1 s to 4.8 s, -21% | -30% |
  | Car traffic, SOME/IP set up | 6.0 s to 4.7 s, -22% | -29% |
  | TCP nobody claims | 4.6 s to 3.5 s, -23% | -31% |

- **Against tshark**, `cargo xtask bench` on that day: packets analyzed in 1.8 s to 3.6 s, everything ready in 4.9 s (SOME/IP not set up).
- **What's left:** the rules are under 10% now. More than half of the pass is dissection itself.
- **Not done:** recording the severity when Wireshark raises it. The profile showed that looking it up afterwards costs almost nothing.
- **Found on the way:** a coloring rule about a column (`_ws.col.info contains "x"`) colored the row, but not the marks, the details or a filter on `frame.coloring_rule`. Fixed; `own_rules.rs` tests it and other unusual rules.

## 5. Memory on a normal PC (measured on Linux, not on Windows)

The PCs are simulated: 3 GB for Windows and other programs, and 1 GB that Packetide always leaves free. That leaves the analysis 4 GB on an 8 GB PC and 12 GB on a 16 GB one.

**12 million packets (6.6 GB, TCP), memory use on Automatic:**

| PC | What happens | Most memory | Packets analyzed | Everything ready |
|---|---|---|---|---|
| 16 GB | Full analysis | 8.5 GB | 1.5 min | 4.4 min |
| 8 GB | Warns after 2 s. If nobody answers, starts over in Bounded-RAM mode after 56 s | 4.1 GB, then 1.6 GB | 2.4 min | 4.9 min |

**What fits** (calculated from the memory per packet):

| | Bytes per packet | 8 GB PC | 16 GB PC |
|---|---|---|---|
| Car traffic, full | 440 | 9 million packets | 29 million |
| Car traffic, bounded | 258 | 16 million | 49 million |
| TCP, full | 728 | 6 million | 17 million |
| TCP, bounded | 128 | 32 million | 99 million |

- **Against Wireshark:** full analysis takes the same as `tshark -2`: 1.84 GB each for 4 million packets of car traffic, 1.0 GB each for 1.2 million of TCP. Bounded mode is what Wireshark has no answer to. Wireshark's own window wasn't measured; it needs more than tshark for its packet list.
- **Bounded mode saves less on car traffic** (41%) than on TCP (82%): it leaves out TCP's records, and most car traffic is UDP.
- **Decision: the compact packet table (plan.md section 6) isn't worth it now.** It would save about 90 bytes per packet, a fifth of full analysis on car traffic, at the cost of patching everything in Wireshark that points into it.
- **Still open:** the same on a real PC (`docs/windows-tests.md`).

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

1. ~~**0**, the benchmark.~~ The 12-million-packet capture is ready in 7.6 minutes instead of 16.6, and filter fuzzing found nothing.
2. ~~**1 and 3** together~~, to be tried on Windows.
3. ~~**2**~~.
4. ~~**4**~~. Everything is ready about a fifth sooner. The 12-million-packet capture, with step 2 as well: 5.3 minutes instead of 7.6.
5. ~~**5**~~, simulated. A real PC with 8 GB and one with 16 are still to do.
6. **6** isn't planned: it multiplies memory, which PCs with little of it can't give.
