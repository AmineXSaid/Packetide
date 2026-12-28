# Tests to run on a Windows machine

Packetide has been built and tested on Linux, and its Windows build under Wine. **Nothing below has run on real Windows yet.** Tick a box when it passes, and write down what failed.

## What has already been checked

| Checked | Where |
|---|---|
| Whole test suite, tshark comparison, reopen time on a 2 GB capture | Linux |
| Core, engine and worker tests, with `packetide-worker.exe` (custom columns only on Linux: that test needs tshark) | Wine |
| `packetide-worker.exe` against the Linux tshark, all captures | Wine |
| The app itself (`packetide.exe`) | Built on Linux and started on one Windows PC; nothing measured |
| Real capture with Npcap | Never |

Wine doesn't show how fast Windows is, and nothing here has met Defender, a real display or a network adapter.

## 1. Setup

You need:

- [ ] Windows 10 or 11, 64-bit
- [ ] Visual Studio Build Tools with "Desktop development with C++" (the MSVC linker and the Windows SDK)
- [ ] [rustup](https://rustup.rs); it installs the Rust version in `rust-toolchain.toml` by itself
- [ ] Wireshark **5.0.1** with Npcap. It must be this version: the tests compare with its tshark
- [ ] WSL with Ubuntu 24.04, to build the worker

Build the worker in WSL, from a clone inside WSL's own disk (much faster than `/mnt/c`):

```bash
sudo apt-get update && sudo apt-get install -y cmake ninja-build clang lld llvm gcc flex bison perl python3 pkg-config zstd curl patch xz-utils
```

```bash
worker/packetide-worker/build.sh --windows
```

Copy the worker, and the captures with the keys and settings next to them, to Windows:

```bash
mkdir -p /mnt/c/packetide-test && cp -r target/wireshark/windows/worker target/wireshark/wireshark-5.0.1/test /mnt/c/packetide-test/
```

In PowerShell, in a clone of the repository on Windows. Set these again in every new window:

```powershell
$env:PACKETIDE_WORKER = "C:\packetide-test\worker\packetide-worker.exe"
$env:PACKETIDE_CORPUS = "C:\packetide-test\test\captures"
$env:PACKETIDE_TSHARK = "C:\Program Files\Wireshark\tshark.exe"
$env:PACKETIDE_DUMPCAP = "C:\Program Files\Wireshark\dumpcap.exe"
$env:PACKETIDE_REQUIRE_DUMPCAP = "1"
```

With `PACKETIDE_REQUIRE_DUMPCAP` set, a test that can't use dumpcap fails. Without it, the test leaves itself out and counts as passed. Don't set `PACKETIDE_SKIP_WORKER_TESTS`: it does the same for the worker's tests.

## 2. Automatic tests

- [ ] **The app builds**

  ```powershell
  cargo build --release -p packetide-ui
  ```

- [ ] **Whole test suite.** Includes two tests that have never run on Windows: the frame index against tshark (`tshark_parity_on_frame_index`), and stopping a real dumpcap on the loopback adapter (`real_dumpcap_stop_leaves_a_complete_file_with_isb`).

  ```powershell
  cargo test --workspace
  ```

- [ ] **Comparison with tshark, a few files first**

  ```powershell
  cargo xtask oracle --only http
  ```

- [ ] **Comparison with tshark, every capture.** Took 25 to 35 minutes on Linux with 4 jobs. The report is in `target\oracle\report.md`. This is what closes milestone M2.

  ```powershell
  cargo xtask oracle --jobs 4
  ```

- [ ] **The same, with a profile that changes settings**

  ```powershell
  cargo xtask oracle --jobs 4 --profile xtask/oracle-profile
  ```

- [ ] **Reopening a large capture takes less than 200 ms** (5 ms on Linux). The first command makes a 2 GB capture; a real one is better if you have it.

  ```powershell
  cargo run --release -p packetide-core --example gen_capture -- C:\packetide-test\big.pcapng 2048
  $env:PACKETIDE_BIG_CAPTURE = "C:\packetide-test\big.pcapng"
  cargo test --release -p packetide-engine --test reopen_big -- --ignored --nocapture
  ```

- [ ] **Loading car network traffic, against tshark** (about 4 minutes). Close other programs first. On Linux: 2.6 s for the packets and 8.8 s for everything, tshark 4.7 s. Without `PACKETIDE_TSHARK` only Packetide is timed.

  ```powershell
  cargo xtask bench
  ```

- [ ] **Loading on a laptop: plugged in, then on battery.** The same command. The packets should take about as long on battery; the index may take longer. In Task Manager's Details tab, the column "Power throttling" says Disabled for `packetide-worker.exe` while it loads.

- [ ] **Filters on a large capture (milestone M3).** Selective filters take less than 100 ms (up to about 5,000 matches; on Linux the slowest took 99 ms), broad ones show their first match within 100 ms and stop within 5 ms. The first command makes a 6.6 GB capture of 12 million packets; the test then takes about 20 minutes and 11 GB of memory. For a quick look, use 1200000 packets instead.

  ```powershell
  cargo run --release -p packetide-core --example gen_traffic -- C:\packetide-test\traffic.pcap 12000000
  $env:PACKETIDE_BIG_CAPTURE = "C:\packetide-test\traffic.pcap"
  cargo test --release -p packetide-engine --test filter_big -- --ignored --nocapture
  ```

- [ ] **Shortcuts never change what a filter matches,** on every capture (about 10 minutes)

  ```powershell
  $env:PACKETIDE_FUZZ_ALL = "1"
  cargo test --release -p packetide-engine --test shortcuts
  Remove-Item Env:PACKETIDE_FUZZ_ALL
  ```

### Differences to expect in the comparison

- The Wireshark installer's tshark is built with MSVC and with libraries our worker doesn't have (GeoIP, SMI, Kerberos decryption, Lua). A difference in those is not a bug in Packetide.
- `dtn_udpcl_bpv7_eid_schemes.pcap` may differ in "Protocols in frame". Wireshark sorts BPv7 blocks with a comparison that leaves ties to the C library.
- Under Wine, times in UTC ended in `-0000` instead of `+0000`. Real Windows should not do this; if it does, note it.
- A transferred file called `/` is exported as `%5c` on Windows and `%2f` elsewhere, by Wireshark too.
- The comparison has only been run with a tshark from a build folder, never with an installed one. If it stops at once with an error about folders or coloring rules, the comparison tool needs a fix, not the worker.

## 3. The app, by hand

Put the worker next to the app, and clear the variable so that the app has to find it as it will for a user:

```powershell
Copy-Item -Recurse C:\packetide-test\worker target\release\worker
Remove-Item Env:PACKETIDE_WORKER
.\target\release\packetide.exe C:\packetide-test\test\captures\http.pcap
```

**Opening files**

- [ ] The packet list, details and bytes fill in, and a filter such as `http` works
- [ ] A capture whose name has accents, Arabic or Japanese characters opens
- [ ] A capture on a network share opens (`\\server\share\...`)
- [ ] The same capture opens in two windows at once
- [ ] Started by a double-click, the app also opens a console window (expected for now: it is built as a console program)
- [ ] The Open dialog works; closing the app leaves no `packetide-worker.exe` in Task Manager

**Bounded-RAM mode**

- [ ] Analyze, Memory use, Bounded-RAM mode starts the analysis over and shows the `Bounded-RAM Mode` badge
- [ ] With too little memory the app switches by itself and says so. This pretends the worker may use 300 MB; open a capture of 200,000 packets or more:

  ```powershell
  $env:PACKETIDE_MEMORY_LIMIT = "300"
  .\target\release\packetide.exe C:\packetide-test\traffic.pcap
  Remove-Item Env:PACKETIDE_MEMORY_LIMIT
  ```

- [ ] A capture too big for the PC, without pretending: open the 12-million-packet capture on a PC with 8 GB. The app asks within a few seconds. Leave the question unanswered: after a minute or two it goes on in Bounded-RAM mode by itself, and Windows stays usable meanwhile. On a PC with 16 GB it isn't asked, unless other programs need a lot, and `packetide-worker.exe` ends at about 8.5 GB. Then open the same file in Wireshark and note its memory in Task Manager and the time

**Preferences, Decode as and columns**

- [ ] Edit, Preferences: with a TLS key log file chosen under Decryption keys (Browse…), the TLS packets are decrypted, also after closing and starting the app again
- [ ] The tables of your own Wireshark profile (SOME/IP services, DoIP addresses, CAN names) are listed as "From your Wireshark profile", and their names are in the packets
- [ ] Decode as on a packet of an unusual port shows it as the protocol chosen
- [ ] Right-click a field in the details, Apply as Column adds it to the list; right-click its title moves, edits and removes it

**Statistics**

- [ ] Statistics, Conversations lists the capture's conversations; a double-click on one shows only its packets
- [ ] Statistics, Protocol hierarchy, Endpoints, Capture file properties and Expert information show the same numbers as Wireshark's windows
- [ ] Statistics, I/O graph: drag zooms, a double-click shows all of it, a click goes to the packet; a filter typed in a line draws it
- [ ] Under By protocol there are only the capture's own, such as SOME/IP; Displayed only counts what the filter lets through
- [ ] Copy puts a table in the clipboard that Excel pastes in columns
- [ ] Statistics opened during a capture count again with the reload button

**DoIP and SOME/IP sessions** (`cargo run -p packetide-core --example gen_automotive -- drive.pcap drive` writes a capture with known problems; in the test zip it is `sample-drive.pcap`)

- [ ] Statistics, DoIP and SOME/IP sessions lists two testers in that capture; the first has 1 refused and 1 unanswered request
- [ ] With `someip.ports.udp` set to 30490 in the preferences there are five services; 0x1234 has 7 lost messages, at 7.8 s
- [ ] A click on a row goes to its packet, Return shows only its packets
- [ ] Statistics, Timeline of sessions: drag zooms, Ctrl with the wheel zooms, a double-click shows all of it
- [ ] The names match those Wireshark shows for the same addresses and services
- [ ] A capture of your own: the counts are what you expect, and nothing is called lost that wasn't

**Export**

- [ ] File, Export packets with a filter on: Wireshark opens the file, and it has the displayed packets
- [ ] File, Export as text, CSV: Excel opens it with one column for each of the list's
- [ ] Exporting over a file that another program has open says so, and the old file stays
- [ ] Cancel during a large export leaves no file behind, nor a `.part` file
- [ ] File, Export transferred files: Save and Save all write files that open in their programs
- [ ] File, Export selected bytes writes the bytes of the field selected in the details
- [ ] File, Merge of two captures opens the result, with the packets by time
- [ ] A folder with umlauts or other non-English letters in its name works for all of these

**Live capture**

- [ ] The interface list shows your adapters
- [ ] Packets appear while capturing on Wi-Fi or Ethernet
- [ ] Stop leaves a file that Wireshark opens without a warning
- [ ] No `dumpcap.exe` is left in Task Manager after Stop, or after ending `packetide.exe` from Task Manager during a capture
- [ ] With Npcap set to administrators only, the app offers to restart as administrator, and capturing then works

**Display and speed**

- [ ] Text is sharp at 100%, 125%, 150% and 175% scaling, and when moving between two screens
- [ ] Scrolling stays under 8.33 ms a frame on a 120 Hz screen. This scrolls 2000 pages and prints the timings:

  ```powershell
  $env:PACKETIDE_BENCH = "2000"
  .\target\release\packetide.exe C:\packetide-test\big.pcapng
  Remove-Item Env:PACKETIDE_BENCH
  ```

- [ ] A 6 GB capture opens quickly and memory stays flat while it is indexed
- [ ] On a keyboard with AltGr, typing `@`, `[` or `|` in the filter bar doesn't trigger a shortcut

**Security software**

- [ ] Defender doesn't block or quarantine `packetide-worker.exe` (it isn't signed)
- [ ] Opening a capture isn't much slower with Defender's real-time protection on

## 4. GitHub CI

The workflow has a Windows job that runs part 2 without the tshark comparison, but it has never started: GitHub reports the account as locked for billing.

- [ ] Clear the billing lock in the GitHub account's settings
- [ ] Rerun the workflow; `Worker for Windows` and `Windows` pass

## If something fails

Keep the command, its output and `target\oracle\report.md` if there is one. For a problem in the app, keep the capture file too.
