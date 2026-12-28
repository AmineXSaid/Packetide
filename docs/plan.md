# Packetide — Technical Architecture & Execution Plan (v3 — Red-Team Hardened)

> **Mandatory Invariant Checklist:** Always verify decisions against [`goals.md`](goals.md) before and after every change.

This document is the authoritative technical plan for **Packetide**, hardened across two independent zero-context adversarial red-team audits covering Windows NT/Win32 internals, `libwireshark`/`epan`/`dfilter`/`wiretap` C internals, `.pcapng` edge cases, concurrency, memory math, and GPUI `0.3.0` DirectX 11 performance.

---

## 1. Core Principle & System Architecture

### Unified Pipeline: "Everything Is an Append-Only `.pcapng`"
Packetide handles **both** offline multi-GB analysis and day-one Windows live capture through one unified architecture:
- **Offline Capture:** An existing `.pcapng` (or classic `.pcap`) file on disk.
- **Live Capture:** Wireshark's `dumpcap.exe` (via Npcap) writes directly to a growing `.pcapng` on disk while Packetide's engine tails committed blocks in real time.

```text
[Live: dumpcap.exe + Npcap] ──writes──► [Capture .pcapng on Disk] ◄──opens── [Offline 5–6 GB .pcapng]
                                                   │
                         OVERLAPPED positional ReadFile + Userspace 64–128 MB LRU Slab
                         (ZERO CreateFileMapping / mmap on .pcapng payload reads)
                                    ┌──────────────┴──────────────┐
                                    ▼                             ▼
                    [Rust Core: packetide-core]       [Isolated Worker: worker\packetide-worker.exe]
                     • Pass 0 sequential ReadFile      • Custom CMake libwireshark build (/MD, GPLv2+)
                     • sections.idx + frames.idx       • Single Stateful Worker (4,096-pkt interleaved slices)
                     • Immutable protos.roarchunk      • Temporary Provisional Peek Worker (>64k jump ahead)
                     • Self-contained 4096-row cols.lz4• 3-hook dense owner_proto bitset + dfw_semcheck AST pruner
                     • Sound Upper(F) pruner & SIMD    • Generic follow/eo/taps/prefs/UAT/Decode As/DSB
                                    └──────────────┬──────────────┘
                                                   ▼
                                  [GPUI Windows App: packetide-ui]
                                   • Native DirectX 11 + DirectWrite (120 FPS / <8.33 ms budget)
                                   • All 3 panes virtualized: Packet Table, Lazy Tree, Paged Hex
                                   • Row-anchored (anchor_row: u32, sub_row_px: f32) + f64 scroll math
```

### Zero `CreateFileMapping` / `mmap` on `.pcapng` Packet Reads
Calling `CreateFileMappingW(..., PAGE_READONLY, 0, 0, ...)` on a growing `.pcapng` fails on 0-byte creation (`ERROR_FILE_INVALID`), snapshots an immutable EOF ceiling that cannot grow with live appends, blocks `-b` ring-buffer rotation and file deletion/truncation (`ERROR_USER_MAPPED_FILE`), tears packets across chunk boundaries, and triggers uncatchable hardware SEH `EXCEPTION_IN_PAGE_ERROR` (`0xC0000006`) crashes on USB/SMB disconnects.

Instead:
- Both Rust and `packetide-worker.exe` open `.pcapng` handles with `FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS` and `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
- All random-access packet fetches issue stateless positional **`ReadFile(..., &overlapped)`** at exact `frames.idx` coordinates, fronted by a bounded **64–128 MB userspace LRU slab cache**.
- Handles packets spanning arbitrary boundaries cleanly, never locks live capture rotation/cleanup, and surfaces clean Win32 errors instead of process crashes.

---

## 2. Live Capture & Pass 0 Storage Spec

### Hardened Windows `dumpcap.exe` Integration
- **Process Lifetime & Job Objects:** Every `dumpcap.exe` and `packetide-worker.exe` child is spawned `CREATE_SUSPENDED`, immediately assigned to a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and then resumed (`ResumeThread`). Parent crashes or Task-Manager kills can never orphan active Npcap capture processes or multi-GB workers.
- **Scoped Handle Inheritance & Clean Stop:**
  - Create pipes with `CreatePipe` (`sync_pipe_write` for `-Z`) and `NUL` handles for `stdout`/`stderr`, passing **strictly** `[sync_pipe_write, nul_stdout, nul_stderr]` via `STARTUPINFOEXW` + `InitializeProcThreadAttributeList` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (`EXTENDED_STARTUPINFO_PRESENT`).
  - Create named pipe `\\.\pipe\wireshark.<ctrl_id>.signal` (`PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED`, matching upstream `dumpcap.c` `SIGNAL_PIPE_FORMAT`), pass `-Z <decimal_HANDLE>` (inheritable Win32 `HANDLE` value) and `--signal-pipe <ctrl_id>`, and wait on `[connect_event, hProcess]` via `WaitForMultipleObjects` (`CancelIo` + `GetOverlappedResult` on early exit). Immediately close the parent's copies of child-owned handles after `CreateProcessW`.
  - Cleanly stop live capture via overlapped `WriteFile` of **`SP_QUIT`** (`{'Q', 0, 0, 0}`) + closing the signal pipe (allowing `dumpcap` to flush buffered blocks and append the Interface Statistics Block `ISB`), with a 2-second timeout before `TerminateProcess`.
- **Environment & Diagnostics:** Launch `C:\Program Files\Wireshark\dumpcap.exe` with `lpCurrentDirectory = C:\Program Files\Wireshark` and sanitized `PATH` (preventing DLL version collisions with Packetide's `worker\` DLLs). Parse `SP_ERROR_MSG` blocks to detect Npcap **"Admin-only access"** (`ERROR_ACCESS_DENIED` on `\Device\NPF_*`) and offer clear elevation (`ShellExecuteExW` `"runas"`).

### Race-Free `.pcapng` Live Tailer
- Do **not** rely on NTFS `ReadDirectoryChangesW` or unvalidated `hdr_len == footer_len` checks (which hang on `0 == 0` in zeroed tails or desynchronize mid-`fwrite`).
- Drive tail wakes primarily from `dumpcap` `-Z` sync-pipe **`SP_FILE`** (file rotation path) and **`SP_PACKET_COUNT`** (emitted post-`fflush`), with an `OVERLAPPED`/timer fallback.
- On each tail read, commit a `.pcapng` block **only** after verifying:
  1. Active `SHB` endianness magic (`0x1A2B3C4D` byte-order detection, updated dynamically on every `0x0A0D0D0A` Section Header Block).
  2. `bytes_available >= block_offset + 12`.
  3. `hdr.block_total_length >= min_block_len` (`28` for `SHB`, `20` for `IDB`, `32` for `EPB`, `16` for `SPB`, `12` generic) and `(hdr.block_total_length & 3) == 0`.
  4. `bytes_available >= block_offset + aligned_len`.
  5. `hdr.block_total_length == footer.block_total_length`.
- On any short read / incomplete block, rewind the cursor to the last validated block boundary and await the next wake event.

### Pass 0 Sequential Scanner (`IoPriorityHintLow`)
- Offline files are scanned linearly using `ReadFile(..., FILE_FLAG_SEQUENTIAL_SCAN)` with an **8 MB double buffer** + streaming **BLAKE3** (never triggering 1.5M random `mmap` page faults).
- Set **`SetFileInformationByHandle(..., FileIoPriorityHintInfo, IoPriorityHintLow)`** on Pass 0 and Pass 1 background file handles so background indexing never starves `dumpcap.exe` writes or interactive UI `cols.lz4` reads (`IoPriorityHintNormal`).
- Supports both `.pcapng` and classic `.pcap` (microsecond/nanosecond magic, endianness, pseudo-header adjustments).

### `sections.idx` & `frames.idx` Specifications
- **`sections.idx` (append-capable on live `IDB`/`DSB`/`NRB` discovery):**
  - Records each `SHB` (endianness, section byte range), maps `(section_id, local_iface_u32) -> global_iface_u16`, and stores per-interface `link_type`, `snaplen == 0 ? UINT32_MAX : snaplen`, `if_tsresol` (decimal `10^-k` vs binary `2^-k`), `if_tsoffset`, `pseudo_header_len`, plus byte offsets of all **`DSB`** (Decryption Secrets Blocks), **`NRB`** (Name Resolution Blocks), and **Darwin Process Info Blocks** (`epb_processid_threadid`).
  - **Offline Secret Pre-Pass:** Before Pass 1 dissects packet #1, all `DSB` and `NRB` ranges recorded in `sections.idx` (including those appended at EOF by `editcap --inject-secrets`) are loaded into `epan` (`secrets_wtap_callback`, `add_ipv4_name`/`add_ipv6_name`).
  - **Live Secret Injection:** Notifies the worker immediately if a new `DSB` or `NRB` commits mid-capture so decryption/resolution updates cleanly.
- **`frames.idx` (28–32 B/pkt, flushed in aligned chunks before advancing atomic `committed_frames` watermark):**
  - `block_offset_u48 + global_iface_u16` (solves `interface_id` resetting to `0` at every `SHB`).
  - Normalized **`(secs: i64, nsecs_and_flags: u32)`** preserving `has_ts` (`!WTAP_HAS_TS` for `SPB`) and avoiding cross-interface `if_tsresol` / `if_tsoffset` incompatibility.
  - `cap_u32`, `orig_u32` (for `SPB`, `local_iface = 0`, `cap_len = min(orig_len, effective_snaplen)`).
  - `epb_payload_rel_offset_u16` + flags (`has_options`, `block_type`: `EPB`/`SPB`/`PB`) enabling lightweight `wtap_block_t` (`WTAP_BLOCK_PACKET`) option hydration (`frame.comment`, `epb_flags`, `epb_hash`, `epb_dropcount`, `epb_processid_threadid`) on random-access reads.

---

## 3. Isolated CMake `libwireshark` Worker, Interleaving & Crash Quarantine

### Custom CMake Build & Isolated `worker\` Packaging
Because `libwireshark.dll` in `C:\Program Files\Wireshark` lacks headers, `.lib` import annotations (`DATA` exports like `prefs`, `g_utf8_skip`, `g_ascii_table`), and exported `dfilter` AST APIs — and GPLv2+ is permitted — Packetide builds `libwireshark` + `packetide-worker.exe` directly from a **pinned Wireshark source tag** via CMake:
- **Build configuration:** `-DBUILD_wireshark=OFF` with CLI/extcap tools explicitly disabled (`-DBUILD_tshark=OFF -DBUILD_dumpcap=OFF ...`), strict dynamic release UCRT **`/MD`** across all ~25 dependencies (`glib2`, `gnutls`, `libgcrypt`, `c-ares`, `nghttp2`, `nghttp3`, `pcre2`, `zlib`, `lz4`, `zstd`, `maxminddb`; no Lua), and bounded `CMAKE_JOB_POOL_COMPILE` (preventing parallel `cl.exe` OOM on massive ASN.1 dissectors).
- **Minimal Patch Footprint:** Keep patches against upstream Wireshark small, 17 files so far: the 3-point bitset/fake-node hooks (`epan/proto.{c,h}`, `epan/packet.{c,h}`, `epan/expert.c`), the standalone `packetide_dfilter_bridge.c` hook (`epan/dfilter/dfilter.{c,h}`, `epan/dfilter/dfilter-int.h`), what makes the same work cheaper (`epan/color_filters.{c,h}`, `epan/packet_info.h`, `wsutil/wmem/wmem_list.{c,h}`), a fix in `wiretap/file_wrappers.c`, and the 3 build files (`CMakeLists.txt`, `epan/CMakeLists.txt`, `epan/dfilter/CMakeLists.txt`).
- **Developer & CI Workflow:** Built once and cached as a versioned prebuilt Windows SDK artifact (with PDBs) so daily Rust `cargo build` completes in seconds without compiling Wireshark locally.
- **Directory & DLL Isolation:** Ship inside a dedicated `worker\` subdirectory:
  ```text
  Packetide/
  ├── packetide.exe
  └── worker/
      ├── packetide-worker.exe
      ├── libwireshark.dll, libwiretap.dll, libwsutil.dll, glib-2.0-0.dll, ...
      ├── plugins/<major>.<minor>/epan/*.dll
      └── manuf, services, diameter/, radius/, protobuf/
  ```
  `packetide-worker.exe` calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` + `init_progfile_dir()`, guaranteeing zero DLL search-order collisions and full plugin/data-file discovery. Named Pipes (`\\.\pipe\packetide-...`) carry **only** compact binary control/progress/RPC messages — never bulk Pass 1 packet payloads.

*As built (Windows worker):* `worker/packetide-worker/build.sh --windows` cross-compiles it on Linux with clang against MSYS2's clang64 libraries (UCRT, versions and checksums in `windows/packages.lock`) instead of MSVC and vcpkg: Wireshark supports both, and this one can be built and tested without a Windows machine. The result is a complete `worker\` folder. It has the dissectors Wireshark builds as plugins (PROFINET, EtherCAT, OPC UA, ...), as the Linux worker does. The arguments are read as UTF-8, so that any file name works, and `ws_init_dll_search_path()` keeps the current folder out of the DLL search. The debug information stays in the build tree. It is optimized as one program and with a profile of real captures (LTO and PGO), which takes about a third off every load: `profile.sh` makes the profile, `docs/speed-plan.md` has the numbers. While someone waits for it, the worker asks Windows not to slow it down to save power. GeoIP (`maxminddb`), SMI and Kerberos decryption aren't built in on either system.

### Single Stateful Worker + Cooperative Slice Interleaving
Instead of keeping two heavy `libwireshark` sessions permanently resident with diverging `pfd`/TLS/reassembly state:
- **One Stateful Worker** runs Pass 1 in **4,096-frame slices** (~15–25 ms per slice) and services interactive UI RPCs (`get_tree_children`, `get_tvb_bytes`, `follow`) **between slices** directly against the live `epan_t` session (`visited = 1`) — guaranteeing full decryption and stream state for every inspected frame.
- **Temporary Provisional Peek Worker:** Spawned **only** when the user jumps >65,536 frames (about a second of Pass 1, about what starting this worker costs) ahead of the Pass 1 frontier, or of the session rebuild after an instant reopen, before it catches up. Results from this worker are strictly badged **`Provisional`** in the UI, **never persisted to `cols.lz4`**, and the process is shut down once Pass 1 completes to reclaim ~300 MB RAM.

### Crash Quarantine & Replay Recovery
1. Before each `epan_dissect_run()`, the worker writes `current_frame_id` into a 64-byte shared-memory atomic breadcrumb.
2. If a malformed packet triggers a C dissector crash (`0xC0000005`, `0xC00000FD`, `g_error`, `DISSECTOR_ASSERT`), Rust detects the unexpected pipe/process exit, reads `fault_frame = current_frame_id`, truncates `cols.lz4`/`cols.idx`/`protos.roarchunk` back to the last sealed block watermark, and adds `fault_frame` to a **quarantine skip-set**.
3. Rust respawns the worker inside the Job Object, replays `0 .. fault_frame - 1` statefully (skipping LZ4 compression/writes for already-sealed column blocks), emits an explicit `[Worker Fault Quarantined on Frame #K]` Expert Info row, and continues indexing cleanly without crash loops.

*As built (M2):* a worker of another IPC version, or one whose messages can't be read, is given up on at once with a message. After 32 crashing packets the dissection ends before the next one; the rows so far stay. Fields marked as wanted by one filter are cleared before the next runs, so results don't depend on what ran before.

*As built (M2), packet list:* a click on a column title sorts by it, in the background; by text columns only once the file is fully dissected and with up to 200,000 packets shown, by the others with up to 20 million. The `About` request gives a packet's conversation, the packets it refers to, and the filters its context menu offers (IPC version 9). Colorize Conversation is in the menus, disabled until its milestone.

---

## 4. Lock-Free Append-Only Sidecars & Session Epochs

To eliminate concurrent C-writer / Rust-reader data races and cross-process string-interning bloat:

| Artifact | On-Disk Format & Atomicity Protocol | Footprint / Purpose |
| :--- | :--- | :--- |
| **`cols.lz4` + `cols.idx`** | Self-contained **4,096-row LZ4 blocks** embedding a block-local string dictionary + static `Proto`/`Src`/`Dst`/`Info` columns + color/severity + `4,096`-frame byte/time prefix sums. Written payload-first (`cols.lz4`), 16 B entry second (`cols.idx`), atomic `committed_rows` watermark third. | ~180–260 MB/12M pkts (~8 MB LRU RAM). Dynamic `Time`, `Delta Displayed`, `Cum Bytes` computed in Rust in `O(1)` against active filter bitmap. `<4,096` live-tail rows stream over a tiny SHM ring buffer. Rows here are Pass 1's text; the worker dissects the rows on screen again (columns and color), as Wireshark does, also while the file is still being read. Colors and severities of all rows come from the index pass and are kept in `marks/`. |
| **`protos.roarchunk` + `protos.roaridx`** | Partitioned along **65,536-packet chunk boundaries** (`chunk_id = frame >> 16`) and keyed by **canonical protocol filter name string** (`"dns"`, `"smb2"` — immune to `proto_id` shifts across plugins/builds). Worker mutates only the single active `<65,536` tail chunk in private RAM, then appends immutable serialized `u16` Roaring containers payload-first -> index-second. | ~10–30 MB/12M pkts. Zero concurrent `CRoaring` mutation races; flat worker bitmap RAM. |
| **`session_<epoch>/`** | Every change to `Decode As`, TLS keylogs, Preferences, UATs, Coloring Rules, or Custom Columns writes to a fresh `session_<epoch+1>/` folder. | Zero Win32 sharing violations with active UI readers; safe instant rollback/re-index. |

*As built (M2):* the cache folder's `session` file names the current `session_<n>/`. Sidecars are reused only when Pass 0's BLAKE3 of the capture is recorded and matches (it fails closed); the settings key hashes the content of small settings files, plus the worker's path and stamp and the environment that locates settings, so a changed worker or settings folder is caught before the worker starts. An engine holds a lock on its folder while it runs: a second window on the same capture gets a folder of its own, and cleanup skips locked folders. A new folder is used whenever the cache key changes or Pass 1 starts over, and the other folders are removed at start, best effort. Each sidecar payload is `fsync`ed before its index entry is written (no measurable Pass 1 cost on the 2 GB capture). `protos.roarchunk` is what M3 narrows filters down with (see *As built (M3)* in section 5). Captures Pass 0 doesn't parse open anyway: gzip, zstd and lz4 files are decompressed into the index folder first, and any other format libwiretap reads is indexed by the worker (`--index-only`), whose packet bytes then come from the worker. So are damaged captures and ones Pass 0 would read differently (ERF, pcap versions other than 2.4, repeated time options, fractions over a second). If Pass 1 still ends with another number of packets than Pass 0 found, the capture is indexed again by the worker, so that the list is always libwiretap's.

*Cache size:* after a capture is opened, the folders of the ones opened longest ago are removed until the cache is under 10 GiB. Folders in use or used in the last 10 minutes stay, and live captures' own files are never removed.

*Index folders:* every scan writes to a folder of its own and `pass0.meta`, replaced atomically, names the current one, so two windows can index the same capture at once. A damaged capture keeps the packets before the damage (the list matches tshark's) and the status bar says where it stopped. An interrupted Pass 1 goes on from the last whole 65,536-packet protocol chunk.

*Filters:* a filter applied while the file is still being read, or during a live capture, keeps following it. `${field}` references take their values from the selected packet when the filter is applied. The "previous displayed packet" times in Details follow the applied filter; packet-list colors don't yet (only a custom coloring rule on those fields would show it).

- **Sound Cache Key:** `(file_size, FileId, ChangeTime, streaming_BLAKE3, worker_abi_hash, hash(prefs, decode_as, disabled_protos, uats, colorfilters, hosts, plugins, tls_keylog_mtime_hash))` -> **`<200 ms` instant reopen**.

---

## 5. Mathematically Sound 3-Hook Bitset + `dfw_semcheck` AST Pruner

### Dense Protocol Mapping & 3-Point Capture Hook
In `epan/proto.c`, `hfinfo->id` and `hfinfo->parent` are **not** `0..3,500` — they are sparse indices into `gpa_hfinfo` (`1 .. >300,000+`), and `hf_text_only` / `FT_BYTES` PINO helpers have `parent == -1`.
1. **One-Time Dense Table:** Right after `proto_init()` and Lua/plugin registration, allocate `int32_t hfid_to_dense_proto[gpa_hfinfo->len]` (~1.2 MB):
   - Every `FT_PROTOCOL` (and PINO) gets a dense ordinal `0 .. num_protos - 1`, mapped via `dense_to_proto_name[dense_id]` (`"tcp"`, `"mdns"`, `"samr"`, etc.).
   - Every `hf_*` resolves `owner = (hfinfo->type == FT_PROTOCOL || parent == -1) ? id : parent` (handling PINO `parent_proto_id` cleanly), or `-1` for `hf_text_only`.
   - Dynamically size each packet's bitset (`ceil(num_protos / 64) * 8` bytes inside `epan_dissect_t` scratch).
2. **Three Exact Capture Points (Zero `tree == NULL` / Priming Blind Spots):**
   - **Hook 1 (`epan/proto.c`):** Record `hfid_to_dense_proto[hfinfo->id]` immediately after `PROTO_REGISTRAR_GET_NTH` — **before** `if (!(PTREE_DATA(tree)->visible))` and `TRY_TO_FAKE_THIS_ITEM_OR_FREE` — so **both** faked and non-faked (colored/custom-column/referenced) items set their owner bit. Simultaneously optimize `proto_tree_add_fake_node()` on Pass 1 using a zero-aliasing per-`tree_data_t` chunked reusable `proto_node` slab pool (`packetide_fake_pool`, reset on `proto_tree_reset()` and freed on `proto_tree_free()`) instead of executing billions of `wmem_new` allocations.
   - **Hook 2 (`epan/packet.c` inside `call_dissector_work()`):** Record `handle->protocol` even when a parent dissector (`packet-frame.c`, `packet-eth.c`, `packet-ip.c`, `packet-sip.c`) suppressed its subtree (`fh_tree == NULL`) because `proto_field_is_referenced()` returned `false` on unprimed Pass 1.
   - **Hook 3 (`epan/expert.c` inside `expert_set_info_vformat()`):** Record `_ws.expert` / `_ws.malformed` unconditionally even when `pi == NULL`.

### Exact `dfw_semcheck` -> `dfw_gencode` AST Pruner
Hook inside `dfwork_build()` (`epan/dfilter/dfilter.c`) **immediately after `dfw_semcheck(dfw)` and before `dfw_gencode(dfw)`** (when macros/aliases like `ssl` -> `tls` are resolved, before `stnode_steal_data()` mutates/frees `dfw->st_root`):

```text
Upper(AND(A, B))               = Upper(A) ∩ Upper(B)
Upper(OR(A, B))                = Upper(A) ∪ Upper(B)
Upper(XOR(A, B))               = Upper(A) ∪ Upper(B)       [A ^^ B]
Upper(NOT(A))                  = Universe                  [Sound negation]

Upper(REL_OP(lhs, rhs))        = U_expr(lhs) ∩ U_expr(rhs)
  where REL_OP ∈ { ==, ===, !=, !==, <, <=, >, >=, contains, matches, in, not in }
  (Note: in Wireshark 4.x+, != is STNODE_OP_ALL_NE and !== is STNODE_OP_ANY_NE;
   gen_relation() emits DFVM_IF_FALSE_GOTO on missing operands for both, so both require existence.)

U_expr(STTYPE_FIELD(hf))       = ⋃_{h ∈ same_name_chain(hf)} Bitmap(dense_proto_name(h))
  * Traverses BOTH same_name_prev_id and same_name_next links!
  * Maps frame.*, _ws.col.*, darwin.*, postdissectors, and unknown protocols -> Universe.
U_expr(STTYPE_REFERENCE)       = Universe  (${ip.src} reads the SELECTED frame, not candidate!)
U_expr(STTYPE_FVALUE / PCRE / SET) = Universe
U_expr(STTYPE_SLICE(entity))   = U_expr(entity)
U_expr(STTYPE_ARITHMETIC(l,r)) = U_expr(l) ∩ U_expr(r)     (unary/unknown -> Universe)
U_expr(STTYPE_FUNCTION)        = Universe  (safe vs variadic min()/max()/count() NULL-skipping)
```
- **Exactness:** `Lower(F)` is always `empty` — `dfilter_apply_edt()` (primed via `dfilter_prime_proto_tree()`) is the sole final judge on `Upper(F)`.
- **SIMD `frame contains` Acceleration:** Only when the `stnode_t` AST contains a positive `STNODE_OP_CONTAINS` whose LHS is literally `hf_frame` (`frame contains <STTYPE_STRING/BYTES>`) — **never** `http/tcp/tls contains`, `frame matches`, negated `!(...)`, or `.gz`/`.zst` — run sequential `ReadFile` SIMD `memmem` over `[epb_data_start .. epb_data_start + cap_len]` as an `Upper` pre-filter verified by `dfilter_apply_edt()`.
- **Sub-Filter Caching & Tier 3 Streaming:** Cache evaluated filter result bitmaps per session epoch; broad unindexed queries stream matches every 25 ms and abort in `<5 ms` on filter edit.

*As built (M3):*
- **The index is made after Pass 1, not during it.** What a frame shows on the first pass isn't what a filter sees later, so the worker goes over every packet a second time while it is idle and records the protocols then. Requests and filters come first, and filters work without the index in the meantime. The status bar shows how far it is, and a reopened capture loads it from `protos.roarchunk`.
- **Pass 1 builds no protocol tree and matches no coloring rules,** as Wireshark's own load doesn't: that took longer than the rest. The index pass finds every packet's color and severity (IPC version 12), so the marks beside the scroll bar appear as it goes. The 12-million-packet capture takes 2 minutes to analyze instead of 11, together with the build with LTO and PGO (section 3).
- **Reading ahead:** the packets a filter will look at are known, so once a read has had to wait for the disk, threads bring the rest into the system's file cache in parallel. Without it, a filter on a file that isn't cached waits for the disk once per match.
- **Measured** on the 12-million-packet, 6.6 GB capture (`filter_big`, Linux, 4 cores): selective filters with up to 2,399 matches take 4 to 68 ms. `dns`, with 4,798, takes 69 to 142 ms from one run to the next, so it doesn't always meet the 100 ms gate; the time grows with the number of packets looked at, 15 to 30 µs each. Broad filters show their first match within 35 ms and stop within 0.5 ms. `frame contains "..."` for a rare text has to read the whole file: 9.3 s. Analysis takes 2 minutes and the index 3.3 more, with the worker built by `build.sh --lto`. Not yet measured on Windows.
- **Results are kept** per filter, and `A && B` starts from a kept result of `A`. After reopening a capture, only whole filters are reused this way, not parts. Results found while names were still being looked up aren't kept.
- **Left out:** `nvme-mi-admin-logpage-windowed.pcapng` is checked without the index (`xtask/oracle-without-index.txt`). Its dissector gives another result at every visit, so no index can match it.

---

## 6. Honest Worker Memory Management

- **Compact Per-Frame Hydration (Eliminating the 88 B/pkt `frame_data` Array):**
  - Hydrate a single stack `frame_data` around `epan_dissect_run()`:
    - `pfd_table[N]` (`wmem_list_t *`, **always** persisted back `pfd_table[i] = fd.pfd` after every run!).
    - Packed `1 B/pkt` per-frame flags (`visited`, `need_colorize`, `marked`, `ignored`, `ref_time`), guaranteeing 268+ dissectors see `visited == 1` post-Pass-1 and never double-prepend `pfd` or corrupt TCP sequence tracking.
    - Sparse hash map `frame_num -> GHashTable *dependent_frames` (capturing `mark_frame_as_depended_upon` without leaking `GHashTable`s and preserving reassembled dependency chains for lossless `.pcapng` export).
    - Direct `packet_provider_funcs` (`get_frame_ts`, `get_interface_*`, `get_process_*`) backed by `frames.idx` + `sections.idx` + active filter bitmap (`prev_dis_num`, `frame_ref_num`, `cum_bytes`).
- **Explicit Whole-Session Dissection Profiles (Never Mid-File `epan_free`):**
  - **Full Forensic Profile (Default on 16+ GB PCs for 5–6 GB / ~12M-pkt traces):** Full TCP sequence analysis, reassembly, and 2-pass-consistent state (`~2.5–6 GB` worker `wmem_file_scope`), delivering 100% parity with Wireshark / `tshark`.
  - **Bounded-RAM Profile (Auto-prompted or cleanly restarted from frame `0` on low-RAM PCs or 60M-pkt floods):** Configures `libwireshark` preferences before Pass 1 (`tcp.analyze_sequence_numbers = FALSE`, bounded/disabled completed reassembly caching, explicit `GetProcessMemoryInfo` watchdog) and displays a clear **`Bounded-RAM Mode`** badge in the status bar — never silently wiping `tcp.stream` back to `0` or losing TLS keys mid-capture.

*As built (M3):* Analyze, Memory use offers *Automatic* (default), *Full analysis* and *Bounded-RAM mode*. In Automatic, the app asks when the capture is likely to need more memory than is free, and starts over in Bounded-RAM mode by itself when memory runs out. If even that doesn't fit, the analysis stops there and says so; the packets analyzed so far stay usable. Bounded-RAM mode turns off `tcp.analyze_sequence_numbers`, `tcp.calculate_timestamps` and `http.desegment_body`.

*Memory per packet*, measured with 1.2 to 12 million generated packets, index included: TCP, DNS and HTTP about 730 bytes in full and 130 bounded; car traffic 440 and 258. What fits on a PC with 8 or 16 GB is in `docs/speed-plan.md`, section 5. **The compact `frame_data` above isn't built:** the array is 88 to 96 of those bytes, so it would save an eighth to a fifth in full mode and a third or more in bounded mode, at the cost of patching everything in Wireshark that keeps a pointer into it.

---

## 7. GPUI `0.3.0` 120 FPS Virtualization Across All 3 Panes

1. **Pane 1 — Virtual Packet Table (`PacketTableElement`):**
   - Custom GPUI `Element` using `f64` scrollbar math mapped to physical-pixel-snapped `(anchor_row: u32, sub_row_px: f32)` (survives 60M+ rows and Windows `125%`/`150%`/`175%` fractional DPI scaling without jitter).
   - Pre-cached ASCII monospace glyph-advance table (`0x20..0x7E`) rendered directly via `paint_quad` + glyph runs, bypassing synchronous per-cell DirectWrite `shape_line` during 120 FPS scrollbar scrubbing (bounded ~4,096-entry LRU + `2,048 B` truncation cap for UTF-8 strings).
   - 2-slot cancellable async LZ4 block prefetch queue with clean placeholder rendering on cache miss (never blocks the DX11 render thread).
2. **Pane 2 — Lazy Virtual Protocol Tree (`50,000+` Nodes Safe):**
   - Fetches **only** depth-0 protocol roots on packet selection (`get_tree_children(frame, node_id)`), lazily fetching children on expand into a flat visible-row array (`2,048 B` display cap per node + "Copy Full Value / Export Bytes").
3. **Pane 3 — Paged Virtual Hex / UTF-8 View:**
   - Fetches 4 KB–64 KB `tvbuff` pages on demand (`get_tvb_bytes(frame, tvb_idx, offset, len)`) across frame/reassembled/decrypted data sources and paints only visible 16-byte lines.
4. **Windows Platform Hygiene:**
   - Dedicated `COINIT_APARTMENTTHREADED` (STA) helper thread for native `IFileOpenDialog` / `IFileSaveDialog` (avoiding `RPC_E_CHANGED_MODE`), `DXGI_SWAP_EFFECT_FLIP_DISCARD` + `D3D_DRIVER_TYPE_WARP` fallback, `AltGr`-safe keybindings (no critical `Ctrl+Alt+<char>` bindings), short `%LOCALAPPDATA%\Packetide\cache\` path + `\\?\` UTF-16 Win32 / strict UTF-8 GLib conversion.
5. **Wireshark Spatial & Shortcut Parity + Modernized GPUI UX:**
   - **Zero Muscle-Memory Friction:** Preserve Wireshark's canonical top-to-bottom layout and feature placement — top menu bar (`File / Edit / View / Go / Capture / Analyze / Statistics / Telephony / Wireless / Tools / Help`), capture/navigation toolbar, full-width display filter bar with live validation + syntax-aware autocomplete, stacked 3-pane workspace (Packet List → Packet Details → Packet Bytes, with configurable pane layout), right-click context menus (`Apply as Filter`, `Prepare as Filter`, `Follow`, `Decode As`, `Colorize with Filter`, `Copy`), and bottom status bar (selected field & byte range on the left, live/captured/displayed counts in the center, and Profile / Dissection-mode switcher on the bottom-right).
   - **Familiar Shortcuts:** Support standard Wireshark keyboard shortcuts (`Ctrl+F` Find, `Ctrl+N`/`Ctrl+B` Find Next/Prev, `Ctrl+G` Go to Packet, `Ctrl+Down`/`Ctrl+Up` Next/Prev Packet, `Ctrl+M` Mark, `Ctrl+Shift+N`/`Ctrl+Shift+B` Next/Prev Marked, `Ctrl+T` Time Reference, `Ctrl+E` Start/Stop Capture, `Ctrl+K` Capture Options, `Ctrl+R` Reload) out of the box.
   - **Modern UX Upgrades Without Moving Anything:** Smooth dark/light GPUI themes with subtle contrast and high-density tabular typography, non-blocking inline progress & `Provisional`/`Bounded-RAM` status pills, instant `<5 ms`-cancelable filter bar with clean error pointers, crisp hover byte-range highlights between Details and Hex, and zero modal popups blocking interaction during indexing or live capture.

---

## 8. Repository Layout & Ordered Milestones

```text
Packetide/
├── Cargo.toml                  # Workspace (Rust stable, gpui = "=0.3.0")
├── docs/
│   ├── goals.md                # Short non-negotiable invariant checklist
│   └── plan.md                 # This technical plan (v3)
├── xtask/                      # Prebuilt worker SDK fetcher/builder & tshark oracle runner
├── crates/
│   ├── packetide-ipc/          # Shared binary pipe RPCs + SHM breadcrumb/tail ring definitions
│   ├── packetide-core/         # Pass 0 ReadFile scanner, sections.idx, frames.idx, LRU slab,
│   │                           # cols.lz4, protos.roarchunk, Upper(F) combiner, SIMD memmem, exporter
│   ├── packetide-capture/      # Windows Job Object + dumpcap -Z / --signal-pipe controller & tailer
│   ├── packetide-engine/       # Stateful worker lifecycle, 4096-slice interleaver, crash quarantine
│   └── packetide-ui/           # GPUI 0.3.0 DX11 app (Welcome, Live Picker, 3-Pane Virtual Analyzer)
└── worker/
    └── packetide-worker/       # C11 worker + CMakeLists.txt + minimal epan/dfilter patch set
```

### Milestones & Exit Gates

| Milestone | Scope | Verification Gate |
| :--- | :--- | :--- |
| **M0 — Risk-Retirement Spikes** | 1. CMake headless `libwireshark` + `packetide-worker` (`hfid_to_dense_proto`, 3-point capture hook, zero-aliasing fake-node slab pool, `dfw_semcheck` `same_name_next` pruner).<br>2. Windows `dumpcap.exe -Z` + `--signal-pipe` + Job Object + positional `OVERLAPPED` `ReadFile` tailer.<br>3. GPUI `0.3.0` 3-pane DX11 benchmark. | 1. `tshark` soundness tests pass on `mdns`, `dcerpc/samr`, `nfs`, `darwin`, `${ref}`, `!=`, `!==`, `min()`.<br>2. Sustained live tailing + `-b` rotation + clean `SP_QUIT` with 0 orphaned processes.<br>3. 60M rows + 100k tree nodes + 16 MB hex scroll at `<8.33 ms`/frame (M0 headless `Xvfb` verified CPU `render+layout+prepaint+paint`: `Window: 1440x900` `2.541 ms` median / `3.144 ms` p95 / `4.596 ms` p99 / `5.770 ms` max, `fast_path_calls=44345`, `ascii_glyph_paints=784831`; `Window: 1920x1080` `2.811 ms` median / `3.471 ms` p95 / `4.250 ms` p99 / `4.874 ms` max, `fast_path_calls=55571`, `ascii_glyph_paints=964447`; `--require-hw-vsync` swapchain `<8.33 ms` enforced on native Windows 120 Hz DX11 in M1). |
| **M1 — Pass 0, Live Capture & Shell** | `packetide-core` Pass 0 (`sections.idx` + `frames.idx` + classic `.pcap` + `IoPriorityHintLow`), `packetide-capture`, GPUI Welcome + Live Interface Picker + 3-pane shell. | Open 6 GB `.pcapng` quickly with flat RSS; live capture streams packets immediately to disk and UI; clean `SP_QUIT` creates valid `.pcapng` with `ISB`. |
| **M2 — Stateful Worker, Sidecars & Oracle** | Single Stateful Interleaved Worker + Provisional Peek Worker + crash quarantine + `cols.lz4` / `protos.roarchunk` sidecars + `dfilter` autocomplete + lazy tree/hex RPCs. | Automated `tshark` differential oracle passes 100% column, tree, and filter parity across fragmented, reassembled, encrypted, tunneled, non-Ethernet, and malformed captures; reopen `<200 ms`. **Met on Linux.** The Windows worker, run under Wine, matches the Linux tshark on the whole corpus but for `dtn_udpcl_bpv7_eid_schemes.pcap`, where Wireshark's BPv7 dissector sorts blocks with a comparison that leaves ties to the C library's `qsort`. Nothing has run on Windows itself yet: the gate is open until it has. |
| **M3 — Pruner, Streaming & Bounded-RAM** | Sound `dfw_semcheck` AST pruner + `proptest` fuzzing (`TSharkMatches ⊆ Upper`), sub-filter bitmap cache, `frame contains` sequential SIMD pruner, `<5 ms` streaming cancel, Bounded-RAM profile. | Selective L7 filters on 6 GB / 12M-pkt capture complete in `<100 ms`; broad unindexed filters stream first results `<100 ms` and cancel `<5 ms`; `0` false negatives vs. `tshark`. |
| **M4 — Universal All-Protocol Workflows** | Generic Follow Stream (`follow_iterate_followers()`), generic Export Objects (`eo_iterate_tables()`), generic Conversations/Endpoints/Expert/I/O Taps, Profiles/UAT/`Decode As`/live `DSB`, Coloring Rules & Custom Columns, dependency-preserving lossless `.pcapng` export, optional inner-5-tuple Turbo Mode. | Follow Stream, Export Objects, and Decryption work across arbitrary non-TCP/TLS protocols (`QUIC`, `HTTP/2–3`, `SIP`, `SMB`, `USB`, etc.); exported `.pcapng` preserves `IDB`/`DSB`/`NRB` and reassembly dependencies. |

*As built (M4, first part):*

- **Daily basics:** find (text, bytes, regular expression or filter; in the list, details or bytes), marks, time references, time formats, copying, and steps along a conversation.
- **Follow stream** for every protocol libwireshark can follow.
- **Preferences** (Edit, Preferences): all of Wireshark's that change the dissection, its tables included, with those for keys and for vehicle networks together at the top. They go over the user's Wireshark profile, which is read and never written. They are in `options.json` next to `settings.json`, without passwords, and the worker gets them over its input rather than its command line, which other programs can read. Changing them dissects the capture again; the filter, selection and marks stay.
- **Decode as** offers what the selected packet has, and takes ranges of ports.
- **Columns** of the user's own: a field, the first of several (`a || b`) or an expression, with the texts tshark shows for them. They are made for the rows on screen as they are shown, not kept in the sidecars, so they cost nothing when the file is loaded. Sorting by one dissects every packet shown once more, with the limits of the other text columns.
- IPC version 14.

*As built (M4, second part: statistics):*

- **One pane** in place of the details and the bytes (Larger: of the packet list too), opened from Statistics or Analyze: capture file properties, protocol hierarchy, conversations, endpoints, I/O graph, expert information, and what protocols count themselves (`stats_tree`: SOME/IP messages, HTTP requests and so on), of which only the capture's own are listed.
- **In the worker** (`serve_stats.c`), each is a run of its own over the packets, as a filter is: between two pieces of other work, cancelled when it isn't wanted any more, and over what is displayed if asked. A tap listener only hears of its own run's packets. The I/O graph uses Wireshark's own `io_graph_item`; intervals without packets aren't sent.
- **Tables** sort by any column (what is under a row stays there), are searched, copied for a spreadsheet, and filter the packets with a double-click or the filter menu.
- **I/O graph:** up to four lines, each with its display filter, all in one unit so that there is one axis; intervals from 100 µs to 1 h, chosen by the capture's length unless set; zoom, a readout of every line, and a click goes to the packet. No peak is lost when there are more intervals than pixels.
- **Checked against tshark** for every capture of the comparison: `conv`, `endpoints`, `io,phs`, `expert`, `io,stat` and every `,tree`. tshark is run three times for it, since some of its numbers depend on what else was asked in the same run.
- IPC version 15.

*As built (M4, third part: export):*

- **File menu:** packets, as text, selected bytes, transferred files, TLS keys, and merge. A dialog picks the packets (all, displayed, selected, marked, first to last marked, numbers such as `1-20, 35, 40-`) and says how many they are.
- **Packets** go to any format Wireshark writes that can hold them; compression where the format allows it, and the capture's names. Packets that the chosen ones are put together from come along, unless switched off: earlier and later ones, followed until there are no more. TLS keys go into a pcapng file only if asked, since whoever has the file can then read the traffic.
- **As text:** plain text, CSV, JSON, JSON lines, PDML, PSML and C arrays, with the list's own columns and time format.
- **Transferred files** is a page of the statistics pane: what every protocol with an exporter carried (HTTP, SMB, TFTP, FTP, IMF, DICOM and so on), to save one by one or all to a folder.
- **In the worker** (`serve_export.c`) an export is a run over the packets, as a statistic is, so the app stays usable. It is written next to its name and gets the name once it is complete; a cancelled or failed one leaves nothing. Merging is done by a process of its own.
- **Checked against tshark** for every capture of the comparison: the pcapng file block by block, the text formats for the first 1,500 packets, transferred files and TLS keys. Left out: the look of one capture whose details change with every look, and the day in one format that has none and gets today's. Where tshark makes up an interface, because the file describes its own later, ours has the file's own.
- IPC version 16.

### As built, fourth part: DoIP and SOME/IP sessions

Chosen from three mockups (`design/mockups/sessions`): the table first, then the timeline on the same data. The ladder was not chosen.

- **In the worker** (`serve_sessions.c`) this is one more statistic: a run over the packets with DoIP, SOME/IP or its service discovery, which sends the first bytes of every message as the dissectors found it (put together, decrypted), and the names the profile has for addresses, services and methods.
- **In the engine** (`sessions.rs`, `uds.rs`) those are read and paired. A request belongs to the answer of the same ECU and service; "still working" (0x78) is counted; an answer can come from any ECU if all were asked; a request that asks for silence gets none and isn't a problem; the blocks of a transfer are one row.
- **Lost messages** are jumps in an event's session numbers. Some senders count everything they send with one number; then nothing is said about losses, instead of something wrong.
- **What is kept is bounded:** 16,384 points for each event and client (neighbours are folded, the longest gap stays), 200,000 requests (after that only those with problems).
- **In the app** both views are one pane (`panes/sessions_view.rs`, `sessions_timeline.rs`) with the same data and the same selection, under Statistics. The table takes the place Statistics has; the timeline is above the packet list.
- **A selection leads to its packet** without moving the keyboard out of the pane: a request to its answer, lost messages to the first one after the gap. Return or Show packets filters on just those packets.
- **Drawing is bounded by the screen, not the capture:** what falls on the same pixels is drawn once, but problems are drawn on top of the rest and always.
- **SOME/IP is found only on the ports Wireshark is told.** If none was found the pane says which preference to set (`someip.ports.udp`, usually 30490) and opens the preferences. DoIP needs nothing.
- IPC version 17.
