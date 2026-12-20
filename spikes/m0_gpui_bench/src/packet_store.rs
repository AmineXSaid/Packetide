//! 4-slot async LZ4-compressed packet block cache & prefetcher for 60,000,000 frames.
//!
//! Each slab covers `CHUNK_ROWS = 4096` frames serialized into a compact 32-byte-per-row
//! binary format and compressed with `lz4_flex::compress_prepend_size`.
//! The UI thread only performs non-blocking `try_lock()` lookups across all chunks
//! spanning the viewport (`first_chunk..=last_chunk`) and never blocks or runs LZ4
//! decompression synchronously on the render path.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle, Thread};

use crate::addressing::{CHUNK_ROWS, TOTAL_ROWS, total_chunks};

pub const PACKET_RECORD_BYTES: usize = 32;
pub const SLAB_CACHE_SLOTS: usize = 4;
const SLAB_HEADER_BYTES: usize = 8;
const MAX_COMPRESSED_CORPUS_CACHE: usize = 64;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolKind {
    Tcp = 0,
    Tls = 1,
    Http2 = 2,
    Dns = 3,
    Icmp = 4,
    Arp = 5,
    Malformed = 6,
}

impl ProtocolKind {
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        match v % 7 {
            0 => Self::Tcp,
            1 => Self::Tls,
            2 => Self::Http2,
            3 => Self::Dns,
            4 => Self::Icmp,
            5 => Self::Arp,
            _ => Self::Malformed,
        }
    }

    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Tls => "TLSv1.3",
            Self::Http2 => "HTTP/2",
            Self::Dns => "DNS",
            Self::Icmp => "ICMP",
            Self::Arp => "ARP",
            Self::Malformed => "Malformed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketSummaryRow {
    pub frame_no: u64,
    pub rel_time_us: u64,
    pub src_host: u16,
    pub dst_host: u16,
    pub proto: ProtocolKind,
    pub flags: u8,
    pub length: u16,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq_tag: u32,
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

impl PacketSummaryRow {
    fn format_endpoint(&self, host_tag: u16, is_dst: bool, out: &mut String) {
        use std::fmt::Write;
        out.clear();
        let flow_bucket = (self.frame_no >> 2) ^ ((self.seq_tag as u64) << 11);
        let h = splitmix64(
            flow_bucket
                ^ ((host_tag as u64).wrapping_mul(0xD6E8_FEB8_6659_FD93))
                ^ if is_dst { 0x517C_C1B7_2722_0A95 } else { 0 },
        );

        if self.proto == ProtocolKind::Arp {
            let b0 = (((h >> 4) & 0xFE) as u8) | 0x02;
            let b1 = ((h >> 12) & 0xFF) as u8;
            let b2 = ((h >> 20) & 0xFF) as u8;
            let b3 = ((h >> 28) & 0xFF) as u8;
            let b4 = ((h >> 36) & 0xFF) as u8;
            let b5 = ((h >> 44) & 0xFF) as u8;
            let _ = write!(out, "{b0:02x}:{b1:02x}:{b2:02x}:{b3:02x}:{b4:02x}:{b5:02x}");
            return;
        }

        if (host_tag & 0x07) == 0 {
            let prefix = if is_dst { "2606:4700" } else { "2001:db8" };
            let s1 = ((h >> 8) & 0xFFFF) as u16;
            let s2 = ((h >> 24) & 0xFFFF) as u16;
            let s3 = ((h >> 40) & 0xFFFF) as u16;
            let _ = write!(out, "{prefix}:{s1:x}:{s2:x}::{s3:x}");
            return;
        }

        let o2 = ((h >> 8) & 0xFF) as u8;
        let o3 = ((h >> 16) & 0xFF) as u8;
        let o4 = (((h >> 24) % 253) + 1) as u8;
        match (host_tag >> 3) & 0x03 {
            0 => {
                let _ = write!(out, "10.{o2}.{o3}.{o4}");
            }
            1 => {
                let o1 = 16 + ((h & 0x0F) as u8);
                let _ = write!(out, "172.{o1}.{o3}.{o4}");
            }
            2 => {
                let _ = write!(out, "192.168.{o3}.{o4}");
            }
            _ => {
                let mut o1 = ((h & 0x7F) as u8).saturating_add(11);
                if o1 == 127 || o1 == 10 {
                    o1 = 104;
                }
                let _ = write!(out, "{o1}.{o2}.{o3}.{o4}");
            }
        }
    }

    pub fn format_src_addr(&self, out: &mut String) {
        self.format_endpoint(self.src_host, false, out);
    }

    pub fn format_dst_addr(&self, out: &mut String) {
        self.format_endpoint(self.dst_host, true, out);
    }

    pub fn format_time(&self, out: &mut String) {
        use std::fmt::Write;
        out.clear();
        let secs = self.rel_time_us / 1_000_000;
        let micros = self.rel_time_us % 1_000_000;
        let _ = write!(out, "{secs}.{micros:06}");
    }

    pub fn format_info(&self, out: &mut String) {
        let mut src_s = String::with_capacity(24);
        let mut dst_s = String::with_capacity(24);
        self.format_info_into(out, &mut src_s, &mut dst_s);
    }

    pub fn format_info_into(
        &self,
        out: &mut String,
        src_scratch: &mut String,
        dst_scratch: &mut String,
    ) {
        use std::fmt::Write;
        out.clear();

        // Periodic >2,048 B UTF-8 diagnostic info string to exercise UTF-8 truncation & ShapedLineCache fallback.
        if self.frame_no % 128 == 0 {
            let _ = write!(
                out,
                "[Diag ⚠] frame={} flow={}→{} seq=0x{:08x} • trace=",
                self.frame_no, self.src_port, self.dst_port, self.seq_tag
            );
            let mut seg = 0u32;
            while out.len() <= 2176 {
                let _ = write!(
                    out,
                    "λ{seg}:0x{:04x}→",
                    self.seq_tag.wrapping_add(seg * 37) & 0xFFFF
                );
                seg += 1;
            }
            return;
        }

        match self.proto {
            ProtocolKind::Tcp => {
                let flag_str = match self.flags & 0x03 {
                    0 => "ACK",
                    1 => "PSH, ACK",
                    2 => "SYN",
                    _ => "FIN, ACK",
                };
                let _ = write!(
                    out,
                    "{} -> {} [{}] Seq={} Ack={} Win=65535 Len={}",
                    self.src_port,
                    self.dst_port,
                    flag_str,
                    self.seq_tag,
                    self.seq_tag.wrapping_add(1460),
                    self.length.saturating_sub(54)
                );
            }
            ProtocolKind::Tls => {
                let _ = write!(
                    out,
                    "Application Data ({} -> {}, Len={}, Record #{})",
                    self.src_port,
                    self.dst_port,
                    self.length.saturating_sub(54),
                    self.seq_tag & 0xFFFF
                );
            }
            ProtocolKind::Http2 => {
                let _ = write!(
                    out,
                    "HEADERS[{}]: GET /api/v2/stream/{}, DATA[{}] ({} bytes)",
                    (self.seq_tag & 0xFF) * 2 + 1,
                    self.seq_tag & 0xFFFF,
                    (self.seq_tag & 0xFF) * 2 + 1,
                    self.length.saturating_sub(66)
                );
            }
            ProtocolKind::Dns => {
                let _ = write!(
                    out,
                    "Standard query 0x{:04x} A edge-{:04x}.packetide.net OPT",
                    self.seq_tag & 0xFFFF,
                    self.seq_tag & 0xFFFF
                );
            }
            ProtocolKind::Icmp => {
                let _ = write!(
                    out,
                    "Echo (ping) request  id=0x{:04x}, seq={}/{}, ttl=64",
                    self.seq_tag & 0xFFFF,
                    self.seq_tag % 512,
                    self.seq_tag % 512
                );
            }
            ProtocolKind::Arp => {
                self.format_dst_addr(dst_scratch);
                self.format_src_addr(src_scratch);
                let _ = write!(out, "Who has {dst_scratch}? Tell {src_scratch}");
            }
            ProtocolKind::Malformed => {
                let _ = write!(
                    out,
                    "[Malformed Packet: TCP/TLS truncated at offset {} (Expert Error, seq=0x{:08x})]",
                    self.length,
                    self.seq_tag
                );
            }
        }
    }
}

#[derive(Debug)]
pub struct DecodedChunk {
    pub chunk_index: u32,
    pub rows: Vec<PacketSummaryRow>,
}

impl DecodedChunk {
    #[inline]
    pub fn get_row(&self, local_row: u32) -> Option<&PacketSummaryRow> {
        self.rows.get(local_row as usize)
    }
}

#[inline]
pub fn chunk_row_count(chunk_index: u32, total_rows: u64, chunk_rows: u32) -> u32 {
    let start = (chunk_index as u64) * (chunk_rows as u64);
    if start >= total_rows {
        return 0;
    }
    (total_rows - start).min(chunk_rows as u64) as u32
}

/// Deterministic packet generator & LZ4 slab encoder for any chunk in `0..total_chunks`.
pub fn build_raw_chunk_slab(chunk_index: u32, total_rows: u64, chunk_rows: u32) -> Vec<u8> {
    let count = chunk_row_count(chunk_index, total_rows, chunk_rows);
    let mut raw = Vec::with_capacity(SLAB_HEADER_BYTES + (count as usize) * PACKET_RECORD_BYTES);
    raw.extend_from_slice(&chunk_index.to_le_bytes());
    raw.extend_from_slice(&count.to_le_bytes());

    let base_row = (chunk_index as u64) * (chunk_rows as u64);
    for local in 0..count {
        let global_row = base_row + (local as u64);
        let frame_no = global_row + 1;
        // Deterministic ~42 microseconds average inter-arrival time across 60M frames
        let rel_time_us = global_row * 42 + ((global_row.wrapping_mul(2654435761)) & 0x1F);

        let mix = splitmix64(global_row);
        let proto_bucket = ((mix >> 16) % 100) as u8;
        let proto = match proto_bucket {
            0..=39 => ProtocolKind::Tcp,
            40..=66 => ProtocolKind::Tls,
            67..=81 => ProtocolKind::Http2,
            82..=91 => ProtocolKind::Dns,
            92..=95 => ProtocolKind::Icmp,
            96..=98 => ProtocolKind::Arp,
            _ => ProtocolKind::Malformed,
        };

        let src_host = ((mix >> 8) & 0xFFFF) as u16;
        let dst_host = ((mix >> 24) & 0xFFFF) as u16;
        let eph_port = 1024 + ((mix >> 40) % 64511) as u16;

        let (src_port, dst_port, length) = match proto {
            ProtocolKind::Arp => (0u16, 0u16, 60u16),
            ProtocolKind::Dns => (eph_port, 53, 74 + ((mix >> 48) % 140) as u16),
            ProtocolKind::Icmp => (0, 0, 98),
            ProtocolKind::Tls | ProtocolKind::Http2 => {
                (eph_port, 443, 128 + ((mix >> 48) % 1380) as u16)
            }
            ProtocolKind::Tcp => (
                eph_port,
                match (mix >> 3) & 0x03 {
                    0 => 443,
                    1 => 8080,
                    2 => 8443,
                    _ => 22,
                },
                66 + ((mix >> 48) % 1448) as u16,
            ),
            ProtocolKind::Malformed => (eph_port, 443, 48 + ((mix >> 48) % 120) as u16),
        };

        let flags = ((mix >> 56) & 0xFF) as u8;
        let seq_tag = ((mix >> 32) as u32).wrapping_add(local.wrapping_mul(1460));

        raw.extend_from_slice(&frame_no.to_le_bytes());
        raw.extend_from_slice(&rel_time_us.to_le_bytes());
        raw.extend_from_slice(&src_host.to_le_bytes());
        raw.extend_from_slice(&dst_host.to_le_bytes());
        raw.push(proto as u8);
        raw.push(flags);
        raw.extend_from_slice(&length.to_le_bytes());
        raw.extend_from_slice(&src_port.to_le_bytes());
        raw.extend_from_slice(&dst_port.to_le_bytes());
        raw.extend_from_slice(&seq_tag.to_le_bytes());
    }
    raw
}

pub fn compress_chunk_slab(chunk_index: u32, total_rows: u64, chunk_rows: u32) -> Vec<u8> {
    let raw = build_raw_chunk_slab(chunk_index, total_rows, chunk_rows);
    lz4_flex::compress_prepend_size(&raw)
}

pub fn decompress_chunk_slab(compressed: &[u8]) -> Result<DecodedChunk, String> {
    let raw = lz4_flex::decompress_size_prepended(compressed)
        .map_err(|e| format!("lz4_flex decompress failed: {e}"))?;
    if raw.len() < SLAB_HEADER_BYTES {
        return Err("corrupt chunk slab: header truncated".to_string());
    }
    let chunk_index = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
    let expected_len = SLAB_HEADER_BYTES + count * PACKET_RECORD_BYTES;
    if raw.len() != expected_len {
        return Err(format!(
            "corrupt chunk slab: expected {expected_len} bytes, got {}",
            raw.len()
        ));
    }

    let mut rows = Vec::with_capacity(count);
    let mut off = SLAB_HEADER_BYTES;
    for _ in 0..count {
        let rec = &raw[off..off + PACKET_RECORD_BYTES];
        let frame_no = u64::from_le_bytes(rec[0..8].try_into().unwrap());
        let rel_time_us = u64::from_le_bytes(rec[8..16].try_into().unwrap());
        let src_host = u16::from_le_bytes(rec[16..18].try_into().unwrap());
        let dst_host = u16::from_le_bytes(rec[18..20].try_into().unwrap());
        let proto = ProtocolKind::from_u8(rec[20]);
        let flags = rec[21];
        let length = u16::from_le_bytes(rec[22..24].try_into().unwrap());
        let src_port = u16::from_le_bytes(rec[24..26].try_into().unwrap());
        let dst_port = u16::from_le_bytes(rec[26..28].try_into().unwrap());
        let seq_tag = u32::from_le_bytes(rec[28..32].try_into().unwrap());
        rows.push(PacketSummaryRow {
            frame_no,
            rel_time_us,
            src_host,
            dst_host,
            proto,
            flags,
            length,
            src_port,
            dst_port,
            seq_tag,
        });
        off += PACKET_RECORD_BYTES;
    }

    Ok(DecodedChunk { chunk_index, rows })
}

struct CompressedChunkCorpus {
    total_rows: u64,
    chunk_rows: u32,
    blocks: HashMap<u32, Arc<[u8]>>,
    lru_order: VecDeque<u32>,
}

impl CompressedChunkCorpus {
    fn new(total_rows: u64, chunk_rows: u32) -> Self {
        let mut corpus = Self {
            total_rows,
            chunk_rows,
            blocks: HashMap::with_capacity(MAX_COMPRESSED_CORPUS_CACHE),
            lru_order: VecDeque::with_capacity(MAX_COMPRESSED_CORPUS_CACHE),
        };
        // Pre-seed chunk 0 only; warp targets (15M, 30M, 59.999M) remain cold so Phase 2
        // exercises real on-demand LZ4 compression + decompression.
        if total_chunks(total_rows, chunk_rows) > 0 {
            let _ = corpus.get_or_compress(0);
        }
        corpus
    }

    fn get_or_compress(&mut self, chunk_index: u32) -> Arc<[u8]> {
        if let Some(existing) = self.blocks.get(&chunk_index).cloned() {
            // True LRU: move hit chunk to MRU back.
            if let Some(pos) = self.lru_order.iter().position(|&c| c == chunk_index) {
                self.lru_order.remove(pos);
                self.lru_order.push_back(chunk_index);
            }
            return existing;
        }
        let compressed: Arc<[u8]> =
            compress_chunk_slab(chunk_index, self.total_rows, self.chunk_rows).into();
        if self.blocks.len() >= MAX_COMPRESSED_CORPUS_CACHE
            && let Some(evict) = self.lru_order.pop_front()
        {
            self.blocks.remove(&evict);
        }
        self.blocks.insert(chunk_index, compressed.clone());
        self.lru_order.push_back(chunk_index);
        compressed
    }
}

#[derive(Clone)]
struct CacheSlot {
    chunk: Arc<DecodedChunk>,
    is_prefetch: bool,
    last_used_seq: u64,
}

struct CacheState {
    slots: [Option<CacheSlot>; SLAB_CACHE_SLOTS],
    use_seq: u64,
    in_flight_active: Vec<u32>,
    in_flight_prefetch: Option<u32>,
    protected_chunks: Vec<u32>,
    pending_active: Vec<u32>,
    pending_prefetch: Option<u32>,
    shutdown: bool,
}

impl CacheState {
    fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            use_seq: 0,
            in_flight_active: Vec::with_capacity(4),
            in_flight_prefetch: None,
            protected_chunks: Vec::with_capacity(4),
            pending_active: Vec::with_capacity(4),
            pending_prefetch: None,
            shutdown: false,
        }
    }

    fn find_slot(&self, chunk_index: u32) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|c| c.chunk.chunk_index == chunk_index))
    }

    fn resident_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    fn set_protected_range(&mut self, first_chunk: u32, last_chunk: u32) {
        self.protected_chunks.clear();
        for c in first_chunk..=last_chunk {
            self.protected_chunks.push(c);
        }
    }

    /// Inserts `chunk` into the 4-slot store while NEVER evicting any chunk inside `self.protected_chunks`.
    fn insert(&mut self, chunk: Arc<DecodedChunk>, is_prefetch: bool) -> bool {
        let idx = chunk.chunk_index;
        self.use_seq += 1;
        let seq = self.use_seq;

        if let Some(existing_slot) = self.find_slot(idx) {
            if let Some(slot) = &mut self.slots[existing_slot] {
                slot.chunk = chunk;
                if !is_prefetch {
                    slot.is_prefetch = false;
                }
                slot.last_used_seq = seq;
            }
            return true;
        }

        if let Some(empty_slot) = self.slots.iter().position(|s| s.is_none()) {
            self.slots[empty_slot] = Some(CacheSlot {
                chunk,
                is_prefetch,
                last_used_seq: seq,
            });
            return true;
        }

        // All 4 slots are full: pick LRU slot NOT in `self.protected_chunks`.
        let is_protected = |c: u32| self.protected_chunks.contains(&c);

        let mut best_unprotected: Option<(usize, u64)> = None;
        let mut best_any: Option<(usize, u64)> = None;
        for (slot_idx, slot_opt) in self.slots.iter().enumerate() {
            let slot = slot_opt.as_ref().unwrap();
            let c_idx = slot.chunk.chunk_index;
            if best_any.is_none_or(|(_, best_seq)| slot.last_used_seq < best_seq) {
                best_any = Some((slot_idx, slot.last_used_seq));
            }
            if !is_protected(c_idx)
                && best_unprotected.is_none_or(|(_, best_seq)| slot.last_used_seq < best_seq)
            {
                best_unprotected = Some((slot_idx, slot.last_used_seq));
            }
        }

        let target_slot = if let Some((slot_idx, _)) = best_unprotected {
            slot_idx
        } else if is_prefetch || !is_protected(idx) {
            // Never evict a protected visible chunk for a prefetch or stale chunk!
            return false;
        } else {
            best_any.unwrap().0
        };

        self.slots[target_slot] = Some(CacheSlot {
            chunk,
            is_prefetch,
            last_used_seq: seq,
        });
        true
    }

    fn enqueue_missing_and_prefetch(
        &mut self,
        first_chunk: u32,
        last_chunk: u32,
        need_active: &[u32],
        need_prefetch: Option<u32>,
    ) -> bool {
        // Prune queued active items from earlier warps that are no longer visible.
        self.pending_active
            .retain(|c| (first_chunk..=last_chunk).contains(c));
        self.in_flight_active
            .retain(|c| (first_chunk..=last_chunk).contains(c));

        let mut enqueued = false;
        for &c in need_active {
            if !self.in_flight_active.contains(&c) {
                if !self.pending_active.contains(&c) {
                    self.pending_active.push(c);
                }
                self.in_flight_active.push(c);
                enqueued = true;
            }
        }

        if let Some(p) = need_prefetch
            && self.find_slot(p).is_none()
            && self.in_flight_prefetch != Some(p)
            && !self.in_flight_active.contains(&p)
        {
            self.pending_prefetch = Some(p);
            self.in_flight_prefetch = Some(p);
            enqueued = true;
        }

        enqueued
    }
}

#[derive(Debug, Clone)]
pub enum ChunkLookup {
    Hit {
        chunk: Arc<DecodedChunk>,
        from_prefetch: bool,
    },
    Miss,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheTelemetry {
    pub cache_hits: u64,
    pub prefetch_hits: u64,
    pub cache_misses: u64,
    pub lz4_blocks_decompressed: u64,
    pub lz4_bytes_decompressed: u64,
    pub active_slot_chunk: Option<u32>,
    pub prefetch_slot_chunk: Option<u32>,
    pub resident_slots: usize,
}

pub type WakeCallback = Arc<dyn Fn() + Send + Sync>;

/// Non-blocking 4-slot active+prefetch LZ4 block cache backed by a dedicated worker thread.
pub struct PacketChunkCache {
    total_rows: u64,
    chunk_rows: u32,
    total_chunks: u32,
    state: Arc<Mutex<CacheState>>,
    wake_cb: Arc<Mutex<Option<WakeCallback>>>,
    ui_retry_requested: Arc<AtomicBool>,
    resident_slots: Arc<AtomicUsize>,
    worker_busy: Arc<AtomicBool>,
    worker_done_cv: Arc<(Mutex<u64>, Condvar)>,
    worker_thread: Arc<OnceLock<Thread>>,
    cache_hits: AtomicU64,
    prefetch_hits: AtomicU64,
    cache_misses: AtomicU64,
    lz4_blocks_decompressed: Arc<AtomicU64>,
    lz4_bytes_decompressed: Arc<AtomicU64>,
    worker_handle: Option<JoinHandle<()>>,
}

impl PacketChunkCache {
    pub fn new(total_rows: u64, chunk_rows: u32) -> Self {
        let num_chunks = total_chunks(total_rows, chunk_rows);
        let state = Arc::new(Mutex::new(CacheState::new()));
        let wake_cb: Arc<Mutex<Option<WakeCallback>>> = Arc::new(Mutex::new(None));
        let ui_retry_requested = Arc::new(AtomicBool::new(false));
        let resident_slots = Arc::new(AtomicUsize::new(0));
        let worker_busy = Arc::new(AtomicBool::new(false));
        let worker_done_cv = Arc::new((Mutex::new(0u64), Condvar::new()));
        let worker_thread = Arc::new(OnceLock::new());
        let lz4_blocks_decompressed = Arc::new(AtomicU64::new(0));
        let lz4_bytes_decompressed = Arc::new(AtomicU64::new(0));

        let w_state = state.clone();
        let w_wake = wake_cb.clone();
        let w_retry = ui_retry_requested.clone();
        let w_resident = resident_slots.clone();
        let w_busy = worker_busy.clone();
        let w_done = worker_done_cv.clone();
        let w_thread = worker_thread.clone();
        let w_blocks = lz4_blocks_decompressed.clone();
        let w_bytes = lz4_bytes_decompressed.clone();

        let worker_handle = thread::Builder::new()
            .name("lz4-chunk-prefetch".to_string())
            .spawn(move || {
                let _ = w_thread.set(thread::current());
                let mut corpus = CompressedChunkCorpus::new(total_rows, chunk_rows);

                loop {
                    let (active_batch, prefetch_opt) = {
                        loop {
                            let mut guard = w_state.lock().unwrap();
                            if guard.shutdown {
                                w_busy.store(false, Ordering::SeqCst);
                                Self::notify_done(&w_done);
                                return;
                            }
                            if !guard.pending_active.is_empty() || guard.pending_prefetch.is_some()
                            {
                                w_busy.store(true, Ordering::SeqCst);
                                let active = std::mem::take(&mut guard.pending_active);
                                let prefetch = guard.pending_prefetch.take();
                                break (active, prefetch);
                            }
                            drop(guard);

                            // If UI missed a try_lock() while we held the lock or were working,
                            // fire wake() before parking. Sticky thread::park() permit ensures
                            // any concurrent store(true) + unpark() after swap(false) wakes immediately.
                            if w_retry.load(Ordering::Acquire) {
                                w_busy.store(true, Ordering::SeqCst);
                                if w_retry.swap(false, Ordering::SeqCst) {
                                    Self::fire_wake(&w_wake);
                                }
                                continue;
                            }

                            w_busy.store(false, Ordering::SeqCst);
                            Self::notify_done(&w_done);
                            thread::park();
                        }
                    };

                    let mut woke_needed = false;

                    for active in active_batch {
                        let already_cached = {
                            let mut guard = w_state.lock().unwrap();
                            if guard.find_slot(active).is_some() {
                                if !guard.pending_active.contains(&active) {
                                    guard.in_flight_active.retain(|&c| c != active);
                                }
                                true
                            } else {
                                false
                            }
                        };

                        if !already_cached {
                            // Compression & LZ4 decompression strictly OUTSIDE the lock.
                            let compressed = corpus.get_or_compress(active);
                            let decoded_res = decompress_chunk_slab(&compressed);
                            if let Ok(decoded) = decoded_res {
                                w_blocks.fetch_add(1, Ordering::Relaxed);
                                w_bytes.fetch_add(
                                    (decoded.rows.len() * PACKET_RECORD_BYTES) as u64,
                                    Ordering::Relaxed,
                                );
                                let mut guard = w_state.lock().unwrap();
                                guard.insert(Arc::new(decoded), false);
                                w_resident.store(guard.resident_count(), Ordering::Release);
                                if !guard.pending_active.contains(&active) {
                                    guard.in_flight_active.retain(|&c| c != active);
                                }
                                woke_needed = true;
                            } else {
                                let mut guard = w_state.lock().unwrap();
                                if !guard.pending_active.contains(&active) {
                                    guard.in_flight_active.retain(|&c| c != active);
                                }
                            }
                        }
                    }

                    if let Some(prefetch) = prefetch_opt {
                        let skip = {
                            let mut guard = w_state.lock().unwrap();
                            let superseded = !guard.pending_active.is_empty()
                                || guard.pending_prefetch.is_some()
                                || guard.shutdown;
                            let cached = guard.find_slot(prefetch).is_some();
                            if superseded || cached {
                                if guard.pending_prefetch != Some(prefetch)
                                    && guard.in_flight_prefetch == Some(prefetch)
                                {
                                    guard.in_flight_prefetch = None;
                                }
                                true
                            } else {
                                false
                            }
                        };

                        if !skip {
                            // Compression & LZ4 decompression strictly OUTSIDE the lock.
                            let compressed = corpus.get_or_compress(prefetch);
                            let decoded_res = decompress_chunk_slab(&compressed);
                            if let Ok(decoded) = decoded_res {
                                w_blocks.fetch_add(1, Ordering::Relaxed);
                                w_bytes.fetch_add(
                                    (decoded.rows.len() * PACKET_RECORD_BYTES) as u64,
                                    Ordering::Relaxed,
                                );
                                let mut guard = w_state.lock().unwrap();
                                let inserted = guard.insert(Arc::new(decoded), true);
                                w_resident.store(guard.resident_count(), Ordering::Release);
                                if guard.pending_prefetch != Some(prefetch)
                                    && guard.in_flight_prefetch == Some(prefetch)
                                {
                                    guard.in_flight_prefetch = None;
                                }
                                if inserted {
                                    woke_needed = true;
                                }
                            } else {
                                let mut guard = w_state.lock().unwrap();
                                if guard.pending_prefetch != Some(prefetch)
                                    && guard.in_flight_prefetch == Some(prefetch)
                                {
                                    guard.in_flight_prefetch = None;
                                }
                            }
                        }
                    }

                    // Coalesce wake() to once per completed request batch, also honoring
                    // any UI try_lock() contention that happened while the worker was busy.
                    let retry = w_retry.swap(false, Ordering::SeqCst);
                    if woke_needed || retry {
                        Self::fire_wake(&w_wake);
                    }

                    let has_more = {
                        let guard = w_state.lock().unwrap();
                        let more =
                            !guard.pending_active.is_empty() || guard.pending_prefetch.is_some();
                        if !more && !w_retry.load(Ordering::Acquire) {
                            w_busy.store(false, Ordering::SeqCst);
                        }
                        more
                    };
                    if !has_more {
                        Self::notify_done(&w_done);
                    }
                }
            })
            .expect("spawn lz4-chunk-prefetch thread");

        let _ = worker_thread.set(worker_handle.thread().clone());

        Self {
            total_rows,
            chunk_rows,
            total_chunks: num_chunks,
            state,
            wake_cb,
            ui_retry_requested,
            resident_slots,
            worker_busy,
            worker_done_cv,
            worker_thread,
            cache_hits: AtomicU64::new(0),
            prefetch_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            lz4_blocks_decompressed,
            lz4_bytes_decompressed,
            worker_handle: Some(worker_handle),
        }
    }

    #[inline]
    fn notify_done(worker_done_cv: &(Mutex<u64>, Condvar)) {
        let (dl, dcv) = worker_done_cv;
        let mut count = dl.lock().unwrap();
        *count = count.wrapping_add(1);
        dcv.notify_all();
    }

    #[inline]
    fn unpark_worker(&self) {
        if let Some(t) = self.worker_thread.get() {
            t.unpark();
        }
    }

    #[inline]
    fn fire_wake(wake_cb: &Mutex<Option<WakeCallback>>) {
        if let Ok(cb) = wake_cb.lock()
            && let Some(wake) = cb.as_ref()
        {
            wake();
        }
    }

    pub fn set_wake_callback(&self, cb: WakeCallback) {
        if let Ok(mut guard) = self.wake_cb.lock() {
            *guard = Some(cb);
        }
    }

    #[inline]
    pub fn ui_retry_requested(&self) -> bool {
        self.ui_retry_requested.load(Ordering::Acquire)
    }

    /// Holds the single cache mutex for the duration of `f` (for contention/retry tests).
    pub fn with_locked_state_for_test(&self, f: impl FnOnce()) {
        let _guard = self.state.lock().unwrap();
        f();
    }

    pub fn total_rows(&self) -> u64 {
        self.total_rows
    }

    pub fn chunk_rows(&self) -> u32 {
        self.chunk_rows
    }

    pub fn total_chunks(&self) -> u32 {
        self.total_chunks
    }

    /// Strictly non-blocking viewport lookup returning all chunks spanning `first_chunk..=last_chunk`.
    /// Uses `try_lock()` on the single unified `CacheState` mutex — never blocks the UI thread and
    /// coalesces missed active chunks + directional prefetch into a single worker wake.
    pub fn lookup_viewport_chunks_into(
        &self,
        first_chunk: u32,
        last_chunk: u32,
        scroll_dir: i8,
        out: &mut Vec<Option<Arc<DecodedChunk>>>,
    ) {
        out.clear();
        if self.total_chunks == 0 || first_chunk >= self.total_chunks {
            return;
        }
        let last = last_chunk.min(self.total_chunks - 1);
        if first_chunk > last {
            return;
        }
        let span = (last - first_chunk + 1) as usize;
        out.reserve(span);

        let Ok(mut st) = self.state.try_lock() else {
            self.ui_retry_requested.store(true, Ordering::Release);
            self.unpark_worker();
            self.cache_misses.fetch_add(span as u64, Ordering::Relaxed);
            out.resize(span, None);
            return;
        };

        st.set_protected_range(first_chunk, last);

        let mut need_active: [u32; 8] = [0; 8];
        let mut need_active_len: usize = 0;

        for c in first_chunk..=last {
            if let Some(slot_idx) = st.find_slot(c) {
                st.use_seq += 1;
                let seq = st.use_seq;
                let (chunk, from_prefetch) = {
                    let slot = st.slots[slot_idx].as_mut().unwrap();
                    let was_prefetch = slot.is_prefetch;
                    slot.is_prefetch = false;
                    slot.last_used_seq = seq;
                    (slot.chunk.clone(), was_prefetch)
                };
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                if from_prefetch {
                    self.prefetch_hits.fetch_add(1, Ordering::Relaxed);
                }
                out.push(Some(chunk));
            } else {
                self.cache_misses.fetch_add(1, Ordering::Relaxed);
                out.push(None);
                if !st.in_flight_active.contains(&c) && need_active_len < need_active.len() {
                    need_active[need_active_len] = c;
                    need_active_len += 1;
                }
            }
        }

        let prefetch_target = if scroll_dir < 0 {
            (first_chunk > 0).then_some(first_chunk - 1)
        } else {
            (last + 1 < self.total_chunks).then_some(last + 1)
        };

        let need_prefetch = prefetch_target.filter(|&p| {
            !(first_chunk..=last).contains(&p)
                && st.find_slot(p).is_none()
                && st.in_flight_prefetch != Some(p)
                && !st.in_flight_active.contains(&p)
        });

        let should_unpark = st.enqueue_missing_and_prefetch(
            first_chunk,
            last,
            &need_active[..need_active_len],
            need_prefetch,
        );
        drop(st);
        if should_unpark {
            self.unpark_worker();
        }
    }

    pub fn lookup_viewport_chunks_nonblocking(
        &self,
        first_chunk: u32,
        last_chunk: u32,
        scroll_dir: i8,
    ) -> Vec<Option<Arc<DecodedChunk>>> {
        let mut out = Vec::new();
        self.lookup_viewport_chunks_into(first_chunk, last_chunk, scroll_dir, &mut out);
        out
    }

    /// Single-chunk convenience lookup backed by the unified 4-slot store,
    /// sharing the exact `in_flight_active` / `in_flight_prefetch` guards of `lookup_viewport_chunks_into`.
    pub fn lookup_chunk_nonblocking(&self, chunk_index: u32) -> ChunkLookup {
        if chunk_index >= self.total_chunks {
            return ChunkLookup::Miss;
        }
        let Ok(mut st) = self.state.try_lock() else {
            self.ui_retry_requested.store(true, Ordering::Release);
            self.unpark_worker();
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            return ChunkLookup::Miss;
        };

        st.set_protected_range(chunk_index, chunk_index);
        let next_chunk = (chunk_index + 1 < self.total_chunks).then_some(chunk_index + 1);
        let need_prefetch = next_chunk.filter(|&p| {
            p != chunk_index
                && st.find_slot(p).is_none()
                && st.in_flight_prefetch != Some(p)
                && !st.in_flight_active.contains(&p)
        });

        if let Some(slot_idx) = st.find_slot(chunk_index) {
            st.use_seq += 1;
            let seq = st.use_seq;
            let (chunk, from_prefetch) = {
                let slot = st.slots[slot_idx].as_mut().unwrap();
                let was_prefetch = slot.is_prefetch;
                slot.is_prefetch = false;
                slot.last_used_seq = seq;
                (slot.chunk.clone(), was_prefetch)
            };

            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            if from_prefetch {
                self.prefetch_hits.fetch_add(1, Ordering::Relaxed);
            }

            let should_unpark =
                st.enqueue_missing_and_prefetch(chunk_index, chunk_index, &[], need_prefetch);
            drop(st);
            if should_unpark {
                self.unpark_worker();
            }

            return ChunkLookup::Hit {
                chunk,
                from_prefetch,
            };
        }

        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        let active_arr = [chunk_index];
        let need_active = if !st.in_flight_active.contains(&chunk_index) {
            &active_arr[..]
        } else {
            &[]
        };
        let should_unpark =
            st.enqueue_missing_and_prefetch(chunk_index, chunk_index, need_active, need_prefetch);
        drop(st);
        if should_unpark {
            self.unpark_worker();
        }
        ChunkLookup::Miss
    }

    /// Non-blocking single-row peek for an already-cached chunk (never triggers fetches or misses).
    pub fn peek_cached_row(&self, global_row: u64) -> Option<PacketSummaryRow> {
        if global_row >= self.total_rows {
            return None;
        }
        let chunk_idx = (global_row / (self.chunk_rows as u64)) as u32;
        let local_row = (global_row % (self.chunk_rows as u64)) as u32;
        let st = self.state.try_lock().ok()?;
        let slot_idx = st.find_slot(chunk_idx)?;
        let slot = st.slots[slot_idx].as_ref()?;
        slot.chunk.get_row(local_row).copied()
    }

    /// Blocks until all queued background fetch/prefetch work has completed (for tests).
    pub fn wait_idle(&self) {
        let (dl, dcv) = &*self.worker_done_cv;
        let mut guard = dl.lock().unwrap();
        loop {
            let pending_empty = self
                .state
                .lock()
                .map(|s| s.pending_active.is_empty() && s.pending_prefetch.is_none())
                .unwrap_or(true);
            let retry = self.ui_retry_requested.load(Ordering::SeqCst);
            let busy = self.worker_busy.load(Ordering::SeqCst);
            if pending_empty && !retry && !busy {
                break;
            }
            guard = dcv
                .wait_timeout(guard, std::time::Duration::from_millis(5))
                .unwrap()
                .0;
        }
    }

    pub fn telemetry(&self) -> CacheTelemetry {
        let (active_slot_chunk, prefetch_slot_chunk, resident_slots) =
            if let Ok(st) = self.state.try_lock() {
                let mut active = None;
                let mut prefetch = None;
                let mut resident = 0usize;
                for s in st.slots.iter().flatten() {
                    resident += 1;
                    if s.is_prefetch {
                        prefetch = Some(s.chunk.chunk_index);
                    } else {
                        active = Some(s.chunk.chunk_index);
                    }
                }
                (active, prefetch, resident)
            } else {
                (None, None, self.resident_slots.load(Ordering::Acquire))
            };

        CacheTelemetry {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            prefetch_hits: self.prefetch_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            lz4_blocks_decompressed: self.lz4_blocks_decompressed.load(Ordering::Relaxed),
            lz4_bytes_decompressed: self.lz4_bytes_decompressed.load(Ordering::Relaxed),
            active_slot_chunk,
            prefetch_slot_chunk,
            resident_slots,
        }
    }
}

impl Default for PacketChunkCache {
    fn default() -> Self {
        Self::new(TOTAL_ROWS, CHUNK_ROWS)
    }
}

impl Drop for PacketChunkCache {
    fn drop(&mut self) {
        {
            let mut guard = self.state.lock().unwrap();
            guard.shutdown = true;
        }
        self.unpark_worker();
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
    }
}
