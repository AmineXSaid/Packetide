//! Async non-blocking 16 MiB / 64 KiB PagedHexView backed strictly by a 4 KiB (4096-byte)
//! O(1) generation-tracked LRU page cache and dedicated background loader thread.
//!
//! Never synthesizes or decodes 4 KiB pages synchronously on the UI render path;
//! misses return `None` immediately and wake GPUI upon completion.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle, Thread};

pub const HEX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
pub const HEX_REASSEMBLED_BYTES: usize = 64 * 1024;
pub const HEX_PAGE_SIZE: usize = 4096;
pub const HEX_BYTES_PER_ROW: usize = 16;
pub const HEX_TOTAL_ROWS: usize = HEX_TOTAL_BYTES / HEX_BYTES_PER_ROW;
pub const HEX_TOTAL_PAGES: usize = HEX_TOTAL_BYTES / HEX_PAGE_SIZE;
pub const DEFAULT_HEX_CACHE_PAGES: usize = 32;
const NONE_IDX: u32 = u32::MAX;

pub type WakeCallback = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HexDataSource {
    Frame,
    Reassembled,
}

impl HexDataSource {
    #[inline]
    pub fn total_bytes(self) -> usize {
        match self {
            Self::Frame => HEX_TOTAL_BYTES,
            Self::Reassembled => HEX_REASSEMBLED_BYTES,
        }
    }

    #[inline]
    pub fn total_rows(self) -> usize {
        self.total_bytes() / HEX_BYTES_PER_ROW
    }

    #[inline]
    pub fn total_pages(self) -> usize {
        self.total_bytes() / HEX_PAGE_SIZE
    }

    #[inline]
    pub fn label(self) -> &'static str {
        match self {
            Self::Frame => "Frame (16 MiB)",
            Self::Reassembled => "Reassembled (64 KiB)",
        }
    }
}

const ETHER_IPV4_TCP_HEADER: [u8; 54] = [
    0x52, 0x54, 0x00, 0x12, 0x35, 0x02, 0x00, 0x1b, 0x21, 0xbb, 0x49, 0x12, 0x08, 0x00, 0x45, 0x00,
    0x05, 0x8c, 0x1a, 0x2b, 0x40, 0x00, 0x40, 0x06, 0x7c, 0xe1, 0x0a, 0x2a, 0x00, 0x12, 0xac, 0x43,
    0xb8, 0xd1, 0xd6, 0x88, 0x01, 0xbb, 0x91, 0x4a, 0x02, 0x7f, 0x33, 0xc0, 0x11, 0x8e, 0x80, 0x18,
    0x01, 0xfb, 0x4c, 0x21, 0x00, 0x00,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct HexPageKey {
    generation: u64,
    source: HexDataSource,
    page_idx: usize,
}

#[derive(Debug, Clone, Copy)]
struct HexLoadRequest {
    key: HexPageKey,
    frame_seed: u64,
}

struct HexLruNode {
    key: HexPageKey,
    data: Box<[u8; HEX_PAGE_SIZE]>,
    prev: u32,
    next: u32,
}

struct HexCacheState {
    capacity_pages: usize,
    generation: u64,
    frame_seed: u64,
    source: HexDataSource,
    page_map: HashMap<HexPageKey, u32>,
    slots: Vec<HexLruNode>,
    head: u32,
    tail: u32,
    in_flight: HashSet<HexPageKey>,
    pending: VecDeque<HexLoadRequest>,
    shutdown: bool,
}

impl HexCacheState {
    fn new(frame_seed: u64, capacity_pages: usize) -> Self {
        Self {
            capacity_pages,
            generation: 1,
            frame_seed,
            source: HexDataSource::Frame,
            page_map: HashMap::with_capacity(capacity_pages),
            slots: Vec::with_capacity(capacity_pages),
            head: NONE_IDX,
            tail: NONE_IDX,
            in_flight: HashSet::with_capacity(16),
            pending: VecDeque::with_capacity(32),
            shutdown: false,
        }
    }

    fn reset_generation(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.page_map.clear();
        self.slots.clear();
        self.head = NONE_IDX;
        self.tail = NONE_IDX;
        self.in_flight.clear();
        self.pending.clear();
    }

    fn detach(&mut self, idx: u32) {
        let (prev, next) = {
            let n = &self.slots[idx as usize];
            (n.prev, n.next)
        };
        if prev != NONE_IDX {
            self.slots[prev as usize].next = next;
        } else {
            self.head = next;
        }
        if next != NONE_IDX {
            self.slots[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }
        self.slots[idx as usize].prev = NONE_IDX;
        self.slots[idx as usize].next = NONE_IDX;
    }

    fn attach_front(&mut self, idx: u32) {
        self.slots[idx as usize].prev = NONE_IDX;
        self.slots[idx as usize].next = self.head;
        if self.head != NONE_IDX {
            self.slots[self.head as usize].prev = idx;
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    fn move_to_front(&mut self, idx: u32) {
        if self.head == idx {
            return;
        }
        self.detach(idx);
        self.attach_front(idx);
    }

    fn insert(&mut self, key: HexPageKey, data: Box<[u8; HEX_PAGE_SIZE]>) {
        if key.generation != self.generation {
            return;
        }
        self.in_flight.remove(&key);
        if let Some(&existing_idx) = self.page_map.get(&key) {
            self.slots[existing_idx as usize].data = data;
            self.move_to_front(existing_idx);
            return;
        }
        if self.slots.len() < self.capacity_pages {
            let idx = self.slots.len() as u32;
            self.slots.push(HexLruNode {
                key,
                data,
                prev: NONE_IDX,
                next: NONE_IDX,
            });
            self.page_map.insert(key, idx);
            self.attach_front(idx);
        } else {
            let evict_idx = self.tail;
            self.detach(evict_idx);
            let old_key = self.slots[evict_idx as usize].key;
            self.page_map.remove(&old_key);
            self.slots[evict_idx as usize] = HexLruNode {
                key,
                data,
                prev: NONE_IDX,
                next: NONE_IDX,
            };
            self.page_map.insert(key, evict_idx);
            self.attach_front(evict_idx);
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HexTelemetry {
    pub page_hits: u64,
    pub page_misses: u64,
    pub pages_loaded_total: u64,
    pub resident_pages: usize,
    pub total_bytes: usize,
    pub total_rows: usize,
    pub total_pages: usize,
}

pub struct PagedHexView {
    state: Arc<Mutex<HexCacheState>>,
    generation_atomic: Arc<AtomicU64>,
    wake_cb: Arc<Mutex<Option<WakeCallback>>>,
    ui_retry_requested: Arc<AtomicBool>,
    resident_pages: Arc<AtomicUsize>,
    worker_busy: Arc<AtomicBool>,
    worker_done_cv: Arc<(Mutex<u64>, Condvar)>,
    worker_thread: Arc<OnceLock<Thread>>,
    pub scroll_row: f64,
    pub highlight_range: Option<(usize, usize)>,
    frame_highlight_range: Option<(usize, usize)>,
    page_hits: AtomicU64,
    page_misses: AtomicU64,
    pages_loaded_total: Arc<AtomicU64>,
    cached_source: HexDataSource,
    cached_frame_seed: u64,
    worker_handle: Option<JoinHandle<()>>,
}

impl PagedHexView {
    pub fn new(frame_seed: u64) -> Self {
        Self::with_capacity(frame_seed, DEFAULT_HEX_CACHE_PAGES)
    }

    pub fn with_capacity(frame_seed: u64, capacity_pages: usize) -> Self {
        assert!(capacity_pages >= 2);
        let state = Arc::new(Mutex::new(HexCacheState::new(frame_seed, capacity_pages)));
        let generation_atomic = Arc::new(AtomicU64::new(1));
        let wake_cb: Arc<Mutex<Option<WakeCallback>>> = Arc::new(Mutex::new(None));
        let ui_retry_requested = Arc::new(AtomicBool::new(false));
        let resident_pages = Arc::new(AtomicUsize::new(0));
        let worker_busy = Arc::new(AtomicBool::new(false));
        let worker_done_cv = Arc::new((Mutex::new(0u64), Condvar::new()));
        let worker_thread = Arc::new(OnceLock::new());
        let pages_loaded_total = Arc::new(AtomicU64::new(0));

        let w_state = state.clone();
        let w_gen = generation_atomic.clone();
        let w_wake = wake_cb.clone();
        let w_retry = ui_retry_requested.clone();
        let w_resident = resident_pages.clone();
        let w_busy = worker_busy.clone();
        let w_done = worker_done_cv.clone();
        let w_thread = worker_thread.clone();
        let w_loaded = pages_loaded_total.clone();

        let worker_handle = thread::Builder::new()
            .name("hex-4k-page-loader".to_string())
            .spawn(move || {
                let _ = w_thread.set(thread::current());
                loop {
                    let batch: Vec<HexLoadRequest> = {
                        loop {
                            let mut guard = w_state.lock().unwrap();
                            if guard.shutdown {
                                w_busy.store(false, Ordering::SeqCst);
                                Self::notify_done(&w_done);
                                return;
                            }
                            if !guard.pending.is_empty() {
                                w_busy.store(true, Ordering::SeqCst);
                                break guard.pending.drain(..).collect();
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
                    for req in batch {
                        if req.key.generation != w_gen.load(Ordering::Acquire) {
                            let mut guard = w_state.lock().unwrap();
                            guard.in_flight.remove(&req.key);
                            continue;
                        }
                        // Page synthesis strictly OUTSIDE the lock.
                        let page = Self::synthesize_page(
                            req.frame_seed,
                            req.key.source,
                            req.key.page_idx,
                        );
                        let mut guard = w_state.lock().unwrap();
                        if guard.generation == req.key.generation {
                            guard.insert(req.key, page);
                            w_resident.store(guard.slots.len(), Ordering::Release);
                            w_loaded.fetch_add(1, Ordering::Relaxed);
                            woke_needed = true;
                        } else {
                            guard.in_flight.remove(&req.key);
                        }
                    }

                    let retry = w_retry.swap(false, Ordering::SeqCst);
                    if woke_needed || retry {
                        Self::fire_wake(&w_wake);
                    }

                    let has_more = {
                        let guard = w_state.lock().unwrap();
                        let more = !guard.pending.is_empty();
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
            .expect("spawn hex-4k-page-loader thread");

        let _ = worker_thread.set(worker_handle.thread().clone());

        Self {
            state,
            generation_atomic,
            wake_cb,
            ui_retry_requested,
            resident_pages,
            worker_busy,
            worker_done_cv,
            worker_thread,
            scroll_row: 0.0,
            highlight_range: Some((34, 32)),
            frame_highlight_range: Some((34, 32)),
            page_hits: AtomicU64::new(0),
            page_misses: AtomicU64::new(0),
            pages_loaded_total,
            cached_source: HexDataSource::Frame,
            cached_frame_seed: frame_seed,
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

    /// Holds the single hex cache mutex for the duration of `f` (for contention/retry tests).
    pub fn with_locked_state_for_test(&self, f: impl FnOnce()) {
        let _guard = self.state.lock().unwrap();
        f();
    }

    #[inline]
    pub fn data_source(&self) -> HexDataSource {
        self.cached_source
    }

    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.cached_source.total_bytes()
    }

    #[inline]
    pub fn total_rows(&self) -> usize {
        self.cached_source.total_rows()
    }

    #[inline]
    pub fn total_pages(&self) -> usize {
        self.cached_source.total_pages()
    }

    pub fn set_data_source(&mut self, source: HexDataSource) {
        if self.cached_source != source {
            self.cached_source = source;
            if let Ok(mut st) = self.state.lock() {
                st.source = source;
                st.reset_generation();
                self.generation_atomic.store(st.generation, Ordering::Release);
                self.resident_pages.store(0, Ordering::Release);
            }
            self.highlight_range =
                Self::clamp_range(self.frame_highlight_range, self.total_bytes());
            self.set_scroll_row(0.0);
        }
    }

    pub fn set_frame_seed(&mut self, frame_seed: u64) {
        if self.cached_frame_seed != frame_seed {
            self.cached_frame_seed = frame_seed;
            if let Ok(mut st) = self.state.lock() {
                st.frame_seed = frame_seed;
                st.reset_generation();
                self.generation_atomic.store(st.generation, Ordering::Release);
                self.resident_pages.store(0, Ordering::Release);
            }
        }
    }

    #[inline]
    fn clamp_range(range: Option<(usize, usize)>, total: usize) -> Option<(usize, usize)> {
        range.and_then(|(start, len)| {
            let clamped_start = start.min(total);
            let clamped_end = start.saturating_add(len).min(total);
            let clamped_len = clamped_end.saturating_sub(clamped_start);
            (clamped_len > 0).then_some((clamped_start, clamped_len))
        })
    }

    #[inline]
    pub fn frame_highlight_range(&self) -> Option<(usize, usize)> {
        self.frame_highlight_range
    }

    pub fn set_highlight(&mut self, range: Option<(usize, usize)>) {
        self.frame_highlight_range =
            Self::clamp_range(range, HexDataSource::Frame.total_bytes());
        self.highlight_range =
            Self::clamp_range(self.frame_highlight_range, self.total_bytes());
    }

    pub fn set_scroll_row(&mut self, row: f64) {
        let max_row = self.total_rows().saturating_sub(1) as f64;
        self.scroll_row = if row.is_finite() {
            row.clamp(0.0, max_row)
        } else {
            0.0
        };
    }

    pub fn scroll_to_byte_offset(&mut self, byte_offset: usize) {
        let clamped = byte_offset.min(self.total_bytes().saturating_sub(1));
        self.set_scroll_row((clamped / HEX_BYTES_PER_ROW) as f64);
    }

    #[inline]
    pub fn resident_page_count(&self) -> usize {
        self.resident_pages.load(Ordering::Acquire)
    }

    pub fn resident_page_indices(&self) -> Vec<usize> {
        let mut v: Vec<usize> = self
            .state
            .lock()
            .map(|s| s.slots.iter().map(|n| n.key.page_idx).collect())
            .unwrap_or_default();
        v.sort_unstable();
        v
    }

    #[inline]
    pub fn page_hits(&self) -> u64 {
        self.page_hits.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn page_misses(&self) -> u64 {
        self.page_misses.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn pages_loaded_total(&self) -> u64 {
        self.pages_loaded_total.load(Ordering::Relaxed)
    }

    pub fn telemetry(&self) -> HexTelemetry {
        HexTelemetry {
            page_hits: self.page_hits(),
            page_misses: self.page_misses(),
            pages_loaded_total: self.pages_loaded_total(),
            resident_pages: self.resident_page_count(),
            total_bytes: self.total_bytes(),
            total_rows: self.total_rows(),
            total_pages: self.total_pages(),
        }
    }

    fn synthesize_page(
        frame_seed: u64,
        source: HexDataSource,
        page_idx: usize,
    ) -> Box<[u8; HEX_PAGE_SIZE]> {
        let mut page = Box::new([0u8; HEX_PAGE_SIZE]);
        let base_off = page_idx * HEX_PAGE_SIZE;
        let source_salt = match source {
            HexDataSource::Frame => 0u64,
            HexDataSource::Reassembled => 0xA5A5_5A5A_1234_5678,
        };
        let mut state = frame_seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add((page_idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9))
            ^ source_salt;

        for (i, byte) in page.iter_mut().enumerate() {
            let abs_off = base_off + i;
            if source == HexDataSource::Frame && abs_off < ETHER_IPV4_TCP_HEADER.len() {
                *byte = ETHER_IPV4_TCP_HEADER[abs_off];
            } else if source == HexDataSource::Reassembled && (abs_off & 0x7F) < 64 {
                const REASSEMBLED_TEMPLATE: &[u8] =
                    b"HTTP/2 200 OK\r\ncontent-type: application/grpc+proto\r\nx-stream: reassembled\r\n\r\n";
                *byte = REASSEMBLED_TEMPLATE
                    [(abs_off + (frame_seed as usize)) % REASSEMBLED_TEMPLATE.len()];
            } else if (abs_off & 0x3F) < 24 {
                const ASCII_TEMPLATE: &[u8] =
                    b"GET /api/v2/stream?pkt=1 HTTP/2.0 Host: edge.packetide.net ";
                *byte = ASCII_TEMPLATE[(abs_off + (frame_seed as usize)) % ASCII_TEMPLATE.len()];
            } else {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = (state >> 24) as u8;
            }
        }
        page
    }

    /// Strictly non-blocking read of 16 bytes for `row_idx` through the O(1) 4 KiB LRU cache.
    /// Never synthesizes pages on the caller thread; misses enqueue async load and return `None`.
    pub fn read_row_nonblocking(&self, row_idx: usize) -> Option<[u8; HEX_BYTES_PER_ROW]> {
        let total_rows = self.total_rows();
        if total_rows == 0 {
            return None;
        }
        let clamped_row = row_idx.min(total_rows - 1);
        let byte_off = clamped_row * HEX_BYTES_PER_ROW;
        let page_idx = byte_off / HEX_PAGE_SIZE;
        let in_page = byte_off % HEX_PAGE_SIZE;

        let Ok(mut st) = self.state.try_lock() else {
            self.ui_retry_requested.store(true, Ordering::Release);
            self.unpark_worker();
            self.page_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        let key = HexPageKey {
            generation: st.generation,
            source: st.source,
            page_idx,
        };

        if let Some(&slot_idx) = st.page_map.get(&key) {
            st.move_to_front(slot_idx);
            self.page_hits.fetch_add(1, Ordering::Relaxed);
            let mut out = [0u8; HEX_BYTES_PER_ROW];
            out.copy_from_slice(&st.slots[slot_idx as usize].data[in_page..in_page + HEX_BYTES_PER_ROW]);
            return Some(out);
        }

        self.page_misses.fetch_add(1, Ordering::Relaxed);
        let mut should_unpark = false;
        if !st.in_flight.contains(&key) {
            st.in_flight.insert(key);
            let frame_seed = st.frame_seed;
            st.pending.push_back(HexLoadRequest { key, frame_seed });
            should_unpark = true;
        }
        drop(st);
        if should_unpark {
            self.unpark_worker();
        }
        None
    }

    /// Blocks until all queued async 4 KiB page loads have completed (for tests).
    pub fn wait_idle(&self) {
        let (dl, dcv) = &*self.worker_done_cv;
        let mut guard = dl.lock().unwrap();
        loop {
            let pending_empty = self
                .state
                .lock()
                .map(|s| s.pending.is_empty())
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

    pub fn format_row(
        row_idx: usize,
        bytes: &[u8; HEX_BYTES_PER_ROW],
        offset_out: &mut String,
        hex_out: &mut String,
        ascii_out: &mut String,
    ) {
        use std::fmt::Write;
        const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

        offset_out.clear();
        let _ = write!(offset_out, "{:08x}", row_idx * HEX_BYTES_PER_ROW);

        hex_out.clear();
        for (i, &b) in bytes.iter().enumerate() {
            if i == 8 {
                hex_out.push(' ');
            }
            if i > 0 {
                hex_out.push(' ');
            }
            hex_out.push(HEX_DIGITS[(b >> 4) as usize] as char);
            hex_out.push(HEX_DIGITS[(b & 0x0F) as usize] as char);
        }

        ascii_out.clear();
        for &b in bytes {
            if (0x20..=0x7E).contains(&b) {
                ascii_out.push(b as char);
            } else {
                ascii_out.push('.');
            }
        }
    }
}

impl Drop for PagedHexView {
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
