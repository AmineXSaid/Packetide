//! Modernized Wireshark-faithful 3-pane GPUI 0.3.0 UI & O(1) custom `Element`s.
//!
//! Renders:
//! - Header/Menu strip + Main Toolbar + Display Filter Bar
//! - Resizable 3-pane vertical stack:
//!   1. `PacketTableElement` (60M virtualized rows via `map_scroll_y_dpi` & 4-slot protected LZ4 cache)
//!   2. `LazyProtocolTreeElement` (lazy depth-0 100k-node tree with `O(depth * log K)` indexing)
//!   3. `PagedHexViewElement` (16 MiB Frame / 64 KiB Reassembled async 4 KiB O(1) LRU hex+ASCII view)
//! - Bottom Status Bar with live row/chunk/LZ4/frame timing telemetry + clickable Profile/Dissection pill.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::time::Instant;

use gpui::{
    App, AsyncApp, Bounds, ContentMask, Context, Element, ElementId, FocusHandle, Font,
    FontFallbacks, GlobalElementId, Hsla, InspectorElementId, InteractiveElement, IntoElement, KeyDownEvent,
    LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, ParentElement, Pixels, Render,
    ScrollDelta, ScrollEvent, SharedString, Styled, TextAlign, WeakEntity, Window, div, fill,
    point, px, relative, rgb, size,
};

use crate::addressing::{
    CHUNK_ROWS, DEFAULT_ROW_HEIGHT_PX, TOTAL_ROWS, effective_row_height_px_f64, map_scroll_y_dpi,
    max_scroll_y_dpi, row_to_scroll_y_dpi, sanitize_scale_factor,
};
use crate::bench_stats::{FrameStats, Gate2bStatus, evaluate_gate2};
use crate::hex_view::{HEX_BYTES_PER_ROW, HexDataSource, PagedHexView};
use crate::packet_store::{DecodedChunk, PacketChunkCache, ProtocolKind};
use crate::protocol_tree::{LazyProtocolTree, TREE_TOTAL_NODES};
use crate::theme::{self, Theme};
use crate::text_cache::{
    AsciiMonoAtlas, DEFAULT_SHAPED_CACHE_CAPACITY, MAX_CELL_DISPLAY_BYTES, ShapedLineCache,
    TextStyleId, truncate_utf8_boundary,
};

const TABLE_HEADER_HEIGHT_PX: f32 = 24.0;
const TREE_ROW_HEIGHT_PX: f32 = 20.0;
const HEX_ROW_HEIGHT_PX: f32 = 20.0;
const DIVIDER_HEIGHT_PX: f32 = 6.0;
const SIDE_SCROLLBAR_WIDTH_PX: f32 = 10.0;
pub const BENCH_WARMUP_FRAMES: usize = 5;
pub const BENCH_MEASURED_FRAMES: usize = 300;

/// Returns `true` when `local_x` falls inside the protocol tree content area
/// (excluding the right-hand 10 px scrollbar track).
#[inline]
pub fn tree_row_hit_x_in_content(local_x: f32, bounds_width: f32) -> bool {
    let content_w = (bounds_width - SIDE_SCROLLBAR_WIDTH_PX).max(0.0);
    local_x >= 0.0 && local_x < content_w
}

/// Maps `[first_col, last_col)` byte columns within a 16-byte hex row to
/// `((hex_start_idx, hex_end_idx), (asc_start_idx, asc_end_idx))` UTF-8 character/byte indices
/// in the strings formatted by `PagedHexView::format_row`.
#[inline]
pub fn hex_row_highlight_char_spans(
    first_col: usize,
    last_col: usize,
) -> Option<((usize, usize), (usize, usize))> {
    if first_col >= last_col || first_col >= HEX_BYTES_PER_ROW {
        return None;
    }
    let last = last_col.min(HEX_BYTES_PER_ROW);
    let hex_start = first_col * 3 + usize::from(first_col >= 8);
    let last_byte = last - 1;
    let hex_end = last_byte * 3 + usize::from(last_byte >= 8) + 2;
    Some(((hex_start, hex_end), (first_col, last)))
}

struct WakerSignal {
    notified: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl WakerSignal {
    fn new() -> Self {
        Self {
            notified: AtomicBool::new(false),
            waker: Mutex::new(None),
        }
    }

    fn wake(&self) {
        self.notified.store(true, Ordering::Release);
        if let Ok(mut guard) = self.waker.lock()
            && let Some(waker) = guard.take()
        {
            waker.wake();
        }
    }

    async fn wait(&self) {
        std::future::poll_fn(|cx| {
            if self.notified.swap(false, Ordering::AcqRel) {
                std::task::Poll::Ready(())
            } else {
                if let Ok(mut guard) = self.waker.lock() {
                    *guard = Some(cx.waker().clone());
                }
                if self.notified.swap(false, Ordering::AcqRel) {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            }
        })
        .await;
    }
}

pub struct BenchRecorder {
    pub enabled: bool,
    pub require_hw_vsync: bool,
    pub requested_width: f32,
    pub requested_height: f32,
    pub actual_width: f32,
    pub actual_height: f32,
    pub warmup_done: usize,
    pub frame_idx: usize,
    pub measure_this_render: bool,
    pub prev_frame_instant: Option<Instant>,
    pub cpu_render_start: Option<Instant>,
    pub full_frame_ns: Vec<u64>,
    pub cpu_prep_ns: Vec<u64>,
    pub last_frame_ms: f64,
    pub last_cpu_ms: f64,
    pub exit_code: Arc<AtomicI32>,
    pub finished: bool,
}

impl BenchRecorder {
    fn new(
        enabled: bool,
        require_hw_vsync: bool,
        requested_width: f32,
        requested_height: f32,
        exit_code: Arc<AtomicI32>,
    ) -> Self {
        Self {
            enabled,
            require_hw_vsync,
            requested_width,
            requested_height,
            actual_width: requested_width,
            actual_height: requested_height,
            warmup_done: 0,
            frame_idx: 0,
            measure_this_render: false,
            prev_frame_instant: None,
            cpu_render_start: None,
            full_frame_ns: Vec::with_capacity(BENCH_MEASURED_FRAMES),
            cpu_prep_ns: Vec::with_capacity(BENCH_MEASURED_FRAMES),
            last_frame_ms: 0.0,
            last_cpu_ms: 0.0,
            exit_code,
            finished: false,
        }
    }
}

pub struct SharedUiState {
    pub scroll_y_px: f64,
    pub scroll_dir: i8,
    pub scale_factor: f32,
    pub selected_row: u64,
    pub marked_rows: HashSet<u64>,
    pub colorize_enabled: bool,
    pub auto_scroll: bool,
    pub capturing: bool,
    pub bounded_ram_mode: bool,
    pub filter_text: SharedString,
    pub packet_cache: Arc<PacketChunkCache>,
    pub protocol_tree: LazyProtocolTree,
    pub hex_view: PagedHexView,
    pub ascii_atlas: AsciiMonoAtlas,
    pub text_cache: ShapedLineCache,
    pub mono_font: Font,
    pub ui_font: Font,
    /// Active Tide theme. Dark by default; `PACKETIDE_THEME=light` selects light.
    pub theme: Theme,
    pub pane1_ratio: f32,
    pub pane2_ratio: f32,
    pub dragging_divider: Option<u8>,
    pub dragging_table_scrollbar: bool,
    pub pane_stack_bounds: Option<Bounds<Pixels>>,
    pub table_bounds: Option<Bounds<Pixels>>,
    pub tree_bounds: Option<Bounds<Pixels>>,
    pub hex_bounds: Option<Bounds<Pixels>>,
    pub last_active_chunk: u32,
    pub bench: BenchRecorder,
    // Reusable formatting scratch buffers (avoid per-row heap allocs on paint)
    scratch_a: String,
    scratch_b: String,
    scratch_c: String,
    scratch_src: String,
    scratch_dst: String,
    scratch_no: String,
    scratch_len: String,
    scratch_offset: String,
    scratch_chunks: Vec<Option<Arc<DecodedChunk>>>,
}

impl SharedUiState {
    pub fn new(
        bench_mode: bool,
        require_hw_vsync: bool,
        requested_width: f32,
        requested_height: f32,
        exit_code: Arc<AtomicI32>,
    ) -> Self {
        // Tide type: JetBrains Mono for data, Inter for UI, with platform fallbacks.
        let with_fallbacks = |family: &'static str, fallbacks: &[&str]| {
            let mut f = gpui::font(family);
            f.fallbacks = Some(FontFallbacks::from_fonts(
                fallbacks.iter().map(|s| s.to_string()).collect(),
            ));
            f
        };
        let mono_font = with_fallbacks(theme::font::DATA, theme::font::DATA_FALLBACKS);
        let ui_font = with_fallbacks(theme::font::UI, theme::font::UI_FALLBACKS);
        let theme = match std::env::var("PACKETIDE_THEME").as_deref() {
            Ok("light") => theme::LIGHT,
            _ => theme::DARK,
        };

        Self {
            scroll_y_px: 0.0,
            scroll_dir: 1,
            scale_factor: 1.0,
            selected_row: 0,
            marked_rows: HashSet::new(),
            colorize_enabled: true,
            auto_scroll: false,
            capturing: true,
            bounded_ram_mode: false,
            filter_text: "tcp.port == 443 || tls || http2".into(),
            packet_cache: Arc::new(PacketChunkCache::new(TOTAL_ROWS, CHUNK_ROWS)),
            protocol_tree: LazyProtocolTree::new(1),
            hex_view: PagedHexView::new(1),
            ascii_atlas: AsciiMonoAtlas::new(),
            text_cache: ShapedLineCache::new(DEFAULT_SHAPED_CACHE_CAPACITY),
            mono_font,
            ui_font,
            theme,
            pane1_ratio: 0.45,
            pane2_ratio: 0.29,
            dragging_divider: None,
            dragging_table_scrollbar: false,
            pane_stack_bounds: None,
            table_bounds: None,
            tree_bounds: None,
            hex_bounds: None,
            last_active_chunk: 0,
            bench: BenchRecorder::new(
                bench_mode,
                require_hw_vsync,
                requested_width,
                requested_height,
                exit_code,
            ),
            scratch_a: String::with_capacity(256),
            scratch_b: String::with_capacity(256),
            scratch_c: String::with_capacity(256),
            scratch_src: String::with_capacity(48),
            scratch_dst: String::with_capacity(48),
            scratch_no: String::with_capacity(48),
            scratch_len: String::with_capacity(16),
            scratch_offset: String::with_capacity(16),
            scratch_chunks: Vec::with_capacity(4),
        }
    }

    fn table_body_height(&self) -> f64 {
        self.table_bounds
            .map(|b| f64::from(b.size.height) - f64::from(TABLE_HEADER_HEIGHT_PX))
            .unwrap_or(360.0)
            .max(DEFAULT_ROW_HEIGHT_PX)
    }

    pub fn jump_to_row(&mut self, row: u64) {
        let clamped_row = row.min(TOTAL_ROWS - 1);
        let prev_row = self.selected_row;
        self.scroll_dir = if clamped_row < prev_row { -1 } else { 1 };
        self.selected_row = clamped_row;
        let vh = self.table_body_height();
        let max_y = max_scroll_y_dpi(TOTAL_ROWS, vh, DEFAULT_ROW_HEIGHT_PX, self.scale_factor);
        self.scroll_y_px =
            row_to_scroll_y_dpi(clamped_row, DEFAULT_ROW_HEIGHT_PX, self.scale_factor).min(max_y);
        self.protocol_tree.set_selected_frame(clamped_row + 1);
        if let Some(pkt) = self.packet_cache.peek_cached_row(clamped_row) {
            self.protocol_tree.set_selected_pkt_snapshot(Some(pkt));
        }
        self.hex_view.set_frame_seed(clamped_row + 1);
        self.hex_view
            .set_highlight(self.protocol_tree.selected_byte_range());
    }

    pub fn select_row(&mut self, row: u64) {
        let clamped = row.min(TOTAL_ROWS - 1);
        self.selected_row = clamped;
        self.protocol_tree.set_selected_frame(clamped + 1);
        if let Some(pkt) = self.packet_cache.peek_cached_row(clamped) {
            self.protocol_tree.set_selected_pkt_snapshot(Some(pkt));
        }
        self.hex_view.set_frame_seed(clamped + 1);
        self.hex_view
            .set_highlight(self.protocol_tree.selected_byte_range());
    }

    pub fn clear_drag_state(&mut self) -> bool {
        let was_dragging = self.dragging_divider.is_some() || self.dragging_table_scrollbar;
        self.dragging_divider = None;
        self.dragging_table_scrollbar = false;
        was_dragging
    }

    fn ensure_selected_visible(&mut self) {
        let vh = self.table_body_height();
        let eff_row_h = effective_row_height_px_f64(DEFAULT_ROW_HEIGHT_PX, self.scale_factor);
        let vis_rows = (vh / eff_row_h).floor().max(1.0) as u64;
        let addr = map_scroll_y_dpi(
            self.scroll_y_px,
            DEFAULT_ROW_HEIGHT_PX,
            self.scale_factor,
            TOTAL_ROWS,
            CHUNK_ROWS,
        );
        let max_y = max_scroll_y_dpi(TOTAL_ROWS, vh, DEFAULT_ROW_HEIGHT_PX, self.scale_factor);
        if self.selected_row < addr.global_first_row {
            self.scroll_y_px =
                row_to_scroll_y_dpi(self.selected_row, DEFAULT_ROW_HEIGHT_PX, self.scale_factor)
                    .min(max_y);
        } else if self.selected_row >= addr.global_first_row + vis_rows {
            let new_first = self.selected_row.saturating_sub(vis_rows.saturating_sub(1));
            self.scroll_y_px =
                row_to_scroll_y_dpi(new_first, DEFAULT_ROW_HEIGHT_PX, self.scale_factor).min(max_y);
        }
    }

    fn scroll_table_by_px(&mut self, delta_y: f64) {
        if delta_y < 0.0 {
            self.scroll_dir = -1;
        } else if delta_y > 0.0 {
            self.scroll_dir = 1;
        }
        let vh = self.table_body_height();
        let max_y = max_scroll_y_dpi(TOTAL_ROWS, vh, DEFAULT_ROW_HEIGHT_PX, self.scale_factor);
        self.scroll_y_px = (self.scroll_y_px + delta_y).clamp(0.0, max_y);
    }
}

pub struct PacketideApp {
    state: Rc<RefCell<SharedUiState>>,
    focus_handle: FocusHandle,
    _wake_signal: Arc<WakerSignal>,
}

impl PacketideApp {
    pub fn new(
        bench_mode: bool,
        require_hw_vsync: bool,
        requested_width: f32,
        requested_height: f32,
        exit_code: Arc<AtomicI32>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let state = Rc::new(RefCell::new(SharedUiState::new(
            bench_mode,
            require_hw_vsync,
            requested_width,
            requested_height,
            exit_code,
        )));
        let wake_signal = Arc::new(WakerSignal::new());
        let focus_handle = cx.focus_handle();
        window.focus(&focus_handle, cx);

        {
            let sig_pkt = wake_signal.clone();
            let sig_hex = wake_signal.clone();
            let s = state.borrow();
            s.packet_cache
                .set_wake_callback(Arc::new(move || sig_pkt.wake()));
            s.hex_view
                .set_wake_callback(Arc::new(move || sig_hex.wake()));
        }

        // Foreground async task that wakes GPUI via AsyncApp whenever the background
        // LZ4 decompression worker or async 4 KiB hex loader completes.
        let sig_task = wake_signal.clone();
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                sig_task.wait().await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    break;
                }
            }
        })
        .detach();

        if bench_mode {
            let weak = cx.entity().downgrade();
            let st = state.clone();
            Self::schedule_next_bench_frame(weak, st, window);
        }

        Self {
            state,
            focus_handle,
            _wake_signal: wake_signal,
        }
    }

    fn schedule_next_bench_frame(
        weak: WeakEntity<Self>,
        state: Rc<RefCell<SharedUiState>>,
        window: &Window,
    ) {
        window.on_next_frame(move |window, cx| {
            let now = Instant::now();
            let mut should_continue = false;
            let mut finished_report = false;

            {
                let mut s = state.borrow_mut();
                if s.bench.finished {
                    return;
                }

                let wb = window.bounds();
                s.bench.actual_width = f32::from(wb.size.width);
                s.bench.actual_height = f32::from(wb.size.height);

                if s.bench.warmup_done < BENCH_WARMUP_FRAMES {
                    s.bench.warmup_done += 1;
                    s.bench.measure_this_render = false;
                    should_continue = true;
                } else {
                    let k = s.bench.frame_idx;
                    if k > 0
                        && let Some(prev) = s.bench.prev_frame_instant
                    {
                        let delta_ns = now.duration_since(prev).as_nanos() as u64;
                        s.bench.full_frame_ns.push(delta_ns);
                        s.bench.last_frame_ms = (delta_ns as f64) / 1_000_000.0;
                    }

                    if k >= BENCH_MEASURED_FRAMES {
                        s.bench.finished = true;
                        finished_report = true;
                    } else {
                        s.bench.prev_frame_instant = Some(now);
                        let next_frame = k + 1;
                        s.bench.frame_idx = next_frame;
                        s.bench.measure_this_render = true;
                        Self::apply_bench_workload(&mut s, next_frame);
                        should_continue = true;
                    }
                }
            }

            if finished_report {
                Self::emit_bench_report(&state.borrow());
                cx.quit();
                return;
            }

            if should_continue {
                let _ = weak.update(cx, |_, cx| cx.notify());
                Self::schedule_next_bench_frame(weak, state, window);
            }
        });
    }

    fn apply_bench_workload(s: &mut SharedUiState, frame: usize) {
        match frame {
            // Phase 1: Smooth scroll (1..=40), rapid multi-chunk forward scrub (41..=70),
            // and rapid multi-chunk reverse scrub (71..=100).
            1..=100 => {
                let delta_px = if frame <= 40 {
                    33.0
                } else if frame <= 70 {
                    6600.0
                } else {
                    -6600.0
                };
                s.scroll_table_by_px(delta_px);
                s.selected_row = map_scroll_y_dpi(
                    s.scroll_y_px,
                    DEFAULT_ROW_HEIGHT_PX,
                    s.scale_factor,
                    TOTAL_ROWS,
                    CHUNK_ROWS,
                )
                .global_first_row;
            }
            // Phase 2: Random/warp seeks across 60,000,000 rows: 15M, 30M, 59,999,975, and 0.
            101..=160 => {
                match frame {
                    101 => s.jump_to_row(15_000_000),
                    116 => s.jump_to_row(30_000_000),
                    131 => s.jump_to_row(59_999_975),
                    146 => s.jump_to_row(0),
                    _ => {
                        let dir = if (132..=145).contains(&frame) {
                            -22.0
                        } else {
                            44.0
                        };
                        s.scroll_table_by_px(dir);
                    }
                }
                s.selected_row = map_scroll_y_dpi(
                    s.scroll_y_px,
                    DEFAULT_ROW_HEIGHT_PX,
                    s.scale_factor,
                    TOTAL_ROWS,
                    CHUNK_ROWS,
                )
                .global_first_row;
            }
            // Phase 3: 100,000-node LazyProtocolTree expand/collapse & O(depth * log K) scroll.
            161..=230 => {
                match frame {
                    161 => {
                        s.protocol_tree.expand_stress_100k();
                        s.protocol_tree.set_scroll_row(0.0);
                    }
                    162..=210 => {
                        let cur = s.protocol_tree.scroll_row();
                        s.protocol_tree.set_scroll_row(cur + 1950.0);
                        let vis_idx = (s.protocol_tree.scroll_row() as usize)
                            .min(s.protocol_tree.visible_row_count().saturating_sub(1));
                        if let Some(row) = s.protocol_tree.node_at_visible_row(vis_idx) {
                            s.protocol_tree.select_node(row.node_id);
                            s.hex_view
                                .set_highlight(Some((row.byte_offset as usize, row.byte_len as usize)));
                        }
                    }
                    211 => {
                        s.protocol_tree.collapse_app_dissector();
                        s.protocol_tree.set_scroll_row(0.0);
                    }
                    _ => {
                        let toggle_id = (frame as u32) % 4;
                        s.protocol_tree.toggle_expand(toggle_id);
                    }
                }
            }
            // Phase 4: Async 16 MiB PagedHexView scroll + Reassembled tab switch + table scroll.
            _ => {
                match frame {
                    231 => {
                        s.hex_view.set_data_source(HexDataSource::Frame);
                        s.hex_view.scroll_to_byte_offset(0);
                    }
                    245 => s.hex_view.scroll_to_byte_offset(4 * 1024 * 1024),
                    260 => s.hex_view.scroll_to_byte_offset(8 * 1024 * 1024),
                    275 => s.hex_view.scroll_to_byte_offset(12 * 1024 * 1024),
                    285 => {
                        s.hex_view.set_data_source(HexDataSource::Reassembled);
                        s.hex_view.scroll_to_byte_offset(32 * 1024);
                    }
                    292 => {
                        s.hex_view.set_data_source(HexDataSource::Frame);
                        s.hex_view
                            .scroll_to_byte_offset(crate::hex_view::HEX_TOTAL_BYTES - 512);
                    }
                    _ => {
                        let cur = s.hex_view.scroll_row;
                        s.hex_view.set_scroll_row(cur + 3.0);
                    }
                }
                s.scroll_table_by_px(22.0);
            }
        }
    }

    fn emit_bench_report(s: &SharedUiState) {
        let full_stats = FrameStats::from_nanos(&s.bench.full_frame_ns);
        let cpu_stats = FrameStats::from_nanos(&s.bench.cpu_prep_ns);
        let lz4 = s.packet_cache.telemetry();
        let text = s.text_cache.stats();
        let atlas = s.ascii_atlas.stats();
        let hex = s.hex_view.telemetry();

        println!("==================================================================");
        println!(
            "Packetide M0 GPUI 0.3.0 3-Pane Benchmark (--bench, {} warmup + {} measured frames)",
            BENCH_WARMUP_FRAMES, BENCH_MEASURED_FRAMES
        );
        println!(
            "Window: {:.0}x{:.0} (actual: {:.0}x{:.0})",
            s.bench.requested_width,
            s.bench.requested_height,
            s.bench.actual_width,
            s.bench.actual_height
        );
        println!("==================================================================");
        println!(
            "Dataset: {} rows ({} chunks x {} rows) | Tree: {}/{} nodes | Hex: {} MiB ({} x 4KiB pages)",
            TOTAL_ROWS,
            s.packet_cache.total_chunks(),
            CHUNK_ROWS,
            s.protocol_tree.allocated_nodes(),
            s.protocol_tree.total_nodes(),
            hex.total_bytes / (1024 * 1024),
            hex.total_pages
        );

        if let Some(full) = full_stats {
            println!("Full GPUI Frame Wall Interval (on_next_frame delta, frames 1..=300):");
            println!("  {full}");
            println!(
                "  min={:.3} ms | median={:.3} ms | p95={:.3} ms | p99={:.3} ms | max={:.3} ms",
                full.min_ms, full.median_ms, full.p95_ms, full.p99_ms, full.max_ms
            );
        } else {
            println!("Full GPUI Frame Wall Interval: NO SAMPLES COLLECTED");
        }

        if let Some(cpu) = cpu_stats {
            println!("CPU Layout + Prepaint + Paint Render-Prep Duration (frames 1..=300):");
            println!("  {cpu}");
            println!(
                "  min={:.3} ms | median={:.3} ms | p95={:.3} ms | p99={:.3} ms | max={:.3} ms",
                cpu.min_ms, cpu.median_ms, cpu.p95_ms, cpu.p99_ms, cpu.max_ms
            );
        } else {
            println!("CPU Layout + Prepaint + Paint Render-Prep Duration: NO SAMPLES COLLECTED");
        }

        println!(
            "LZ4 4-Slot Cache: hits={} prefetch_hits={} misses={} blocks_decompressed={} bytes_decompressed={} resident_slots={} active_slot={:?} prefetch_slot={:?}",
            lz4.cache_hits,
            lz4.prefetch_hits,
            lz4.cache_misses,
            lz4.lz4_blocks_decompressed,
            lz4.lz4_bytes_decompressed,
            lz4.resident_slots,
            lz4.active_slot_chunk,
            lz4.prefetch_slot_chunk
        );
        println!(
            "AsciiMonoAtlas Fast Path: fast_path_calls={} ascii_glyph_paints={} atlas_rebuilds={} advance_px={:.2}",
            atlas.fast_path_calls,
            atlas.ascii_glyph_paints,
            atlas.atlas_rebuilds,
            atlas.advance_px
        );
        println!(
            "ShapedLine LRU Cache (non-ASCII/headers): hits={} misses={} entries={}/{}",
            text.hits, text.misses, text.len, text.capacity
        );
        println!(
            "PagedHexView 4KiB Async Cache: hits={} misses={} pages_loaded_total={} resident_pages={}",
            hex.page_hits, hex.page_misses, hex.pages_loaded_total, hex.resident_pages
        );

        match (cpu_stats, full_stats) {
            (Some(cpu), Some(full)) => {
                let eval = evaluate_gate2(
                    &cpu,
                    &full,
                    s.bench.require_hw_vsync,
                    cfg!(target_os = "windows"),
                );

                if eval.gate_2a_pass {
                    println!(
                        "GATE 2A (GPUI CPU render + layout + prepaint + paint < 8.33 ms median & p95): PASS"
                    );
                } else {
                    println!(
                        "GATE 2A (GPUI CPU render + layout + prepaint + paint < 8.33 ms median & p95): FAIL (median={:.3} ms, p95={:.3} ms)",
                        cpu.median_ms, cpu.p95_ms
                    );
                }

                match eval.gate_2b_status {
                    Gate2bStatus::Pass => {
                        println!("GATE 2B (Hardware Swapchain on_next_frame < 8.33 ms): PASS");
                    }
                    Gate2bStatus::Fail => {
                        println!(
                            "GATE 2B (Hardware Swapchain on_next_frame < 8.33 ms): FAIL (median={:.3} ms, p95={:.3} ms)",
                            full.median_ms, full.p95_ms
                        );
                    }
                    Gate2bStatus::DeferredToNativeWindowsGpu => {
                        println!(
                            "GATE 2B (Hardware Swapchain on_next_frame < 8.33 ms): DEFERRED_TO_NATIVE_WINDOWS_GPU (headless X11/Xvfb software rasterizer measured median={:.3} ms, p95={:.3} ms; pass --require-hw-vsync on 120Hz GPU host to enforce)",
                            full.median_ms, full.p95_ms
                        );
                    }
                }

                s.bench
                    .exit_code
                    .store(i32::from(!eval.overall_pass), Ordering::Release);
            }
            _ => {
                println!(
                    "GATE 2A (GPUI CPU render + layout + prepaint + paint < 8.33 ms median & p95): FAIL (missing samples)"
                );
                println!(
                    "GATE 2B (Hardware Swapchain on_next_frame < 8.33 ms): FAIL (missing samples)"
                );
                s.bench.exit_code.store(1, Ordering::Release);
            }
        }
        println!("==================================================================");
    }

    fn render_toolbar_btn(
        &self,
        id: &'static str,
        label: &'static str,
        active: bool,
        on_click: impl Fn(&mut SharedUiState) + 'static,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let state = self.state.clone();
        // Tide amber budget: only the primary action (Apply) is an amber fill.
        // Active toggles use the unfocused-selection fill and a stronger border instead.
        let t = self.state.borrow().theme.c;
        let (bg, border, fg) = if id == "btn-filter-apply" {
            (t.accent, t.accent, t.on_accent)
        } else if active {
            (t.bg_selected_unfocused, t.text_secondary, t.text_primary)
        } else {
            (t.bg_raised, t.border_strong, t.text_primary)
        };
        div()
            .id(id)
            .px_2()
            .py(px(3.0))
            .rounded(px(theme::radius::MD))
            .bg(rgb(bg))
            .border_1()
            .border_color(rgb(border))
            .text_xs()
            .text_color(rgb(fg))
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |_, _, _, cx| {
                    on_click(&mut state.borrow_mut());
                    cx.notify();
                }),
            )
            .child(label)
    }

    fn handle_key_down(s: &mut SharedUiState, ev: &KeyDownEvent) -> bool {
        let key = ev.keystroke.key.as_str();
        let ctrl = ev.keystroke.modifiers.control;
        let vh = s.table_body_height();
        let eff_row_h = effective_row_height_px_f64(DEFAULT_ROW_HEIGHT_PX, s.scale_factor);
        let page_rows = (vh / eff_row_h).floor().max(1.0) as u64;

        if ctrl {
            match key {
                "g" => {
                    let target = if s.selected_row < 15_000_000 {
                        15_000_000
                    } else if s.selected_row < 30_000_000 {
                        30_000_000
                    } else if s.selected_row < TOTAL_ROWS - 1 {
                        TOTAL_ROWS - 1
                    } else {
                        0
                    };
                    s.jump_to_row(target);
                    return true;
                }
                "e" => {
                    s.capturing = !s.capturing;
                    return true;
                }
                "m" => {
                    let row = s.selected_row;
                    if !s.marked_rows.remove(&row) {
                        s.marked_rows.insert(row);
                    }
                    return true;
                }
                _ => return false,
            }
        }

        match key {
            "up" => {
                let next = s.selected_row.saturating_sub(1);
                s.select_row(next);
                s.ensure_selected_visible();
                true
            }
            "down" => {
                let next = (s.selected_row + 1).min(TOTAL_ROWS - 1);
                s.select_row(next);
                s.ensure_selected_visible();
                true
            }
            "right" => {
                if let Some(node_id) = s.protocol_tree.selected_node()
                    && let Some(node) = s.protocol_tree.node(node_id)
                    && node.has_children
                    && !node.expanded
                {
                    s.protocol_tree.toggle_expand(node_id);
                    return true;
                }
                false
            }
            "left" => {
                if let Some(node_id) = s.protocol_tree.selected_node()
                    && let Some(node) = s.protocol_tree.node(node_id)
                    && node.has_children
                    && node.expanded
                {
                    s.protocol_tree.toggle_expand(node_id);
                    return true;
                }
                false
            }
            "enter" => {
                if let Some(node_id) = s.protocol_tree.selected_node()
                    && let Some(node) = s.protocol_tree.node(node_id)
                    && node.has_children
                {
                    s.protocol_tree.toggle_expand(node_id);
                    return true;
                }
                false
            }
            "pageup" => {
                let next = s.selected_row.saturating_sub(page_rows);
                s.scroll_table_by_px(-((page_rows as f64) * eff_row_h));
                s.select_row(next);
                true
            }
            "pagedown" => {
                let next = (s.selected_row + page_rows).min(TOTAL_ROWS - 1);
                s.scroll_table_by_px((page_rows as f64) * eff_row_h);
                s.select_row(next);
                true
            }
            "home" => {
                s.jump_to_row(0);
                true
            }
            "end" => {
                s.jump_to_row(TOTAL_ROWS - 1);
                true
            }
            _ => false,
        }
    }
}

impl Render for PacketideApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let render_start = Instant::now();
        let current_sf = window.scale_factor();
        let t = self.state.borrow().theme.c;
        let (
            selected_row,
            marked_count,
            active_chunk,
            colorize_enabled,
            auto_scroll,
            capturing,
            bounded_ram_mode,
            filter_text,
            lz4,
            tree_vis,
            tree_alloc,
            hex_source,
            hex_tel,
            last_frame_ms,
            last_cpu_ms,
            pane1_ratio,
            pane2_ratio,
        ) = {
            let mut s = self.state.borrow_mut();
            s.bench.cpu_render_start = Some(render_start);
            s.scale_factor = current_sf;
            (
                s.selected_row,
                s.marked_rows.len(),
                s.last_active_chunk,
                s.colorize_enabled,
                s.auto_scroll,
                s.capturing,
                s.bounded_ram_mode,
                s.filter_text.clone(),
                s.packet_cache.telemetry(),
                s.protocol_tree.visible_row_count(),
                s.protocol_tree.allocated_nodes(),
                s.hex_view.data_source(),
                s.hex_view.telemetry(),
                s.bench.last_frame_ms,
                s.bench.last_cpu_ms,
                s.pane1_ratio,
                s.pane2_ratio,
            )
        };

        let state_stack_bounds = self.state.clone();
        let state_table = self.state.clone();
        let state_div1 = self.state.clone();
        let state_tree = self.state.clone();
        let state_div2 = self.state.clone();
        let state_hex = self.state.clone();
        let state_hex_tab1 = self.state.clone();
        let state_hex_tab2 = self.state.clone();
        let state_profile = self.state.clone();
        let state_end = self.state.clone();

        div()
            .id("packetide-root")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| {
                if Self::handle_key_down(&mut this.state.borrow_mut(), ev) {
                    cx.notify();
                }
            }))
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                let mut s = this.state.borrow_mut();
                if (s.dragging_table_scrollbar || s.dragging_divider.is_some())
                    && ev.pressed_button != Some(MouseButton::Left)
                {
                    s.clear_drag_state();
                    cx.notify();
                    return;
                }
                if s.dragging_table_scrollbar {
                    if let Some(b) = s.table_bounds {
                        let body_top = f64::from(b.origin.y) + f64::from(TABLE_HEADER_HEIGHT_PX);
                        let body_h = (f64::from(b.size.height) - f64::from(TABLE_HEADER_HEIGHT_PX))
                            .max(1.0);
                        let thumb_h = 28.0_f64.min(body_h);
                        let track_span = (body_h - thumb_h).max(1.0);
                        let local_y = f64::from(ev.position.y) - body_top - thumb_h * 0.5;
                        let ratio = (local_y / track_span).clamp(0.0, 1.0);
                        let max_y = max_scroll_y_dpi(
                            TOTAL_ROWS,
                            body_h,
                            DEFAULT_ROW_HEIGHT_PX,
                            s.scale_factor,
                        );
                        let new_scroll = ratio * max_y;
                        s.scroll_dir = if new_scroll < s.scroll_y_px { -1 } else { 1 };
                        s.scroll_y_px = new_scroll;
                        cx.notify();
                    }
                    return;
                }
                let Some(div_idx) = s.dragging_divider else {
                    return;
                };
                let Some(bounds) = s.pane_stack_bounds else {
                    return;
                };
                let total_h = f32::from(bounds.size.height).max(100.0);
                let rel_y = (f32::from(ev.position.y) - f32::from(bounds.origin.y)) / total_h;
                if div_idx == 1 {
                    let max_p1 = (1.0_f32 - 0.14 - 0.14).max(0.20);
                    let new_p1 = rel_y.clamp(0.18, max_p1);
                    let p3 = (1.0 - s.pane1_ratio - s.pane2_ratio).max(0.14);
                    let new_p2 = (1.0 - new_p1 - p3).max(0.14);
                    s.pane1_ratio = new_p1;
                    s.pane2_ratio = new_p2;
                } else if div_idx == 2 {
                    let new_p2 =
                        (rel_y - s.pane1_ratio).clamp(0.14, 1.0 - s.pane1_ratio - 0.14);
                    s.pane2_ratio = new_p2;
                }
                cx.notify();
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.state.borrow_mut().clear_drag_state() {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.state.borrow_mut().clear_drag_state() {
                        cx.notify();
                    }
                }),
            )
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(t.bg_app))
            .text_color(rgb(t.text_primary))
            // 1. Header / Menu Strip
            .child(
                div()
                    .h(px(26.0))
                    .w_full()
                    .px_3()
                    .bg(rgb(t.bg_app))
                    .border_b_1()
                    .border_color(rgb(t.border_subtle))
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_xs()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .text_color(rgb(t.text_primary))
                            .child("File")
                            .child("Edit")
                            .child("View")
                            .child("Go")
                            .child("Capture")
                            .child("Analyze")
                            .child("Statistics")
                            .child("Telephony")
                            .child("Wireless")
                            .child("Tools")
                            .child("Help"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .px_2()
                                    .py(px(1.0))
                                    .rounded(px(3.0))
                                    .bg(rgb(t.bg_raised))
                                    .text_color(rgb(t.text_secondary))
                                    .child("Packetide M0 · GPUI 0.3.0 · 120 FPS bench"),
                            ),
                    ),
            )
            // 2. Main Wireshark Toolbar
            .child(
                div()
                    .h(px(36.0))
                    .w_full()
                    .px_3()
                    .bg(rgb(t.bg_app))
                    .border_b_1()
                    .border_color(rgb(t.border_subtle))
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(self.render_toolbar_btn(
                        "btn-start",
                        if capturing { "● Capture" } else { "▶ Start" },
                        capturing,
                        |s| s.capturing = true,
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-stop",
                        "■ Stop",
                        !capturing,
                        |s| s.capturing = false,
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-restart",
                        "↻ Restart",
                        false,
                        |s| s.jump_to_row(0),
                        cx,
                    ))
                    .child(div().w(px(1.0)).h(px(18.0)).bg(rgb(t.border_subtle)))
                    .child(self.render_toolbar_btn("btn-open", "Open", false, |_| {}, cx))
                    .child(self.render_toolbar_btn("btn-find", "Find", false, |_| {}, cx))
                    .child(div().w(px(1.0)).h(px(18.0)).bg(rgb(t.border_subtle)))
                    .child(self.render_toolbar_btn(
                        "btn-first",
                        "|<",
                        false,
                        |s| s.jump_to_row(0),
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-prev",
                        "<",
                        false,
                        |s| s.jump_to_row(s.selected_row.saturating_sub(1)),
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-next",
                        ">",
                        false,
                        |s| s.jump_to_row(s.selected_row.saturating_add(1)),
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-last",
                        ">|",
                        false,
                        |s| s.jump_to_row(TOTAL_ROWS - 1),
                        cx,
                    ))
                    .child(div().w(px(1.0)).h(px(18.0)).bg(rgb(t.border_subtle)))
                    .child(self.render_toolbar_btn(
                        "btn-autoscroll",
                        "Auto-scroll",
                        auto_scroll,
                        |s| s.auto_scroll = !s.auto_scroll,
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-colorize",
                        "Colorize",
                        colorize_enabled,
                        |s| s.colorize_enabled = !s.colorize_enabled,
                        cx,
                    ))
                    .child(div().w(px(1.0)).h(px(18.0)).bg(rgb(t.border_subtle)))
                    .child(self.render_toolbar_btn(
                        "btn-warp-15m",
                        "Warp 15M",
                        false,
                        |s| s.jump_to_row(15_000_000),
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-warp-30m",
                        "Warp 30M",
                        false,
                        |s| s.jump_to_row(30_000_000),
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-warp-60m",
                        "Warp 60M",
                        false,
                        |s| s.jump_to_row(TOTAL_ROWS - 1),
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-tree-100k",
                        "Expand 100k Tree",
                        false,
                        |s| s.protocol_tree.expand_stress_100k(),
                        cx,
                    ))
                    .child(self.render_toolbar_btn(
                        "btn-hex-8m",
                        "Hex @ 8MB",
                        false,
                        |s| s.hex_view.scroll_to_byte_offset(8 * 1024 * 1024),
                        cx,
                    )),
            )
            // 3. Display Filter Bar
            .child(
                div()
                    .h(px(34.0))
                    .w_full()
                    .px_3()
                    .bg(rgb(t.bg_app))
                    .border_b_1()
                    .border_color(rgb(t.border_subtle))
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_xs()
                    .child(
                        div()
                            .px_2()
                            .py(px(3.0))
                            .rounded(px(theme::radius::SM))
                            .bg(rgb(t.filter_valid))
                            .border_1()
                            .border_color(rgb(t.success))
                            .text_color(rgb(t.success))
                            .child("Valid"),
                    )
                    .child(
                        div()
                            .flex_1()
                            .h(px(24.0))
                            .px_3()
                            .rounded(px(theme::radius::MD))
                            .bg(rgb(t.bg_input))
                            .border_1()
                            .border_color(rgb(t.border_strong))
                            .font(self.state.borrow().mono_font.clone())
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_color(rgb(t.text_primary)).child(filter_text))
                            .child(
                                div()
                                    .text_color(rgb(t.success))
                                    .child("60,000,000 matched"),
                            ),
                    )
                    .child(self.render_toolbar_btn("btn-filter-clear", "Clear", false, |_| {}, cx))
                    .child(self.render_toolbar_btn("btn-filter-apply", "Apply", true, |_| {}, cx))
                    .child(self.render_toolbar_btn("btn-filter-bm", "Bookmark", false, |_| {}, cx)),
            )
            // 4. Classic 3-Pane Resizable Vertical Stack
            .child(
                div()
                    .on_children_prepainted(move |children_bounds, _, _| {
                        if let (Some(first), Some(last)) =
                            (children_bounds.first(), children_bounds.last())
                        {
                            let top = first.origin.y;
                            let bottom = last.origin.y + last.size.height;
                            state_stack_bounds.borrow_mut().pane_stack_bounds = Some(Bounds::new(
                                point(first.origin.x, top),
                                size(first.size.width, (bottom - top).max(px(100.0))),
                            ));
                        }
                    })
                    .id("three-pane-stack")
                    .flex_1()
                    .w_full()
                    .min_h(px(0.0))
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    // Top Pane: 60M-row Virtualized PacketTable
                    .child(
                        div()
                            .id("pane-packet-table")
                            .w_full()
                            .h(relative(pane1_ratio))
                            .min_h(px(80.0))
                            .overflow_hidden()
                            .on_scroll(cx.listener(move |_, ev: &ScrollEvent, _, cx| {
                                let mut s = state_table.borrow_mut();
                                let eff_h = effective_row_height_px_f64(
                                    DEFAULT_ROW_HEIGHT_PX,
                                    s.scale_factor,
                                );
                                let delta_px = match ev.delta {
                                    ScrollDelta::Pixels(p) => -f64::from(p.y),
                                    ScrollDelta::Lines(l) => -(l.y as f64) * eff_h * 3.0,
                                };
                                s.scroll_table_by_px(delta_px);
                                cx.notify();
                            }))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                                    window.focus(&this.focus_handle, cx);
                                    let mut s = this.state.borrow_mut();
                                    if let Some(b) = s.table_bounds {
                                        let local_x = f64::from(ev.position.x) - f64::from(b.origin.x);
                                        let local_y = f64::from(ev.position.y)
                                            - f64::from(b.origin.y)
                                            - f64::from(TABLE_HEADER_HEIGHT_PX);
                                        if local_y >= 0.0 {
                                            let body_w = f64::from(b.size.width);
                                            if local_x >= body_w - 14.0 {
                                                let body_h = (f64::from(b.size.height)
                                                    - f64::from(TABLE_HEADER_HEIGHT_PX))
                                                .max(1.0);
                                                let thumb_h = 28.0_f64.min(body_h);
                                                let track_span = (body_h - thumb_h).max(1.0);
                                                let ratio = ((local_y - thumb_h * 0.5) / track_span)
                                                    .clamp(0.0, 1.0);
                                                let max_y = max_scroll_y_dpi(
                                                    TOTAL_ROWS,
                                                    body_h,
                                                    DEFAULT_ROW_HEIGHT_PX,
                                                    s.scale_factor,
                                                );
                                                let new_scroll = ratio * max_y;
                                                s.scroll_dir =
                                                    if new_scroll < s.scroll_y_px { -1 } else { 1 };
                                                s.scroll_y_px = new_scroll;
                                                s.dragging_table_scrollbar = true;
                                            } else {
                                                let addr = map_scroll_y_dpi(
                                                    s.scroll_y_px + local_y,
                                                    DEFAULT_ROW_HEIGHT_PX,
                                                    s.scale_factor,
                                                    TOTAL_ROWS,
                                                    CHUNK_ROWS,
                                                );
                                                s.select_row(addr.global_first_row);
                                            }
                                            cx.notify();
                                        }
                                    }
                                }),
                            )
                            .child(PacketTableElement {
                                state: self.state.clone(),
                            }),
                    )
                    // Resizable Divider 1
                    .child(
                        div()
                            .id("divider-1")
                            .h(px(DIVIDER_HEIGHT_PX))
                            .w_full()
                            .bg(rgb(t.bg_app))
                            .border_t_1()
                            .border_b_1()
                            .border_color(rgb(t.border_subtle))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_row_resize()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |_, _, _, cx| {
                                    state_div1.borrow_mut().dragging_divider = Some(1);
                                    cx.notify();
                                }),
                            )
                            .child(div().w(px(36.0)).h(px(2.0)).rounded(px(1.0)).bg(rgb(t.border_strong))),
                    )
                    // Middle Pane: 100,000-node LazyProtocolTree
                    .child(
                        div()
                            .id("pane-protocol-tree")
                            .w_full()
                            .h(relative(pane2_ratio))
                            .min_h(px(64.0))
                            .overflow_hidden()
                            .on_scroll(cx.listener(move |_, ev: &ScrollEvent, _, cx| {
                                let mut s = state_tree.borrow_mut();
                                let eff_h = effective_row_height_px_f64(
                                    f64::from(TREE_ROW_HEIGHT_PX),
                                    s.scale_factor,
                                );
                                let delta_rows = match ev.delta {
                                    ScrollDelta::Pixels(p) => -f64::from(p.y) / eff_h,
                                    ScrollDelta::Lines(l) => -(l.y as f64) * 3.0,
                                };
                                let cur = s.protocol_tree.scroll_row();
                                s.protocol_tree.set_scroll_row(cur + delta_rows);
                                cx.notify();
                            }))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                                    window.focus(&this.focus_handle, cx);
                                    let mut s = this.state.borrow_mut();
                                    if let Some(b) = s.tree_bounds {
                                        let local_x =
                                            f32::from(ev.position.x) - f32::from(b.origin.x);
                                        let local_y =
                                            f64::from(ev.position.y) - f64::from(b.origin.y);
                                        if local_y >= 0.0
                                            && tree_row_hit_x_in_content(
                                                local_x,
                                                f32::from(b.size.width),
                                            )
                                        {
                                            let total_vis =
                                                s.protocol_tree.visible_row_count() as u64;
                                            if total_vis == 0 {
                                                return;
                                            }
                                            let eff_h = effective_row_height_px_f64(
                                                f64::from(TREE_ROW_HEIGHT_PX),
                                                s.scale_factor,
                                            );
                                            let scroll_y_px =
                                                s.protocol_tree.scroll_row() * eff_h;
                                            let vis_row = map_scroll_y_dpi(
                                                scroll_y_px + local_y,
                                                f64::from(TREE_ROW_HEIGHT_PX),
                                                s.scale_factor,
                                                total_vis,
                                                CHUNK_ROWS,
                                            )
                                            .global_first_row
                                                as usize;
                                            if let Some(node) =
                                                s.protocol_tree.node_at_visible_row(vis_row)
                                            {
                                                s.protocol_tree.select_node(node.node_id);
                                                let indent_px = 12.0 + (node.depth as f32) * 18.0;
                                                let clicked_chevron = local_x >= (indent_px - 14.0)
                                                    && local_x <= (indent_px + 6.0);
                                                if node.has_children
                                                    && (clicked_chevron || ev.click_count >= 2)
                                                {
                                                    s.protocol_tree.toggle_expand(node.node_id);
                                                }
                                                s.hex_view.set_highlight(Some((
                                                    node.byte_offset as usize,
                                                    node.byte_len as usize,
                                                )));
                                                s.hex_view
                                                    .scroll_to_byte_offset(node.byte_offset as usize);
                                                cx.notify();
                                            }
                                        }
                                    }
                                }),
                            )
                            .child(LazyProtocolTreeElement {
                                state: self.state.clone(),
                            }),
                    )
                    // Resizable Divider 2
                    .child(
                        div()
                            .id("divider-2")
                            .h(px(DIVIDER_HEIGHT_PX))
                            .w_full()
                            .bg(rgb(t.bg_app))
                            .border_t_1()
                            .border_b_1()
                            .border_color(rgb(t.border_subtle))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_row_resize()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |_, _, _, cx| {
                                    state_div2.borrow_mut().dragging_divider = Some(2);
                                    cx.notify();
                                }),
                            )
                            .child(div().w(px(36.0)).h(px(2.0)).rounded(px(1.0)).bg(rgb(t.border_strong))),
                    )
                    // Bottom Pane: Async 4 KiB PagedHexView with Frame (16 MiB) & Reassembled (64 KiB) tabs
                    .child(
                        div()
                            .id("pane-hex-view")
                            .w_full()
                            .flex_1()
                            .min_h(px(64.0))
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(
                                div()
                                    .h(px(22.0))
                                    .w_full()
                                    .px_2()
                                    .bg(rgb(t.bg_raised))
                                    .border_b_1()
                                    .border_color(rgb(t.border_subtle))
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .text_xs()
                                    .child(
                                        div()
                                            .id("hex-tab-frame")
                                            .px_2()
                                            .h_full()
                                            .relative()
                                            .flex()
                                            .items_center()
                                            .cursor_pointer()
                                            // Tide: the active data-source tab carries a 2 px amber underline.
                                            .children((hex_source == HexDataSource::Frame).then(|| {
                                                div()
                                                    .absolute()
                                                    .left_0()
                                                    .right_0()
                                                    .bottom_0()
                                                    .h(px(2.0))
                                                    .bg(rgb(t.accent))
                                            }))
                                            .text_color(if hex_source == HexDataSource::Frame {
                                                rgb(t.text_primary)
                                            } else {
                                                rgb(t.text_secondary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |_, _, _, cx| {
                                                    state_hex_tab1
                                                        .borrow_mut()
                                                        .hex_view
                                                        .set_data_source(HexDataSource::Frame);
                                                    cx.notify();
                                                }),
                                            )
                                            .child(HexDataSource::Frame.label()),
                                    )
                                    .child(
                                        div()
                                            .id("hex-tab-reassembled")
                                            .px_2()
                                            .h_full()
                                            .relative()
                                            .flex()
                                            .items_center()
                                            .cursor_pointer()
                                            // Tide: the active data-source tab carries a 2 px amber underline.
                                            .children((hex_source == HexDataSource::Reassembled).then(|| {
                                                div()
                                                    .absolute()
                                                    .left_0()
                                                    .right_0()
                                                    .bottom_0()
                                                    .h(px(2.0))
                                                    .bg(rgb(t.accent))
                                            }))
                                            .text_color(if hex_source == HexDataSource::Reassembled {
                                                rgb(t.text_primary)
                                            } else {
                                                rgb(t.text_secondary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |_, _, _, cx| {
                                                    state_hex_tab2
                                                        .borrow_mut()
                                                        .hex_view
                                                        .set_data_source(HexDataSource::Reassembled);
                                                    cx.notify();
                                                }),
                                            )
                                            .child(HexDataSource::Reassembled.label()),
                                    ),
                            )
                            .child(
                                div()
                                    .id("pane-hex-canvas")
                                    .w_full()
                                    .flex_1()
                                    .min_h(px(0.0))
                                    .overflow_hidden()
                                    .on_scroll(cx.listener(move |_, ev: &ScrollEvent, _, cx| {
                                        let mut s = state_hex.borrow_mut();
                                        let eff_h = effective_row_height_px_f64(
                                            f64::from(HEX_ROW_HEIGHT_PX),
                                            s.scale_factor,
                                        );
                                        let delta_rows = match ev.delta {
                                            ScrollDelta::Pixels(p) => -f64::from(p.y) / eff_h,
                                            ScrollDelta::Lines(l) => -(l.y as f64) * 3.0,
                                        };
                                        let cur = s.hex_view.scroll_row;
                                        s.hex_view.set_scroll_row(cur + delta_rows);
                                        cx.notify();
                                    }))
                                    .child(PagedHexViewElement {
                                        state: self.state.clone(),
                                    }),
                            ),
                    ),
            )
            // 5. Bottom Wireshark Status Bar + Profile / Dissection-Mode Pill
            .child(
                div()
                    .h(px(26.0))
                    .w_full()
                    .px_3()
                    .bg(rgb(t.bg_app))
                    .border_t_1()
                    .border_color(rgb(t.border_subtle))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .text_xs()
                    .text_color(rgb(t.text_secondary))
                    .whitespace_nowrap()
                    // Left group gives way first: it shrinks and clips, so it can never
                    // run under the right-hand telemetry and profile pill.
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child("Packets: 60,000,000")
                            .child("Displayed: 60,000,000")
                            .child(format!("Selected: #{} (Marked: {marked_count})", selected_row + 1))
                            .child(format!(
                                "Chunk #{active_chunk} | LZ4 Hits: {} Prefetch: {} Miss: {}",
                                lz4.cache_hits, lz4.prefetch_hits, lz4.cache_misses
                            )),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(format!("Tree: {tree_alloc}/{TREE_TOTAL_NODES} ({tree_vis} vis)"))
                            .child(format!(
                                "Hex: {} ({} res / {} loaded)",
                                if hex_source == HexDataSource::Frame {
                                    "16 MiB"
                                } else {
                                    "64 KiB"
                                },
                                hex_tel.resident_pages,
                                hex_tel.pages_loaded_total
                            ))
                            .child(
                                div()
                                    .text_color(rgb(t.info))
                                    .child(format!(
                                        "Frame: {last_frame_ms:.2}ms (CPU: {last_cpu_ms:.2}ms)"
                                    )),
                            )
                            .child(
                                div()
                                    .id("profile-dissection-pill")
                                    .px_2()
                                    .py(px(1.0))
                                    .rounded(px(theme::radius::SM))
                                    .cursor_pointer()
                                    .bg(rgb(t.bg_raised))
                                    .border_1()
                                    .border_color(if bounded_ram_mode {
                                        rgb(t.info)
                                    } else {
                                        rgb(t.border_strong)
                                    })
                                    .text_color(if bounded_ram_mode {
                                        rgb(t.info)
                                    } else {
                                        rgb(t.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |_, _, _, cx| {
                                            let mut s = state_profile.borrow_mut();
                                            s.bounded_ram_mode = !s.bounded_ram_mode;
                                            cx.notify();
                                        }),
                                    )
                                    .child(if bounded_ram_mode {
                                        "Profile: Default • Bounded-RAM"
                                    } else {
                                        "Profile: Default • Full Forensic"
                                    }),
                            ),
                    ),
            )
            // Final marker element to measure end-of-paint for CPU render-prep timing
            .child(BenchEndMarkerElement { state: state_end })
    }
}

struct PacketTableElement {
    state: Rc<RefCell<SharedUiState>>,
}

struct PacketTablePrepaint {
    scroll_y_px: f64,
    first_chunk: u32,
    subpixel_y: f32,
    global_first_row: u64,
    visible_count: usize,
    effective_row_height_px: f32,
    scale_factor: f32,
}

impl Element for PacketTableElement {
    type RequestLayoutState = ();
    type PrepaintState = PacketTablePrepaint;

    fn id(&self) -> Option<ElementId> {
        Some(ElementId::Name("packet-table-canvas".into()))
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = gpui::Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = relative(1.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        _cx: &mut App,
    ) -> Self::PrepaintState {
        let mut s = self.state.borrow_mut();
        s.table_bounds = Some(bounds);
        let sf = window.scale_factor();
        s.scale_factor = sf;
        let addr = map_scroll_y_dpi(s.scroll_y_px, DEFAULT_ROW_HEIGHT_PX, sf, TOTAL_ROWS, CHUNK_ROWS);
        let body_h = (f32::from(bounds.size.height) - TABLE_HEADER_HEIGHT_PX).max(0.0);
        let visible_count = ((body_h / addr.effective_row_height_px).ceil() as usize + 2)
            .min((TOTAL_ROWS - addr.global_first_row) as usize);
        s.last_active_chunk = addr.chunk_index;
        PacketTablePrepaint {
            scroll_y_px: s.scroll_y_px,
            first_chunk: addr.chunk_index,
            subpixel_y: addr.subpixel_y,
            global_first_row: addr.global_first_row,
            visible_count,
            effective_row_height_px: addr.effective_row_height_px,
            scale_factor: sf,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let mut s = self.state.borrow_mut();
        let font = s.mono_font.clone();
        let tk = s.theme;
        let ui_font = s.ui_font.clone();
        let font_size = px(12.0);
        let row_h = prepaint.effective_row_height_px;
        let line_height = px(row_h);
        let phys_px = px(1.0 / sanitize_scale_factor(prepaint.scale_factor));
        let header_h = px(TABLE_HEADER_HEIGHT_PX);
        let selected_row = s.selected_row;
        let colorize = s.colorize_enabled;
        let scroll_dir = s.scroll_dir;

        // Paint full background
        window.paint_quad(fill(bounds, rgb(tk.c.bg_surface)));

        // Column layout (No., Time, Source, Destination, Protocol, Length, Info)
        let total_w = f32::from(bounds.size.width);
        let col_x: [f32; 7] = [8.0, 106.0, 218.0, 412.0, 606.0, 696.0, 766.0];
        let col_titles = [
            "No.",
            "Time",
            "Source",
            "Destination",
            "Protocol",
            "Length",
            "Info",
        ];

        // Sticky Table Header
        let header_bounds = Bounds::new(bounds.origin, size(bounds.size.width, header_h));
        window.paint_quad(fill(header_bounds, rgb(tk.c.bg_raised)));
        window.paint_quad(fill(
            Bounds::new(
                point(bounds.origin.x, bounds.origin.y + header_h - phys_px),
                size(bounds.size.width, phys_px),
            ),
            rgb(tk.c.border_subtle),
        ));

        let content_w = (total_w - 12.0).max(0.0);
        let col_w: [f32; 7] = [
            (col_x[1] - 7.0 - col_x[0]).max(0.0),
            (col_x[2] - 7.0 - col_x[1]).max(0.0),
            (col_x[3] - 7.0 - col_x[2]).max(0.0),
            (col_x[4] - 7.0 - col_x[3]).max(0.0),
            (col_x[5] - 7.0 - col_x[4]).max(0.0),
            (col_x[6] - 7.0 - col_x[5]).max(0.0),
            (content_w - col_x[6]).max(0.0),
        ];

        let header_content_bounds = Bounds::new(
            header_bounds.origin,
            size(px(content_w), header_h),
        );
        window.with_content_mask(Some(ContentMask { bounds: header_content_bounds }), |window| {
            for (ci, &title) in col_titles.iter().enumerate() {
                let hdr_cell = Bounds::new(
                    point(bounds.origin.x + px(col_x[ci]), bounds.origin.y),
                    size(px(col_w[ci]), header_h),
                )
                .intersect(&header_content_bounds);
                if hdr_cell.size.width > px(0.0) && hdr_cell.size.height > px(0.0) {
                    window.with_content_mask(Some(ContentMask { bounds: hdr_cell }), |window| {
                        let shaped = s.text_cache.get_or_shape(
                            TextStyleId::HeaderText,
                            title,
                            &ui_font,
                            px(theme::font::UI_LABEL),
                            rgb(tk.c.text_secondary).into(),
                            window,
                        );
                        let _ = shaped.paint(
                            point(bounds.origin.x + px(col_x[ci]), bounds.origin.y + px(3.0)),
                            header_h,
                            TextAlign::Left,
                            None,
                            window,
                            cx,
                        );
                    });
                }
                if ci > 0 {
                    window.paint_quad(fill(
                        Bounds::new(
                            point(bounds.origin.x + px(col_x[ci] - 6.0), bounds.origin.y + px(3.0)),
                            size(phys_px, header_h - px(6.0)),
                        ),
                        rgb(tk.c.border_subtle),
                    ));
                }
            }
        });

        // Body clip region
        let body_bounds = Bounds::new(
            point(bounds.origin.x, bounds.origin.y + header_h),
            size(bounds.size.width, (bounds.size.height - header_h).max(px(0.0))),
        );
        let row_w = (total_w - 12.0).max(0.0);
        let body_content_bounds = Bounds::new(
            body_bounds.origin,
            size(px(row_w), body_bounds.size.height),
        );

        let first_chunk = prepaint.first_chunk;
        let last_vis_row = prepaint
            .global_first_row
            .saturating_add(prepaint.visible_count.saturating_sub(1) as u64);
        let last_chunk = (last_vis_row / (CHUNK_ROWS as u64)) as u32;

        let mut chunk_buf = std::mem::take(&mut s.scratch_chunks);
        s.packet_cache
            .lookup_viewport_chunks_into(first_chunk, last_chunk, scroll_dir, &mut chunk_buf);

        let mut scratch_no = std::mem::take(&mut s.scratch_no);
        let mut scratch_len = std::mem::take(&mut s.scratch_len);
        let mut scratch_time = std::mem::take(&mut s.scratch_a);
        let mut scratch_info = std::mem::take(&mut s.scratch_b);
        let mut scratch_src = std::mem::take(&mut s.scratch_src);
        let mut scratch_dst = std::mem::take(&mut s.scratch_dst);

        window.with_content_mask(Some(ContentMask { bounds: body_bounds }), |window| {
            window.with_content_mask(Some(ContentMask { bounds: body_content_bounds }), |window| {
                for i in 0..prepaint.visible_count {
                    let global_row = prepaint.global_first_row + (i as u64);
                    let row_chunk = (global_row / (CHUNK_ROWS as u64)) as u32;
                    let local_row = (global_row % (CHUNK_ROWS as u64)) as u32;

                    let y = body_bounds.origin.y + px(prepaint.subpixel_y + (i as f32) * row_h);
                    let row_bounds = Bounds::new(
                        point(body_bounds.origin.x, y),
                        size(px(row_w), line_height),
                    );

                    let chunk_slot_idx = row_chunk.saturating_sub(first_chunk) as usize;
                    let pkt_opt = chunk_buf
                        .get(chunk_slot_idx)
                        .and_then(|c| c.as_ref())
                        .and_then(|c| c.get_row(local_row));

                    let is_selected = global_row == selected_row;
                    let is_marked = s.marked_rows.contains(&global_row);

                    if let Some(pkt) = pkt_opt {
                        if is_selected && s.protocol_tree.selected_pkt_snapshot() != Some(pkt) {
                            s.protocol_tree.set_selected_pkt_snapshot(Some(*pkt));
                        }
                        let (bg, fg, style_id) = row_colors(&tk, pkt.proto, is_selected, colorize);
                        window.paint_quad(fill(row_bounds, bg));
                        // Tide: the selected row carries a 2 px amber bar on its left edge.
                        if is_selected {
                            window.paint_quad(fill(
                                Bounds::new(point(body_bounds.origin.x, y), size(px(2.0), line_height)),
                                rgb(tk.c.accent),
                            ));
                        }
                        // Tide: marked packets show a 6 px amber square in the No. column.
                        if is_marked {
                            let side = px(6.0);
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(body_bounds.origin.x + px(4.0), y + (line_height - side) / 2.0),
                                    size(side, side),
                                ),
                                rgb(if is_selected { tk.c.text_primary } else { tk.c.accent }),
                            ));
                        }

                        use std::fmt::Write;
                        scratch_no.clear();
                        let _ = write!(scratch_no, "{}", pkt.frame_no);
                        pkt.format_time(&mut scratch_time);
                        scratch_len.clear();
                        let _ = write!(scratch_len, "{}", pkt.length);
                        pkt.format_info_into(&mut scratch_info, &mut scratch_src, &mut scratch_dst);
                        pkt.format_src_addr(&mut scratch_src);
                        pkt.format_dst_addr(&mut scratch_dst);

                        let cells: [&str; 7] = [
                            &scratch_no,
                            &scratch_time,
                            &scratch_src,
                            &scratch_dst,
                            pkt.proto.as_str(),
                            &scratch_len,
                            &scratch_info,
                        ];

                        let s_ref = &mut *s;
                        for (ci, &cell_txt) in cells.iter().enumerate() {
                            let cell_clip = Bounds::new(
                                point(body_bounds.origin.x + px(col_x[ci]), y),
                                size(px(col_w[ci]), line_height),
                            )
                            .intersect(&body_content_bounds);
                            if cell_clip.size.width > px(0.0) && cell_clip.size.height > px(0.0) {
                                window.with_content_mask(
                                    Some(ContentMask { bounds: cell_clip }),
                                    |window| {
                                        s_ref.ascii_atlas.paint_ascii_or_cached(
                                            &mut s_ref.text_cache,
                                            style_id,
                                            cell_txt,
                                            point(body_bounds.origin.x + px(col_x[ci]), y),
                                            line_height,
                                            &font,
                                            font_size,
                                            fg,
                                            window,
                                            cx,
                                        );
                                    },
                                );
                            }
                        }
                    } else {
                        let skel_bg = if i % 2 == 0 {
                            rgb(tk.c.bg_surface)
                        } else {
                            rgb(tk.c.bg_row_alt)
                        };
                        window.paint_quad(fill(row_bounds, skel_bg));
                        for &cx_off in &col_x[..6] {
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(body_bounds.origin.x + px(cx_off), y + px(6.0)),
                                    size(px(58.0), px(10.0)),
                                ),
                                rgb(tk.c.bg_hover),
                            ));
                        }
                        use std::fmt::Write;
                        scratch_no.clear();
                        let _ = write!(
                            scratch_no,
                            "Decompressing LZ4 chunk #{row_chunk} (row {})...",
                            global_row + 1
                        );
                        let cell_clip = Bounds::new(
                            point(body_bounds.origin.x + px(col_x[6]), y),
                            size(px(col_w[6]), line_height),
                        )
                        .intersect(&body_content_bounds);
                        if cell_clip.size.width > px(0.0) && cell_clip.size.height > px(0.0) {
                            let s_ref = &mut *s;
                            window.with_content_mask(
                                Some(ContentMask { bounds: cell_clip }),
                                |window| {
                                    s_ref.ascii_atlas.paint_ascii_or_cached(
                                        &mut s_ref.text_cache,
                                        TextStyleId::RowMutedText,
                                        &scratch_no,
                                        point(body_bounds.origin.x + px(col_x[6]), y),
                                        line_height,
                                        &font,
                                        font_size,
                                        rgb(tk.c.text_secondary).into(),
                                        window,
                                        cx,
                                    );
                                },
                            );
                        }
                    }
                }

                // Tide: no column rules in the body; alignment carries the grid.
            });

            // Scrollbar track & thumb (computed in f64, painted outside body_content_bounds)
            let track_x = body_bounds.origin.x + body_bounds.size.width - px(10.0);
            window.paint_quad(fill(
                Bounds::new(
                    point(track_x, body_bounds.origin.y),
                    size(px(10.0), body_bounds.size.height),
                ),
                rgb(tk.c.bg_surface),
            ));
            let body_h_f64 = f64::from(body_bounds.size.height).max(1.0);
            let max_y = max_scroll_y_dpi(
                TOTAL_ROWS,
                body_h_f64,
                DEFAULT_ROW_HEIGHT_PX,
                prepaint.scale_factor,
            )
            .max(1.0);
            let ratio = (prepaint.scroll_y_px / max_y).clamp(0.0, 1.0);
            let thumb_h = 28.0_f64.min(body_h_f64);
            let thumb_y = (body_h_f64 - thumb_h) * ratio;
            window.paint_quad(fill(
                Bounds::new(
                    point(track_x + px(2.0), body_bounds.origin.y + px(thumb_y as f32)),
                    size(px(6.0), px(thumb_h as f32)),
                ),
                if s.dragging_table_scrollbar {
                    rgb(tk.c.text_secondary)
                } else {
                    rgb(tk.c.border_strong)
                },
            ));
        });

        s.scratch_no = scratch_no;
        s.scratch_len = scratch_len;
        s.scratch_a = scratch_time;
        s.scratch_b = scratch_info;
        s.scratch_src = scratch_src;
        s.scratch_dst = scratch_dst;
        s.scratch_chunks = chunk_buf;
    }
}

/// Tide packet colouring: quiet tints with `text.primary`; malformed frames keep the loud error pair.
#[inline]
fn row_colors(
    tk: &Theme,
    proto: ProtocolKind,
    is_selected: bool,
    colorize: bool,
) -> (Hsla, Hsla, TextStyleId) {
    if is_selected {
        return (
            rgb(tk.c.bg_selected).into(),
            rgb(tk.c.text_primary).into(),
            TextStyleId::RowSelectedText,
        );
    }
    if !colorize {
        return (
            rgb(tk.c.bg_surface).into(),
            rgb(tk.c.text_primary).into(),
            TextStyleId::BadgeLightText,
        );
    }
    let tint = match proto {
        ProtocolKind::Tcp => tk.tint.tcp,
        ProtocolKind::Tls | ProtocolKind::Http2 => tk.tint.web,
        ProtocolKind::Dns => tk.tint.udp,
        ProtocolKind::Icmp => tk.tint.icmp,
        ProtocolKind::Arp => tk.tint.arp_broadcast,
        ProtocolKind::Malformed => {
            return (
                rgb(tk.tint.error_bg).into(),
                rgb(tk.tint.error_fg).into(),
                TextStyleId::RowExpertText,
            );
        }
    };
    (rgb(tint).into(), rgb(tk.c.text_primary).into(), TextStyleId::RowDarkText)
}

struct LazyProtocolTreeElement {
    state: Rc<RefCell<SharedUiState>>,
}

impl Element for LazyProtocolTreeElement {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        Some(ElementId::Name("lazy-protocol-tree-canvas".into()))
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = gpui::Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = relative(1.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Self::PrepaintState {
        self.state.borrow_mut().tree_bounds = Some(bounds);
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let mut s = self.state.borrow_mut();
        window.paint_quad(fill(bounds, rgb(s.theme.c.bg_surface)));

        let total_vis = s.protocol_tree.visible_row_count();
        if total_vis == 0 {
            return;
        }
        let sf = window.scale_factor();
        s.scale_factor = sf;
        let scroll_row = s.protocol_tree.scroll_row();
        let eff_row_h = effective_row_height_px_f64(f64::from(TREE_ROW_HEIGHT_PX), sf);
        let addr = map_scroll_y_dpi(
            scroll_row * eff_row_h,
            f64::from(TREE_ROW_HEIGHT_PX),
            sf,
            total_vis as u64,
            CHUNK_ROWS,
        );
        let first_vis = (addr.global_first_row as usize).min(total_vis.saturating_sub(1));
        let row_h = addr.effective_row_height_px;
        let subpixel_y = addr.subpixel_y;
        let vis_capacity = (f32::from(bounds.size.height) / row_h).ceil() as usize + 2;
        let count = vis_capacity.min(total_vis.saturating_sub(first_vis));

        let font = s.mono_font.clone();
        let tk = s.theme;
        let font_size = px(theme::font::DATA_DEFAULT);
        let line_h = px(row_h);
        let selected_node = s.protocol_tree.selected_node();
        let mut label_buf = std::mem::take(&mut s.scratch_c);
        let mut scratch_src = std::mem::take(&mut s.scratch_src);
        let mut scratch_dst = std::mem::take(&mut s.scratch_dst);

        let content_w = (f32::from(bounds.size.width) - SIDE_SCROLLBAR_WIDTH_PX).max(0.0);
        let content_bounds = Bounds::new(bounds.origin, size(px(content_w), bounds.size.height));
        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            window.with_content_mask(Some(ContentMask { bounds: content_bounds }), |window| {
                for i in 0..count {
                    let vis_idx = first_vis + i;
                    let Some(row) = s.protocol_tree.node_at_visible_row(vis_idx) else {
                        continue;
                    };
                    let y = bounds.origin.y + px(subpixel_y + (i as f32) * row_h);
                    let is_sel = selected_node == Some(row.node_id);

                    if is_sel {
                        window.paint_quad(fill(
                            Bounds::new(point(bounds.origin.x, y), size(px(content_w), line_h)),
                            rgb(tk.c.bg_selected),
                        ));
                        window.paint_quad(fill(
                            Bounds::new(point(bounds.origin.x, y), size(px(2.0), line_h)),
                            rgb(tk.c.accent),
                        ));
                    }

                    // Tide: 16 px per indent level.
                    let indent_px = 18.0 + (row.depth as f32) * 16.0;
                    if row.has_children {
                        let marker = if row.expanded { "▾" } else { "▸" };
                        let marker_line = s.text_cache.get_or_shape(
                            TextStyleId::MonoAccentText,
                            marker,
                            &font,
                            font_size,
                            rgb(tk.c.text_secondary).into(),
                            window,
                        );
                        let _ = marker_line.paint(
                            point(bounds.origin.x + px(indent_px - 10.0), y),
                            line_h,
                            TextAlign::Left,
                            None,
                            window,
                            cx,
                        );
                    }

                    s.protocol_tree.format_node_label_into(
                        &row,
                        None,
                        &mut label_buf,
                        &mut scratch_src,
                        &mut scratch_dst,
                    );
                    let truncated_label =
                        truncate_utf8_boundary(&label_buf, MAX_CELL_DISPLAY_BYTES);
                    let (style_id, fg) = if is_sel {
                        (TextStyleId::TreeSelectedText, rgb(tk.c.text_primary).into())
                    } else if row.depth == 0 {
                        (TextStyleId::TreeRootText, rgb(tk.c.text_primary).into())
                    } else {
                        (TextStyleId::TreeFieldText, rgb(tk.c.text_primary).into())
                    };
                    let s_ref = &mut *s;
                    s_ref.ascii_atlas.paint_ascii_or_cached(
                        &mut s_ref.text_cache,
                        style_id,
                        truncated_label,
                        point(bounds.origin.x + px(indent_px + 6.0), y),
                        line_h,
                        &font,
                        font_size,
                        fg,
                        window,
                        cx,
                    );
                }
            });

            // Tree scrollbar (painted outside content_bounds mask)
            let track_x = bounds.origin.x + bounds.size.width - px(10.0);
            window.paint_quad(fill(
                Bounds::new(
                    point(track_x, bounds.origin.y),
                    size(px(10.0), bounds.size.height),
                ),
                rgb(tk.c.bg_surface),
            ));
            let h_f64 = f64::from(bounds.size.height).max(1.0);
            let max_r = total_vis.saturating_sub(1).max(1) as f64;
            let ratio = (scroll_row / max_r).clamp(0.0, 1.0);
            let thumb_h = 24.0_f64.min(h_f64);
            let thumb_y = (h_f64 - thumb_h) * ratio;
            window.paint_quad(fill(
                Bounds::new(
                    point(track_x + px(2.0), bounds.origin.y + px(thumb_y as f32)),
                    size(px(6.0), px(thumb_h as f32)),
                ),
                rgb(tk.c.border_strong),
            ));
        });

        s.scratch_c = label_buf;
        s.scratch_src = scratch_src;
        s.scratch_dst = scratch_dst;
    }
}

struct PagedHexViewElement {
    state: Rc<RefCell<SharedUiState>>,
}

impl Element for PagedHexViewElement {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        Some(ElementId::Name("paged-hex-view-canvas".into()))
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = gpui::Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = relative(1.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Self::PrepaintState {
        self.state.borrow_mut().hex_bounds = Some(bounds);
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let mut s = self.state.borrow_mut();
        window.paint_quad(fill(bounds, rgb(s.theme.c.bg_surface)));

        let total_rows = s.hex_view.total_rows();
        if total_rows == 0 {
            return;
        }
        let sf = window.scale_factor();
        s.scale_factor = sf;
        let scroll_row = s.hex_view.scroll_row;
        let eff_row_h = effective_row_height_px_f64(f64::from(HEX_ROW_HEIGHT_PX), sf);
        let addr = map_scroll_y_dpi(
            scroll_row * eff_row_h,
            f64::from(HEX_ROW_HEIGHT_PX),
            sf,
            total_rows as u64,
            CHUNK_ROWS,
        );
        let first_row = (addr.global_first_row as usize).min(total_rows - 1);
        let row_h = addr.effective_row_height_px;
        let subpixel_y = addr.subpixel_y;
        let vis_cap = (f32::from(bounds.size.height) / row_h).ceil() as usize + 2;
        let count = vis_cap.min(total_rows - first_row);

        let font = s.mono_font.clone();
        let tk = s.theme;
        let font_size = px(theme::font::DATA_DEFAULT);
        let line_h = px(row_h);
        let hl = s.hex_view.highlight_range;

        s.ascii_atlas.ensure_built(&font, font_size, window);
        let is_uniform_mono = s.ascii_atlas.is_uniform_mono();
        let char_w = f32::from(s.ascii_atlas.advance_px());

        let mut off_str = std::mem::take(&mut s.scratch_offset);
        let mut hex_str = std::mem::take(&mut s.scratch_a);
        let mut asc_str = std::mem::take(&mut s.scratch_b);

        let content_w = (f32::from(bounds.size.width) - SIDE_SCROLLBAR_WIDTH_PX).max(0.0);
        let content_bounds = Bounds::new(bounds.origin, size(px(content_w), bounds.size.height));
        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            window.with_content_mask(Some(ContentMask { bounds: content_bounds }), |window| {
                let off_x = bounds.origin.x + px(10.0);
                let hex_x = bounds.origin.x + px(92.0);
                let asc_x = bounds.origin.x + px(470.0);

                for i in 0..count {
                    let row_idx = first_row + i;
                    let y = bounds.origin.y + px(subpixel_y + (i as f32) * row_h);

                    if let Some(bytes) = s.hex_view.read_row_nonblocking(row_idx) {
                        PagedHexView::format_row(
                            row_idx,
                            &bytes,
                            &mut off_str,
                            &mut hex_str,
                            &mut asc_str,
                        );

                        // Active field byte highlight in hex + ASCII columns:
                        // use uniform atlas advance when monospace, or shaped x_for_index() on proportional fallback.
                        if let Some((hl_start, hl_len)) = hl {
                            let row_start = row_idx * HEX_BYTES_PER_ROW;
                            let row_end = row_start + HEX_BYTES_PER_ROW;
                            let hl_end = hl_start.saturating_add(hl_len);
                            let overlap_start = row_start.max(hl_start);
                            let overlap_end = row_end.min(hl_end);
                            if overlap_start < overlap_end {
                                let first_col = overlap_start - row_start;
                                let last_col = overlap_end - row_start;
                                if let Some((
                                    (hex_start_idx, hex_end_idx),
                                    (asc_start_idx, asc_end_idx),
                                )) = hex_row_highlight_char_spans(first_col, last_col)
                                {
                                    let (hx0, hx1, ax0, ax1) = if is_uniform_mono {
                                        (
                                            (hex_start_idx as f32) * char_w,
                                            (hex_end_idx as f32) * char_w,
                                            (asc_start_idx as f32) * char_w,
                                            (asc_end_idx as f32) * char_w,
                                        )
                                    } else {
                                        let shaped_hex = s.text_cache.get_or_shape(
                                            TextStyleId::HexBytesText,
                                            &hex_str,
                                            &font,
                                            font_size,
                                            rgb(tk.c.text_primary).into(),
                                            window,
                                        );
                                        let hx0 = f32::from(shaped_hex.x_for_index(hex_start_idx));
                                        let hx1 = f32::from(shaped_hex.x_for_index(hex_end_idx));
                                        let shaped_asc = s.text_cache.get_or_shape(
                                            TextStyleId::HexAsciiText,
                                            &asc_str,
                                            &font,
                                            font_size,
                                            rgb(tk.c.text_secondary).into(),
                                            window,
                                        );
                                        let ax0 = f32::from(shaped_asc.x_for_index(asc_start_idx));
                                        let ax1 = f32::from(shaped_asc.x_for_index(asc_end_idx));
                                        (hx0, hx1, ax0, ax1)
                                    };
                                    window.paint_quad(fill(
                                        Bounds::new(
                                            point(hex_x + px(hx0 - 2.0), y + px(1.0)),
                                            size(
                                                px((hx1 - hx0 + 4.0).max(2.0)),
                                                line_h - px(2.0),
                                            ),
                                        ),
                                        rgb(tk.c.hex_highlight),
                                    ));
                                    window.paint_quad(fill(
                                        Bounds::new(
                                            point(asc_x + px(ax0 - 1.0), y + px(1.0)),
                                            size(
                                                px((ax1 - ax0 + 2.0).max(2.0)),
                                                line_h - px(2.0),
                                            ),
                                        ),
                                        rgb(tk.c.hex_highlight),
                                    ));
                                }
                            }
                        }

                        let s_ref = &mut *s;
                        s_ref.ascii_atlas.paint_ascii_or_cached(
                            &mut s_ref.text_cache,
                            TextStyleId::HexOffsetText,
                            &off_str,
                            point(off_x, y),
                            line_h,
                            &font,
                            font_size,
                            rgb(tk.c.text_secondary).into(),
                            window,
                            cx,
                        );
                        s_ref.ascii_atlas.paint_ascii_or_cached(
                            &mut s_ref.text_cache,
                            TextStyleId::HexBytesText,
                            &hex_str,
                            point(hex_x, y),
                            line_h,
                            &font,
                            font_size,
                            rgb(tk.c.text_primary).into(),
                            window,
                            cx,
                        );
                        s_ref.ascii_atlas.paint_ascii_or_cached(
                            &mut s_ref.text_cache,
                            TextStyleId::HexAsciiText,
                            &asc_str,
                            point(asc_x, y),
                            line_h,
                            &font,
                            font_size,
                            rgb(tk.c.text_secondary).into(),
                            window,
                            cx,
                        );
                    } else {
                        // Lightweight loading placeholder quads while 4 KiB loader thread finishes
                        window.paint_quad(fill(
                            Bounds::new(point(off_x, y + px(5.0)), size(px(62.0), px(9.0))),
                            rgb(tk.c.bg_hover),
                        ));
                        window.paint_quad(fill(
                            Bounds::new(point(hex_x, y + px(5.0)), size(px(340.0), px(9.0))),
                            rgb(tk.c.bg_hover),
                        ));
                        window.paint_quad(fill(
                            Bounds::new(point(asc_x, y + px(5.0)), size(px(110.0), px(9.0))),
                            rgb(tk.c.bg_hover),
                        ));
                    }
                }
            });

            // Hex scrollbar (painted outside content_bounds mask)
            let track_x = bounds.origin.x + bounds.size.width - px(10.0);
            window.paint_quad(fill(
                Bounds::new(
                    point(track_x, bounds.origin.y),
                    size(px(10.0), bounds.size.height),
                ),
                rgb(tk.c.bg_surface),
            ));
            let h_f64 = f64::from(bounds.size.height).max(1.0);
            let max_r = total_rows.saturating_sub(1).max(1) as f64;
            let ratio = (scroll_row / max_r).clamp(0.0, 1.0);
            let thumb_h = 24.0_f64.min(h_f64);
            let thumb_y = (h_f64 - thumb_h) * ratio;
            window.paint_quad(fill(
                Bounds::new(
                    point(track_x + px(2.0), bounds.origin.y + px(thumb_y as f32)),
                    size(px(6.0), px(thumb_h as f32)),
                ),
                rgb(tk.c.border_strong),
            ));
        });

        s.scratch_offset = off_str;
        s.scratch_a = hex_str;
        s.scratch_b = asc_str;
    }
}

struct BenchEndMarkerElement {
    state: Rc<RefCell<SharedUiState>>,
}

impl Element for BenchEndMarkerElement {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = gpui::Style::default();
        style.size.width = px(0.0).into();
        style.size.height = px(0.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Self::PrepaintState {
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _prepaint: &mut Self::PrepaintState,
        _window: &mut Window,
        _cx: &mut App,
    ) {
        let mut s = self.state.borrow_mut();
        if let Some(start) = s.bench.cpu_render_start.take() {
            let cpu_ns = start.elapsed().as_nanos() as u64;
            s.bench.last_cpu_ms = (cpu_ns as f64) / 1_000_000.0;
            if s.bench.enabled
                && s.bench.measure_this_render
                && s.bench.cpu_prep_ns.len() < BENCH_MEASURED_FRAMES
            {
                s.bench.measure_this_render = false;
                s.bench.cpu_prep_ns.push(cpu_ns);
            }
        }
    }
}
