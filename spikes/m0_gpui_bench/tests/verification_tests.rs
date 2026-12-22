use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::time::{Duration, Instant};

use gpui::{Font, FontFallbacks, FontFeatures, FontStyle, FontWeight};
use m0_gpui_bench::addressing::{
    CHUNK_ROWS, DEFAULT_ROW_HEIGHT_PX, TOTAL_ROWS, effective_row_height_px,
    effective_row_height_px_f64, map_scroll_y, map_scroll_y_dpi, max_scroll_y_dpi,
    row_to_scroll_y, row_to_scroll_y_dpi, sanitize_scale_factor, total_chunks,
};
use m0_gpui_bench::bench_stats::{FrameStats, Gate2bStatus, evaluate_gate2};
use m0_gpui_bench::hex_view::{
    HEX_BYTES_PER_ROW, HEX_PAGE_SIZE, HEX_REASSEMBLED_BYTES, HEX_TOTAL_BYTES, HEX_TOTAL_PAGES,
    HEX_TOTAL_ROWS, HexDataSource, PagedHexView,
};
use m0_gpui_bench::packet_store::{
    ChunkLookup, PacketChunkCache, SLAB_CACHE_SLOTS, compress_chunk_slab, decompress_chunk_slab,
};
use m0_gpui_bench::protocol_tree::{LazyProtocolTree, TREE_TOTAL_NODES};
use m0_gpui_bench::text_cache::{
    BoundedStyledLru, FontKey, MAX_CELL_DISPLAY_BYTES, StyleMetaKey, truncate_utf8_boundary,
};
use m0_gpui_bench::ui::{SharedUiState, hex_row_highlight_char_spans, tree_row_hit_x_in_content};

#[test]
fn test_60m_row_addressing_precision_and_zero_drift() {
    let landmarks = [0u64, 1_000_000, 30_000_000, 59_999_999];
    // Offsets inside one row, up to its last whole pixel, derived from the row height.
    let subpixels = [
        0.0_f64,
        1.0,
        (DEFAULT_ROW_HEIGHT_PX / 3.0).floor(),
        (DEFAULT_ROW_HEIGHT_PX * 2.0 / 3.0).floor(),
        DEFAULT_ROW_HEIGHT_PX - 1.0,
    ];

    for &row in &landmarks {
        let expected_chunk = (row / CHUNK_ROWS as u64) as u32;
        let expected_local = (row % CHUNK_ROWS as u64) as u32;

        for &sub in &subpixels {
            let scroll_y = row_to_scroll_y(row, DEFAULT_ROW_HEIGHT_PX) + sub;
            let addr = map_scroll_y(scroll_y, DEFAULT_ROW_HEIGHT_PX, TOTAL_ROWS, CHUNK_ROWS);

            assert_eq!(addr.global_first_row, row, "row mismatch at {row} +{sub}");
            assert_eq!(addr.chunk_index, expected_chunk);
            assert_eq!(addr.first_local_row, expected_local);

            let expected_sub_f32 = if sub == 0.0 { 0.0 } else { -(sub as f32) };
            let drift = (addr.subpixel_y - expected_sub_f32).abs();
            assert!(
                drift < 1e-4,
                "subpixel drift {drift} too large at row {row} sub {sub}: got {}",
                addr.subpixel_y
            );
        }
    }

    // Verify naive f32 loses precision at 59_999_999 * DEFAULT_ROW_HEIGHT_PX (~1.2e9), proving why u64/f64 is required.
    let naive_f32 = (59_999_999.0_f64 * DEFAULT_ROW_HEIGHT_PX) as f32;
    let naive_plus_half = ((59_999_999.0_f64 * DEFAULT_ROW_HEIGHT_PX) + 0.5) as f32;
    assert_eq!(
        naive_f32, naive_plus_half,
        "f32 collapses 0.5px steps at 60M rows"
    );
}

#[test]
fn test_fractional_dpi_integer_physical_snapping() {
    let scale_factors = [1.0_f32, 1.25, 1.5, 1.75, 2.0];
    let landmarks = [0u64, 1_000, 1_000_000, 30_000_000, 59_999_999];

    for &sf in &scale_factors {
        let eff_h = effective_row_height_px(DEFAULT_ROW_HEIGHT_PX, sf);
        for &row in &landmarks {
            let exact_scroll = row_to_scroll_y_dpi(row, DEFAULT_ROW_HEIGHT_PX, sf);
            let addr = map_scroll_y_dpi(
                exact_scroll,
                DEFAULT_ROW_HEIGHT_PX,
                sf,
                TOTAL_ROWS,
                CHUNK_ROWS,
            );
            assert_eq!(
                addr.global_first_row, row,
                "row mismatch at sf={sf} row={row}"
            );
            assert_eq!(
                addr.subpixel_y, 0.0,
                "exact row origin must have zero subpixel offset at sf={sf} row={row}"
            );
            assert!(
                (addr.effective_row_height_px - eff_h).abs() < 1e-6,
                "effective_row_height_px mismatch at sf={sf}"
            );

            // Check fractional physical-pixel offset inside row
            if row < TOTAL_ROWS - 1 {
                let half_row_scroll = exact_scroll + (eff_h as f64) * 0.5;
                let sub_addr = map_scroll_y_dpi(
                    half_row_scroll,
                    DEFAULT_ROW_HEIGHT_PX,
                    sf,
                    TOTAL_ROWS,
                    CHUNK_ROWS,
                );
                assert_eq!(sub_addr.global_first_row, row);
                assert!(
                    sub_addr.subpixel_y <= 0.0 && sub_addr.subpixel_y > -sub_addr.effective_row_height_px,
                    "subpixel_y {} out of (-{}, 0.0] at sf={sf} row={row}",
                    sub_addr.subpixel_y,
                    sub_addr.effective_row_height_px
                );
            }
        }
    }

    // Specific contract check: row = 1000 at 125% DPI (1.25) -> global_first_row == 1000, subpixel_y == 0.0
    let scroll_1000 = row_to_scroll_y_dpi(1000, DEFAULT_ROW_HEIGHT_PX, 1.25);
    let addr_1000 = map_scroll_y_dpi(
        scroll_1000,
        DEFAULT_ROW_HEIGHT_PX,
        1.25,
        TOTAL_ROWS,
        CHUNK_ROWS,
    );
    assert_eq!(addr_1000.global_first_row, 1000);
    assert_eq!(addr_1000.subpixel_y, 0.0);
    assert_eq!(addr_1000.row_height_phys, (DEFAULT_ROW_HEIGHT_PX * 1.25).round() as u64);
}

#[test]
fn test_lz4_chunk_roundtrip_and_4slot_async_prefetch() {
    assert_eq!(SLAB_CACHE_SLOTS, 4);

    // 1. Real lz4_flex roundtrip on chunk 0, ~15M, ~30M, and final partial chunk 14648
    let last_chunk = total_chunks(TOTAL_ROWS, CHUNK_ROWS) - 1;
    assert_eq!(last_chunk, 14648);

    for &chunk_idx in &[0u32, 3662, 7324, last_chunk] {
        let compressed = compress_chunk_slab(chunk_idx, TOTAL_ROWS, CHUNK_ROWS);
        assert!(compressed.len() > 16);
        let decoded = decompress_chunk_slab(&compressed).expect("lz4 decompress");
        assert_eq!(decoded.chunk_index, chunk_idx);
        if chunk_idx == last_chunk {
            assert_eq!(decoded.rows.len(), 1792);
            assert_eq!(decoded.rows.last().unwrap().frame_no, TOTAL_ROWS);
        } else {
            assert_eq!(decoded.rows.len(), CHUNK_ROWS as usize);
            assert_eq!(
                decoded.rows[0].frame_no,
                (chunk_idx as u64) * (CHUNK_ROWS as u64) + 1
            );
        }
    }

    // 2. Non-blocking miss handling, coalesced wake(), & 4-slot async prefetch verification
    let cache = PacketChunkCache::new(TOTAL_ROWS, CHUNK_ROWS);
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wc = wake_count.clone();
    cache.set_wake_callback(Arc::new(move || {
        wc.fetch_add(1, Ordering::Relaxed);
    }));

    // Warp to ~30M (chunk 7324): lookup must return Miss immediately without blocking
    let t0 = Instant::now();
    match cache.lookup_chunk_nonblocking(7324) {
        ChunkLookup::Miss => {}
        ChunkLookup::Hit { .. } => panic!("cold chunk 7324 should miss"),
    }
    let miss_elapsed = t0.elapsed();
    assert!(
        miss_elapsed.as_millis() < 5,
        "non-blocking miss took too long: {miss_elapsed:?}"
    );

    // Wait for background LZ4 worker to finish decompressing 7324 + prefetching 7325
    // Coalesced wake() fires once per completed request batch.
    cache.wait_idle();
    assert_eq!(
        wake_count.load(Ordering::Relaxed),
        1,
        "expected coalesced single wake per batch"
    );

    match cache.lookup_chunk_nonblocking(7324) {
        ChunkLookup::Hit {
            chunk,
            from_prefetch,
        } => {
            assert_eq!(chunk.chunk_index, 7324);
            assert!(!from_prefetch);
            assert_eq!(chunk.rows[0].frame_no, 7324 * (CHUNK_ROWS as u64) + 1);
        }
        ChunkLookup::Miss => panic!("chunk 7324 should be cached after wait_idle"),
    }

    // Next sequential chunk 7325 must be a PREFETCH HIT!
    match cache.lookup_chunk_nonblocking(7325) {
        ChunkLookup::Hit {
            chunk,
            from_prefetch,
        } => {
            assert_eq!(chunk.chunk_index, 7325);
            assert!(
                from_prefetch,
                "chunk 7325 should be served as a prefetch hit"
            );
        }
        ChunkLookup::Miss => panic!("chunk 7325 should have been prefetched"),
    }

    cache.wait_idle();
    let tel = cache.telemetry();
    assert_eq!(tel.cache_misses, 1);
    assert_eq!(tel.prefetch_hits, 1);
    assert!(tel.lz4_blocks_decompressed >= 3);
}

#[test]
fn test_chunk_boundary_straddling_viewport_zero_livelock() {
    // Viewport straddling rows 4090..4120 spans chunk 0 and chunk 1.
    let first_chunk = (4090 / CHUNK_ROWS as u64) as u32; // 0
    let last_chunk = (4120 / CHUNK_ROWS as u64) as u32; // 1
    assert_eq!(first_chunk, 0);
    assert_eq!(last_chunk, 1);

    let cache = PacketChunkCache::new(TOTAL_ROWS, CHUNK_ROWS);
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wc = wake_count.clone();
    cache.set_wake_callback(Arc::new(move || {
        wc.fetch_add(1, Ordering::Relaxed);
    }));

    // Initial cold viewport lookup: misses chunks 0 & 1 and requests them + prefetch chunk 2.
    let initial = cache.lookup_viewport_chunks_nonblocking(first_chunk, last_chunk, 1);
    assert_eq!(initial.len(), 2);
    assert!(initial[0].is_none() && initial[1].is_none());

    cache.wait_idle();
    let wakes_after_initial = wake_count.load(Ordering::Relaxed);
    assert_eq!(wakes_after_initial, 1);
    let tel_after_initial = cache.telemetry();
    let blocks_initial = tel_after_initial.lz4_blocks_decompressed;
    let misses_initial = tel_after_initial.cache_misses;
    assert_eq!(misses_initial, 2);
    assert_eq!(blocks_initial, 3); // chunk 0, chunk 1, and prefetch chunk 2

    // Across 50 idle frames straddling chunk 0 & chunk 1:
    // ZERO misses, ZERO extra decompressions, ZERO livelock wake storms!
    for frame in 0..50 {
        let chunks = cache.lookup_viewport_chunks_nonblocking(first_chunk, last_chunk, 1);
        assert_eq!(chunks.len(), 2);
        let c0 = chunks[0]
            .as_ref()
            .unwrap_or_else(|| panic!("chunk 0 missing on idle frame {frame}"));
        let c1 = chunks[1]
            .as_ref()
            .unwrap_or_else(|| panic!("chunk 1 missing on idle frame {frame}"));
        assert_eq!(c0.chunk_index, 0);
        assert_eq!(c1.chunk_index, 1);
    }

    cache.wait_idle();
    let tel_after_50 = cache.telemetry();
    assert_eq!(
        tel_after_50.cache_misses, misses_initial,
        "chunk-boundary viewport must have 0 misses across 50 idle frames"
    );
    assert_eq!(
        tel_after_50.lz4_blocks_decompressed, blocks_initial,
        "chunk-boundary viewport must have 0 extra decompressions across 50 idle frames"
    );
    assert_eq!(
        wake_count.load(Ordering::Relaxed),
        wakes_after_initial,
        "chunk-boundary viewport must have 0 wake storms across 50 idle frames"
    );
    assert_eq!(tel_after_50.cache_hits, 100);
}

#[test]
fn test_truncate_utf8_boundary_2048_bytes() {
    assert_eq!(MAX_CELL_DISPLAY_BYTES, 2048);

    // 1. Place a 3-byte char ('⚠' = 0xE2 0x9A 0xA0) straddling byte 2048 (bytes 2047..2050).
    let mut s3 = "a".repeat(2047);
    s3.push('⚠');
    s3.push_str("tail");
    let t3 = truncate_utf8_boundary(&s3, MAX_CELL_DISPLAY_BYTES);
    assert_eq!(t3.len(), 2047);
    assert!(std::str::from_utf8(t3.as_bytes()).is_ok());

    // 2. Place a 4-byte char ('🦀' = 4 bytes) straddling byte 2048 (bytes 2046..2050).
    let mut s4 = "b".repeat(2046);
    s4.push('🦀');
    s4.push_str("xyz");
    let t4 = truncate_utf8_boundary(&s4, MAX_CELL_DISPLAY_BYTES);
    assert_eq!(t4.len(), 2046);
    assert!(std::str::from_utf8(t4.as_bytes()).is_ok());

    // 3. Exact boundary fit at 2048 bytes.
    let mut s_exact = "c".repeat(2045);
    s_exact.push('⚠'); // bytes 2045..2048
    s_exact.push_str("overflow");
    let t_exact = truncate_utf8_boundary(&s_exact, MAX_CELL_DISPLAY_BYTES);
    assert_eq!(t_exact.len(), 2048);
    assert!(t_exact.ends_with('⚠'));
}

#[test]
fn test_lazy_protocol_tree_depth0_and_100k_log_k_lookup() {
    let mut tree = LazyProtocolTree::new(1);
    assert_eq!(tree.allocated_nodes(), 5, "new() must allocate only 5 depth-0 roots");
    assert_eq!(tree.visible_row_count(), 5);

    // Selecting another frame keeps only the 5 depth-0 roots allocated.
    tree.toggle_expand(0);
    assert_eq!(tree.allocated_nodes(), 15);
    tree.set_selected_frame(42);
    assert_eq!(
        tree.allocated_nodes(),
        5,
        "set_selected_frame() must reset to 5 depth-0 roots"
    );
    assert_eq!(tree.visible_row_count(), 5);

    // Lazy materialization on toggle_expand of AppRoot (id 4): exposes 10 AppGroup children
    assert!(tree.toggle_expand(4));
    assert_eq!(tree.allocated_nodes(), 15);
    assert_eq!(tree.visible_row_count(), 15);

    // Expand all 100,000 nodes via expand_stress_100k()
    tree.expand_stress_100k();
    assert!(tree.allocated_nodes() >= TREE_TOTAL_NODES);
    assert_eq!(tree.allocated_nodes(), TREE_TOTAL_NODES);
    assert_eq!(tree.visible_row_count(), TREE_TOTAL_NODES);

    // Verify visible-row mapping across the full 100k range
    let r0 = tree.node_at_visible_row(0).unwrap();
    assert_eq!(r0.node_id, 0);
    let r_mid = tree.node_at_visible_row(50_000).unwrap();
    assert!(r_mid.depth >= 3);
    let r_last = tree.node_at_visible_row(TREE_TOTAL_NODES - 1).unwrap();
    assert_eq!(r_last.depth, 4);

    // Verify O(depth * log K) binary-search descent on a 50,000-child flat node
    let flat_tree = LazyProtocolTree::new_flat_stress(1, 50_000);
    assert_eq!(flat_tree.visible_row_count(), 50_005);
    let t_start = Instant::now();
    for probe in [5usize, 12_345, 25_000, 49_999, 50_004] {
        let hit = flat_tree.node_at_visible_row(probe).unwrap();
        assert_eq!(hit.depth, 1);
    }
    assert!(
        t_start.elapsed().as_micros() < 500,
        "O(depth * log K) lookup over 50k flat children took too long"
    );
}

#[test]
fn test_paged_hex_view_async_4kib_paging_over_16mib_and_tabs() {
    assert_eq!(HEX_TOTAL_BYTES, 16 * 1024 * 1024);
    assert_eq!(HEX_REASSEMBLED_BYTES, 64 * 1024);
    assert_eq!(HEX_PAGE_SIZE, 4096);
    assert_eq!(HEX_TOTAL_PAGES, 4096);

    let mut hex = PagedHexView::new(42);
    assert_eq!(hex.data_source(), HexDataSource::Frame);
    assert_eq!(hex.resident_page_count(), 0);

    let row_8mb = (8 * 1024 * 1024) / HEX_BYTES_PER_ROW;

    // Cold non-blocking reads must immediately return None and enqueue async loads
    let t0 = Instant::now();
    assert!(hex.read_row_nonblocking(0).is_none());
    assert!(hex.read_row_nonblocking(row_8mb).is_none());
    assert!(hex.read_row_nonblocking(HEX_TOTAL_ROWS - 1).is_none());
    assert!(
        t0.elapsed().as_millis() < 5,
        "async hex read_row_nonblocking must not block"
    );

    hex.wait_idle();

    assert_eq!(hex.resident_page_count(), 3);
    assert_eq!(hex.pages_loaded_total(), 3);
    assert_eq!(hex.page_misses(), 3);
    assert_eq!(hex.resident_page_indices(), vec![0, 2048, 4095]);

    // Subsequent reads inside page 2048 must hit cache synchronously
    assert!(hex.read_row_nonblocking(row_8mb + 1).is_some());
    assert!(hex.read_row_nonblocking(row_8mb + 200).is_some());
    assert_eq!(hex.pages_loaded_total(), 3);
    assert_eq!(hex.page_hits(), 2);

    // Bounded O(1) LRU eviction keeps resident pages <= capacity (32)
    for p in 0..50 {
        let row = p * (HEX_PAGE_SIZE / HEX_BYTES_PER_ROW);
        if hex.read_row_nonblocking(row).is_none() {
            hex.wait_idle();
            assert!(
                hex.read_row_nonblocking(row).is_some(),
                "page {p} must be resident after wait_idle"
            );
        }
    }
    hex.wait_idle();
    assert!(hex.resident_page_count() <= 32);
    assert_eq!(hex.resident_page_count(), 32);

    // Switch to Reassembled (64 KiB) tab -> resets generation and exposes 64 KiB space
    hex.set_data_source(HexDataSource::Reassembled);
    assert_eq!(hex.data_source(), HexDataSource::Reassembled);
    assert_eq!(hex.total_bytes(), HEX_REASSEMBLED_BYTES);
    assert_eq!(hex.total_pages(), 16);
    assert_eq!(hex.resident_page_count(), 0);
    assert!(hex.read_row_nonblocking(0).is_none());
    hex.wait_idle();
    assert!(hex.read_row_nonblocking(0).is_some());
    assert_eq!(hex.resident_page_count(), 1);
}

#[test]
fn test_bench_stats_percentiles() {
    let samples: Vec<u64> = (1..=100).map(|v| v * 100_000).collect(); // 0.1ms .. 10.0ms
    let stats = FrameStats::from_nanos(&samples).unwrap();
    assert_eq!(stats.count, 100);
    assert!((stats.min_ms - 0.1).abs() < 1e-6);
    assert!((stats.median_ms - 5.05).abs() < 1e-6);
    assert!((stats.p95_ms - 9.6).abs() < 0.15);
    assert!((stats.p99_ms - 10.0).abs() < 0.15);
    assert!((stats.max_ms - 10.0).abs() < 1e-6);

    // Verify u128 median midpoint does not overflow for large u64 values
    let huge = [u64::MAX - 2, u64::MAX];
    let huge_stats = FrameStats::from_nanos(&huge).unwrap();
    assert!((huge_stats.median_ms - ((u64::MAX - 1) as f64) / 1_000_000.0).abs() < 1.0);
}

#[test]
fn test_evaluate_gate2_dual_gate_logic() {
    let cpu_fast = FrameStats {
        count: 300,
        min_ms: 1.7,
        median_ms: 2.3,
        p95_ms: 3.5,
        p99_ms: 4.2,
        max_ms: 5.1,
        mean_ms: 2.5,
    };
    let cpu_slow = FrameStats {
        count: 300,
        min_ms: 4.0,
        median_ms: 8.8,
        p95_ms: 10.2,
        p99_ms: 11.0,
        max_ms: 12.0,
        mean_ms: 8.9,
    };
    let full_xvfb_slow = FrameStats {
        count: 300,
        min_ms: 31.9,
        median_ms: 48.0,
        p95_ms: 48.1,
        p99_ms: 63.9,
        max_ms: 64.0,
        mean_ms: 47.8,
    };
    let full_hw_120hz_fast = FrameStats {
        count: 300,
        min_ms: 3.2,
        median_ms: 6.1,
        p95_ms: 7.9,
        p99_ms: 8.2,
        max_ms: 8.4,
        mean_ms: 6.2,
    };

    let eval_headless = evaluate_gate2(&cpu_fast, &full_xvfb_slow, false, false);
    assert!(eval_headless.gate_2a_pass);
    assert_eq!(
        eval_headless.gate_2b_status,
        Gate2bStatus::DeferredToNativeWindowsGpu
    );
    assert!(eval_headless.overall_pass);

    let eval_enforced = evaluate_gate2(&cpu_fast, &full_xvfb_slow, true, false);
    assert!(eval_enforced.gate_2a_pass);
    assert_eq!(eval_enforced.gate_2b_status, Gate2bStatus::Fail);
    assert!(!eval_enforced.overall_pass);

    let eval_windows = evaluate_gate2(&cpu_fast, &full_xvfb_slow, false, true);
    assert!(eval_windows.gate_2a_pass);
    assert_eq!(eval_windows.gate_2b_status, Gate2bStatus::Fail);
    assert!(!eval_windows.overall_pass);

    let eval_cpu_fail = evaluate_gate2(&cpu_slow, &full_xvfb_slow, false, false);
    assert!(!eval_cpu_fail.gate_2a_pass);
    assert_eq!(
        eval_cpu_fail.gate_2b_status,
        Gate2bStatus::DeferredToNativeWindowsGpu
    );
    assert!(!eval_cpu_fail.overall_pass);

    let eval_both_pass = evaluate_gate2(&cpu_fast, &full_hw_120hz_fast, true, true);
    assert!(eval_both_pass.gate_2a_pass);
    assert_eq!(eval_both_pass.gate_2b_status, Gate2bStatus::Pass);
    assert!(eval_both_pass.overall_pass);
}

#[test]
fn test_bounded_styled_lru_empty_bucket_pruning_and_font_key() {
    let mut lru: BoundedStyledLru<usize> = BoundedStyledLru::new(16);
    assert_eq!(lru.capacity(), 16);

    // Insert 500 entries with unique StyleMetaKeys (varying color + FontKey weight/style/features).
    for i in 0..500u32 {
        let meta = StyleMetaKey {
            style_id: (i % 4) as u8,
            font: FontKey {
                family: if i % 2 == 0 {
                    "DejaVu Sans Mono".into()
                } else {
                    "DejaVu Sans".into()
                },
                weight: FontWeight(400.0 + ((i % 3) as f32) * 100.0),
                style: if i % 5 == 0 {
                    FontStyle::Italic
                } else {
                    FontStyle::Normal
                },
                features: if i % 7 == 0 {
                    FontFeatures::disable_ligatures()
                } else {
                    FontFeatures::default()
                },
                fallbacks: None,
            },
            font_size_bits: 12.0_f32.to_bits(),
            color_rgba_u32: i,
            scale_factor_bits: 1.0_f32.to_bits(),
        };
        let text = format!("item-{i}");
        let v = *lru.get_or_insert_with(meta, &text, || i as usize);
        assert_eq!(v, i as usize);
        assert!(
            lru.bucket_count() <= 16,
            "empty buckets leaked: bucket_count={} at step {i}",
            lru.bucket_count()
        );
    }

    assert_eq!(lru.len(), 16);
    assert!(lru.bucket_count() <= 16);
    assert_eq!(lru.misses, 500);

    // Distinct FontWeight / FontStyle must not collide on the same text.
    let mut font_lru: BoundedStyledLru<&'static str> = BoundedStyledLru::new(16);
    let k_regular = StyleMetaKey {
        style_id: 0,
        font: FontKey {
            family: "DejaVu Sans Mono".into(),
            weight: FontWeight(400.0),
            style: FontStyle::Normal,
            features: FontFeatures::default(),
            fallbacks: None,
        },
        font_size_bits: 12.0_f32.to_bits(),
        color_rgba_u32: 0xFFFF_FFFF,
        scale_factor_bits: 1.0_f32.to_bits(),
    };
    let mut k_bold = k_regular.clone();
    k_bold.font.weight = FontWeight(700.0);
    let mut k_italic = k_regular.clone();
    k_italic.font.style = FontStyle::Italic;

    assert_eq!(
        *font_lru.get_or_insert_with(k_regular.clone(), "TCP", || "regular"),
        "regular"
    );
    assert_eq!(
        *font_lru.get_or_insert_with(k_bold.clone(), "TCP", || "bold"),
        "bold"
    );
    assert_eq!(
        *font_lru.get_or_insert_with(k_italic.clone(), "TCP", || "italic"),
        "italic"
    );
    assert_eq!(font_lru.misses, 3);
    assert_eq!(
        *font_lru.get_or_insert_with(k_regular, "TCP", || "should-hit"),
        "regular"
    );
    assert_eq!(
        *font_lru.get_or_insert_with(k_bold, "TCP", || "should-hit"),
        "bold"
    );
    assert_eq!(
        *font_lru.get_or_insert_with(k_italic, "TCP", || "should-hit"),
        "italic"
    );
    assert_eq!(font_lru.hits, 3);
}

#[test]
fn test_same_frame_selection_preserves_expanded_protocol_tree() {
    let mut tree = LazyProtocolTree::new(7);
    assert_eq!(tree.visible_row_count(), 5);
    assert!(tree.toggle_expand(0));
    assert!(tree.toggle_expand(4));
    let vis_before = tree.visible_row_count();
    let alloc_before = tree.allocated_nodes();
    assert!(vis_before > 5);
    assert!(alloc_before > 5);

    // Re-selecting the same frame must preserve expanded nodes & visible rows.
    tree.set_selected_frame(7);
    assert_eq!(tree.visible_row_count(), vis_before);
    assert_eq!(tree.allocated_nodes(), alloc_before);

    // Selecting a different frame resets back to 5 depth-0 roots.
    tree.set_selected_frame(8);
    assert_eq!(tree.visible_row_count(), 5);
    assert_eq!(tree.allocated_nodes(), 5);
}

#[test]
fn test_scale_factor_sanitization_infinity_nan_and_fractional() {
    assert_eq!(sanitize_scale_factor(f32::INFINITY), 1.0);
    assert_eq!(sanitize_scale_factor(f32::NEG_INFINITY), 1.0);
    assert_eq!(sanitize_scale_factor(f32::NAN), 1.0);
    assert_eq!(sanitize_scale_factor(0.0), 0.25);
    assert_eq!(sanitize_scale_factor(-1.0), 0.25);
    assert_eq!(sanitize_scale_factor(1.333), 1.333);
    assert_eq!(sanitize_scale_factor(1.25), 1.25);

    for &sf in &[f32::INFINITY, f32::NAN, 0.0_f32, -1.0_f32, 1.333_f32, 1.25_f32] {
        let max_y = max_scroll_y_dpi(TOTAL_ROWS, 500.0, DEFAULT_ROW_HEIGHT_PX, sf);
        assert!(
            max_y.is_finite() && max_y > 1_000_000_000.0,
            "max_scroll_y_dpi collapsed at sf={sf}: {max_y}"
        );
        let addr_end = map_scroll_y_dpi(max_y, DEFAULT_ROW_HEIGHT_PX, sf, TOTAL_ROWS, CHUNK_ROWS);
        assert!(addr_end.global_first_row > 59_000_000);
        assert!(addr_end.effective_row_height_px.is_finite() && addr_end.effective_row_height_px > 0.0);

        let target_row = 30_000_000u64;
        let scroll_mid = row_to_scroll_y_dpi(target_row, DEFAULT_ROW_HEIGHT_PX, sf);
        let addr_mid = map_scroll_y_dpi(
            scroll_mid,
            DEFAULT_ROW_HEIGHT_PX,
            sf,
            TOTAL_ROWS,
            CHUNK_ROWS,
        );
        assert_eq!(addr_mid.global_first_row, target_row);
    }
}

#[test]
fn test_packet_cache_contention_retry_wake_and_in_flight_dedup() {
    // 1. lookup_chunk_nonblocking shares in_flight guards: two calls on cold chunk queue 1 decompression.
    let cache = Arc::new(PacketChunkCache::new(TOTAL_ROWS, CHUNK_ROWS));
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wc = wake_count.clone();
    cache.set_wake_callback(Arc::new(move || {
        wc.fetch_add(1, Ordering::SeqCst);
    }));

    assert!(matches!(cache.lookup_chunk_nonblocking(500), ChunkLookup::Miss));
    assert!(matches!(cache.lookup_chunk_nonblocking(500), ChunkLookup::Miss));
    cache.wait_idle();
    let tel = cache.telemetry();
    // Chunk 500 + prefetch chunk 501 => exactly 2 blocks (not 3 or 4).
    assert_eq!(tel.lz4_blocks_decompressed, 2);

    // 2. Contention retry: hold the single cache mutex while UI calls lookup_viewport_chunks_into.
    let wakes_before = wake_count.load(Ordering::SeqCst);
    let cache_for_thread = cache.clone();
    cache.with_locked_state_for_test(|| {
        let handle = std::thread::spawn(move || {
            let mut out = Vec::new();
            cache_for_thread.lookup_viewport_chunks_into(600, 600, 1, &mut out);
            assert_eq!(out.len(), 1);
            assert!(out[0].is_none());
        });
        handle.join().unwrap();
        assert!(
            cache.ui_retry_requested(),
            "failed try_lock() must set ui_retry_requested"
        );
    });

    cache.wait_idle();
    assert!(
        !cache.ui_retry_requested(),
        "worker must clear ui_retry_requested after waking UI"
    );
    assert!(
        wake_count.load(Ordering::SeqCst) > wakes_before,
        "worker must fire wake() when ui_retry_requested was set"
    );
}

#[test]
fn test_hex_view_contention_retry_wake_resident_count_and_reassembled_clamp() {
    let hex = Arc::new(PagedHexView::new(9));
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wc = wake_count.clone();
    hex.set_wake_callback(Arc::new(move || {
        wc.fetch_add(1, Ordering::SeqCst);
    }));

    // Load page 0 so resident_page_count() == 1.
    assert!(hex.read_row_nonblocking(0).is_none());
    hex.wait_idle();
    assert_eq!(hex.resident_page_count(), 1);

    // Hold lock: resident_page_count() must NOT transiently drop to 0, and failed try_lock() sets ui_retry_requested.
    let wakes_before = wake_count.load(Ordering::SeqCst);
    let hex_for_thread = hex.clone();
    hex.with_locked_state_for_test(|| {
        assert_eq!(hex.resident_page_count(), 1);
        let handle = std::thread::spawn(move || {
            assert!(hex_for_thread.read_row_nonblocking(0).is_none());
        });
        handle.join().unwrap();
        assert!(
            hex.ui_retry_requested(),
            "failed hex try_lock() must set ui_retry_requested"
        );
    });

    hex.wait_idle();
    assert!(!hex.ui_retry_requested());
    assert!(wake_count.load(Ordering::SeqCst) > wakes_before);

    // Reassembled (64 KiB) highlight clamping
    let mut hex_mut = PagedHexView::new(11);
    hex_mut.set_data_source(HexDataSource::Reassembled);
    hex_mut.set_highlight(Some((65_500, 100)));
    assert_eq!(hex_mut.highlight_range, Some((65_500, 36)));
    hex_mut.set_highlight(Some((100_000, 32)));
    assert_eq!(hex_mut.highlight_range, None);
}

#[test]
fn test_lost_wakeup_stress_1000_packet_cache_and_hex_view() {
    const ITERS: usize = 1000;
    let timeout = Duration::from_secs(2);

    // 1. PacketChunkCache 1,000-iteration sticky-permit park/unpark stress test
    {
        let cache = Arc::new(PacketChunkCache::new(TOTAL_ROWS, CHUNK_ROWS));
        let wake_signal = Arc::new((Mutex::new(0usize), Condvar::new()));
        let ws = wake_signal.clone();
        cache.set_wake_callback(Arc::new(move || {
            let (lock, cv) = &*ws;
            let mut count = lock.lock().unwrap();
            *count += 1;
            cv.notify_all();
        }));

        let enter_bar = Arc::new(Barrier::new(2));
        let exit_bar = Arc::new(Barrier::new(2));
        let cache_t = cache.clone();
        let eb_t = enter_bar.clone();
        let xb_t = exit_bar.clone();

        let contender = std::thread::spawn(move || {
            let mut out = Vec::new();
            for iter in 0..ITERS {
                eb_t.wait();
                if iter % 2 == 0 {
                    cache_t.lookup_viewport_chunks_into(600, 600, 1, &mut out);
                    assert_eq!(out.len(), 1);
                    assert!(out[0].is_none());
                } else {
                    assert!(matches!(
                        cache_t.lookup_chunk_nonblocking(600),
                        ChunkLookup::Miss
                    ));
                }
                xb_t.wait();
            }
        });

        for iter in 0..ITERS {
            if iter % 50 == 0 {
                let cold_chunk = 1000 + (iter as u32 / 50);
                let _ = cache.lookup_chunk_nonblocking(cold_chunk);
            }

            let target_wakes = {
                let (lock, _) = &*wake_signal;
                *lock.lock().unwrap() + 1
            };

            cache.with_locked_state_for_test(|| {
                enter_bar.wait();
                exit_bar.wait();
                assert!(
                    cache.ui_retry_requested(),
                    "PacketChunkCache iter {iter}: failed try_lock must set ui_retry_requested"
                );
            });

            let (lock, cv) = &*wake_signal;
            let mut guard = lock.lock().unwrap();
            let deadline = Instant::now() + timeout;
            while *guard < target_wakes {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "LOST WAKEUP in PacketChunkCache at iteration {iter}: wakes={}, target={target_wakes}",
                    *guard
                );
                let (g, res) = cv.wait_timeout(guard, rem).unwrap();
                guard = g;
                assert!(
                    !res.timed_out() || *guard >= target_wakes,
                    "LOST WAKEUP (timeout) in PacketChunkCache at iteration {iter}: wakes={}, target={target_wakes}",
                    *guard
                );
            }
            drop(guard);

            // Wait boundedly for worker to finish clearing retry flag before next iteration
            let retry_deadline = Instant::now() + timeout;
            while cache.ui_retry_requested() {
                assert!(
                    Instant::now() < retry_deadline,
                    "ui_retry_requested remained true at PacketChunkCache iter {iter}"
                );
                std::thread::yield_now();
            }
        }

        contender.join().unwrap();
        cache.wait_idle();
        assert!(!cache.ui_retry_requested());
    }

    // 2. PagedHexView 1,000-iteration sticky-permit park/unpark stress test
    {
        let hex = Arc::new(PagedHexView::new(77));
        let wake_signal = Arc::new((Mutex::new(0usize), Condvar::new()));
        let ws = wake_signal.clone();
        hex.set_wake_callback(Arc::new(move || {
            let (lock, cv) = &*ws;
            let mut count = lock.lock().unwrap();
            *count += 1;
            cv.notify_all();
        }));

        let enter_bar = Arc::new(Barrier::new(2));
        let exit_bar = Arc::new(Barrier::new(2));
        let hex_t = hex.clone();
        let eb_t = enter_bar.clone();
        let xb_t = exit_bar.clone();

        let contender = std::thread::spawn(move || {
            for _ in 0..ITERS {
                eb_t.wait();
                assert!(hex_t.read_row_nonblocking(0).is_none());
                xb_t.wait();
            }
        });

        for iter in 0..ITERS {
            if iter % 50 == 0 {
                let row = (10 + iter / 50) * (HEX_PAGE_SIZE / HEX_BYTES_PER_ROW);
                let _ = hex.read_row_nonblocking(row);
            }

            let target_wakes = {
                let (lock, _) = &*wake_signal;
                *lock.lock().unwrap() + 1
            };

            hex.with_locked_state_for_test(|| {
                enter_bar.wait();
                exit_bar.wait();
                assert!(
                    hex.ui_retry_requested(),
                    "PagedHexView iter {iter}: failed try_lock must set ui_retry_requested"
                );
            });

            let (lock, cv) = &*wake_signal;
            let mut guard = lock.lock().unwrap();
            let deadline = Instant::now() + timeout;
            while *guard < target_wakes {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "LOST WAKEUP in PagedHexView at iteration {iter}: wakes={}, target={target_wakes}",
                    *guard
                );
                let (g, res) = cv.wait_timeout(guard, rem).unwrap();
                guard = g;
                assert!(
                    !res.timed_out() || *guard >= target_wakes,
                    "LOST WAKEUP (timeout) in PagedHexView at iteration {iter}: wakes={}, target={target_wakes}",
                    *guard
                );
            }
            drop(guard);

            let retry_deadline = Instant::now() + timeout;
            while hex.ui_retry_requested() {
                assert!(
                    Instant::now() < retry_deadline,
                    "ui_retry_requested remained true at PagedHexView iter {iter}"
                );
                std::thread::yield_now();
            }
        }

        contender.join().unwrap();
        hex.wait_idle();
        assert!(!hex.ui_retry_requested());
    }
}

#[test]
fn test_font_key_fallbacks_distinct_cache_keys() {
    let f_none = Font {
        family: "DejaVu Sans Mono".into(),
        features: FontFeatures::default(),
        fallbacks: None,
        weight: FontWeight(400.0),
        style: FontStyle::Normal,
    };
    let f_noto = Font {
        fallbacks: Some(FontFallbacks::from_fonts(vec!["Noto Sans Mono".into()])),
        ..f_none.clone()
    };
    let f_liberation = Font {
        fallbacks: Some(FontFallbacks::from_fonts(vec!["Liberation Mono".into()])),
        ..f_none.clone()
    };

    let fk_none = FontKey::from(&f_none);
    let fk_noto = FontKey::from(&f_noto);
    let fk_lib = FontKey::from(&f_liberation);
    assert_ne!(fk_none, fk_noto);
    assert_ne!(fk_noto, fk_lib);
    assert_ne!(fk_none, fk_lib);

    let mut lru: BoundedStyledLru<&'static str> = BoundedStyledLru::new(16);
    let mk_meta = |fk: FontKey| StyleMetaKey {
        style_id: 0,
        font: fk,
        font_size_bits: 12.0_f32.to_bits(),
        color_rgba_u32: 0xFFFF_FFFF,
        scale_factor_bits: 1.0_f32.to_bits(),
    };

    assert_eq!(
        *lru.get_or_insert_with(mk_meta(fk_none.clone()), "TCP", || "none"),
        "none"
    );
    assert_eq!(
        *lru.get_or_insert_with(mk_meta(fk_noto.clone()), "TCP", || "noto"),
        "noto"
    );
    assert_eq!(
        *lru.get_or_insert_with(mk_meta(fk_lib.clone()), "TCP", || "liberation"),
        "liberation"
    );
    assert_eq!(lru.misses, 3);
    assert_eq!(
        *lru.get_or_insert_with(mk_meta(fk_none), "TCP", || "miss"),
        "none"
    );
    assert_eq!(
        *lru.get_or_insert_with(mk_meta(fk_noto), "TCP", || "miss"),
        "noto"
    );
    assert_eq!(
        *lru.get_or_insert_with(mk_meta(fk_lib), "TCP", || "miss"),
        "liberation"
    );
    assert_eq!(lru.hits, 3);
}

#[test]
fn test_jump_to_row_resets_hex_highlight() {
    let mut state = SharedUiState::new(false, false, 1440.0, 900.0, Arc::new(AtomicI32::new(0)));

    // Simulate user clicking a protocol field in frame 1 with a non-default byte highlight
    state.hex_view.set_highlight(Some((1234, 16)));
    assert_eq!(state.hex_view.highlight_range, Some((1234, 16)));

    // Warping to 15M must reset the protocol tree and reset hex_view.highlight_range
    state.jump_to_row(15_000_000);
    assert_eq!(state.selected_row, 15_000_000);
    assert_eq!(state.protocol_tree.selected_frame(), 15_000_001);
    assert_eq!(
        state.hex_view.highlight_range,
        state.protocol_tree.selected_byte_range()
    );
    assert_eq!(state.hex_view.highlight_range, Some((0, 66)));

    // Simulate another stale highlight and warp to final frame
    state.hex_view.set_highlight(Some((5555, 24)));
    state.jump_to_row(TOTAL_ROWS - 1);
    assert_eq!(state.selected_row, TOTAL_ROWS - 1);
    assert_eq!(
        state.hex_view.highlight_range,
        state.protocol_tree.selected_byte_range()
    );
    assert_eq!(state.hex_view.highlight_range, Some((0, 66)));
}

#[test]
fn test_l11_frame_highlight_survives_reassembled_tab_toggle() {
    let mut hex = PagedHexView::new(17);
    assert_eq!(hex.data_source(), HexDataSource::Frame);

    // 1. Completely out-of-range for Reassembled (64 KiB): [100_000, 100_064)
    hex.set_highlight(Some((100_000, 64)));
    assert_eq!(hex.highlight_range, Some((100_000, 64)));
    assert_eq!(hex.frame_highlight_range(), Some((100_000, 64)));

    hex.set_data_source(HexDataSource::Reassembled);
    assert_eq!(hex.highlight_range, None);
    assert_eq!(hex.frame_highlight_range(), Some((100_000, 64)));

    hex.set_data_source(HexDataSource::Frame);
    assert_eq!(hex.highlight_range, Some((100_000, 64)));

    // 2. Partially overlapping Reassembled boundary: [65_500, 65_600) -> clamped to [65_500, 65_536)
    hex.set_highlight(Some((65_500, 100)));
    assert_eq!(hex.highlight_range, Some((65_500, 100)));

    hex.set_data_source(HexDataSource::Reassembled);
    assert_eq!(hex.highlight_range, Some((65_500, 36)));

    hex.set_data_source(HexDataSource::Frame);
    assert_eq!(hex.highlight_range, Some((65_500, 100)));

    // 3. Setting a range while on Reassembled preserves the full Frame range too.
    hex.set_data_source(HexDataSource::Reassembled);
    hex.set_highlight(Some((120_000, 48)));
    assert_eq!(hex.highlight_range, None);
    hex.set_data_source(HexDataSource::Frame);
    assert_eq!(hex.highlight_range, Some((120_000, 48)));
}

#[test]
fn test_l12_select_row_resets_hex_highlight() {
    let mut state = SharedUiState::new(false, false, 1440.0, 900.0, Arc::new(AtomicI32::new(0)));

    // Switching rows resets any stale custom highlight to the new frame's selected_byte_range()
    state.hex_view.set_highlight(Some((4096, 32)));
    state.select_row(25);
    assert_eq!(state.selected_row, 25);
    assert_eq!(state.protocol_tree.selected_frame(), 26);
    assert_eq!(
        state.hex_view.highlight_range,
        state.protocol_tree.selected_byte_range()
    );
    assert_eq!(state.hex_view.highlight_range, Some((0, 66)));

    // When selected_byte_range() is None, select_row() must clear highlight_range to None
    state.protocol_tree.clear_selection();
    assert_eq!(state.protocol_tree.selected_byte_range(), None);
    state.hex_view.set_highlight(Some((999, 24)));
    assert_eq!(state.hex_view.highlight_range, Some((999, 24)));

    state.select_row(25);
    assert_eq!(state.hex_view.highlight_range, None);
}

#[test]
fn test_l10_scale_factor_and_tree_hex_dpi_snapping() {
    // Non-finite, zero, and negative scale factors never collapse border px to 0.0 / NaN / Inf
    for &sf in &[f32::INFINITY, f32::NEG_INFINITY, f32::NAN, 0.0, -5.0, 1.25, 1.5, 2.0, 12.0] {
        let sanitized = sanitize_scale_factor(sf);
        assert!(sanitized.is_finite());
        assert!((0.25..=8.0).contains(&sanitized));
        let phys_px = 1.0_f32 / sanitized;
        assert!(phys_px.is_finite() && phys_px >= 0.125 && phys_px <= 4.0);
    }

    // Tree (20.0 px) and Hex (19.0 px) physical-pixel snapping across fractional DPIs
    for &logical_row_h in &[20.0_f64, 19.0_f64] {
        for &sf in &[1.0_f32, 1.25, 1.333, 1.5, 1.75, 2.0, f32::INFINITY, f32::NAN] {
            let eff_h = effective_row_height_px(logical_row_h, sf);
            assert!(eff_h.is_finite() && eff_h > 0.0);
            for row in [0usize, 1, 17, 1024] {
                let scroll_px = (row as f64) * f64::from(eff_h);
                let addr = map_scroll_y_dpi(scroll_px, logical_row_h, sf, 100_000, CHUNK_ROWS);
                assert_eq!(addr.global_first_row, row as u64);
                assert_eq!(addr.subpixel_y, 0.0);
            }
        }
    }
}

#[test]
fn test_m2_m3_l9_ui_helpers() {
    // M2: drag state clear helper
    let mut state = SharedUiState::new(false, false, 1440.0, 900.0, Arc::new(AtomicI32::new(0)));
    assert!(!state.clear_drag_state());
    state.dragging_divider = Some(1);
    state.dragging_table_scrollbar = true;
    assert!(state.clear_drag_state());
    assert_eq!(state.dragging_divider, None);
    assert!(!state.dragging_table_scrollbar);
    assert!(!state.clear_drag_state());

    // L9: protocol tree 10 px scrollbar track excluded from row-click hit testing
    assert!(tree_row_hit_x_in_content(0.0, 800.0));
    assert!(tree_row_hit_x_in_content(789.5, 800.0));
    assert!(!tree_row_hit_x_in_content(790.0, 800.0));
    assert!(!tree_row_hit_x_in_content(799.0, 800.0));
    assert!(!tree_row_hit_x_in_content(-1.0, 800.0));
    assert!(!tree_row_hit_x_in_content(0.0, 10.0));

    // M3: hex highlight char spans match PagedHexView::format_row output indices
    let mut off = String::new();
    let mut hex_str = String::new();
    let mut asc_str = String::new();
    let sample = [0x12u8; 16];
    PagedHexView::format_row(0, &sample, &mut off, &mut hex_str, &mut asc_str);
    assert_eq!(hex_str.len(), 48);
    assert_eq!(asc_str.len(), 16);

    assert_eq!(hex_row_highlight_char_spans(0, 1), Some(((0, 2), (0, 1))));
    assert_eq!(hex_row_highlight_char_spans(7, 8), Some(((21, 23), (7, 8))));
    assert_eq!(hex_row_highlight_char_spans(8, 9), Some(((25, 27), (8, 9))));
    assert_eq!(hex_row_highlight_char_spans(7, 9), Some(((21, 27), (7, 9))));
    assert_eq!(hex_row_highlight_char_spans(0, 16), Some(((0, 48), (0, 16))));
    // Byte 7 is strictly before the two-space midpoint gap at 23..25
    assert_eq!(&hex_str[21..23], "12");
    assert_eq!(&hex_str[23..25], "  ");
    assert_eq!(&hex_str[25..27], "12");
}

#[test]
fn test_l4_zero_physical_pixel_drift_at_16mib_hex_bottom_fractional_dpi() {
    let total_rows: u64 = 1_048_576;
    let row: u64 = 1_048_575;
    let scale_factors = [1.0_f32, 1.25, 1.333, 1.5, 1.75, 2.0];

    for &logical_row_h in &[19.0_f64, 20.0_f64] {
        for &sf in &scale_factors {
            let eff_h = effective_row_height_px_f64(logical_row_h, sf);
            let scroll_y_px = (row as f64) * eff_h;
            let addr = map_scroll_y_dpi(scroll_y_px, logical_row_h, sf, total_rows, CHUNK_ROWS);
            assert_eq!(
                addr.global_first_row, row,
                "physical-pixel drift at row={row} logical_row_h={logical_row_h} sf={sf}: got global_first_row={} subpixel_y={}",
                addr.global_first_row, addr.subpixel_y
            );
            assert_eq!(
                addr.subpixel_y, 0.0,
                "expected zero subpixel_y at row={row} logical_row_h={logical_row_h} sf={sf}, got {}",
                addr.subpixel_y
            );
        }
    }
}

#[test]
fn test_l5_hex_row_highlight_char_spans_empty_and_valid() {
    assert_eq!(hex_row_highlight_char_spans(5, 5), None);
    assert_eq!(hex_row_highlight_char_spans(16, 16), None);
    assert_eq!(hex_row_highlight_char_spans(16, 20), None);
    assert_eq!(hex_row_highlight_char_spans(10, 8), None);

    assert_eq!(hex_row_highlight_char_spans(0, 1), Some(((0, 2), (0, 1))));
    assert_eq!(hex_row_highlight_char_spans(15, 16), Some(((46, 48), (15, 16))));
    assert_eq!(hex_row_highlight_char_spans(12, 20), Some(((37, 48), (12, 16))));
}


