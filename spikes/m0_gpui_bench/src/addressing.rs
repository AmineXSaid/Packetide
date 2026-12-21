//! Virtualized 60,000,000-row addressing with integer physical-pixel fractional DPI snapping
//! and f64 -> (chunk_index, local_row, subpixel_y) mapping.
//!
//! Never multiplies 60M rows into a single `f32` pixel coordinate; all global pixel math
//! stays in `u64` / `f64` until after subtracting the first visible row's origin.

pub const TOTAL_ROWS: u64 = 60_000_000;
pub const CHUNK_ROWS: u32 = 4096;
/// Tide default-density packet-list row height (`theme::Density::Default`).
pub const DEFAULT_ROW_HEIGHT_PX: f64 = 20.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RowAddress {
    pub chunk_index: u32,
    pub first_local_row: u32,
    /// Negative or zero subpixel offset in `(-effective_row_height_px, 0.0]` for the first visible row.
    pub subpixel_y: f32,
    pub global_first_row: u64,
    pub effective_row_height_px: f32,
    pub row_height_phys: u64,
}

#[inline]
pub fn sanitize_scale_factor(sf: f32) -> f32 {
    if sf.is_finite() {
        sf.clamp(0.25, 8.0)
    } else {
        1.0
    }
}

#[inline]
pub fn total_chunks(total_rows: u64, chunk_rows: u32) -> u32 {
    debug_assert!(chunk_rows > 0);
    total_rows.div_ceil(chunk_rows as u64) as u32
}

#[inline]
pub fn snap_row_height_phys(logical_row_height_px: f64, scale_factor: f32) -> u64 {
    let sf = sanitize_scale_factor(scale_factor) as f64;
    ((logical_row_height_px * sf).round() as u64).max(1)
}

#[inline]
pub fn effective_row_height_px(logical_row_height_px: f64, scale_factor: f32) -> f32 {
    let sf = sanitize_scale_factor(scale_factor);
    (snap_row_height_phys(logical_row_height_px, sf) as f32) / sf
}

#[inline]
pub fn effective_row_height_px_f64(logical_row_height_px: f64, scale_factor: f32) -> f64 {
    snap_row_height_phys(logical_row_height_px, scale_factor) as f64
        / f64::from(sanitize_scale_factor(scale_factor))
}

#[inline]
pub fn row_to_scroll_y(row: u64, row_height_px: f64) -> f64 {
    (row as f64) * row_height_px
}

#[inline]
pub fn row_to_scroll_y_dpi(row: u64, logical_row_height_px: f64, scale_factor: f32) -> f64 {
    let sf_f32 = sanitize_scale_factor(scale_factor);
    let sf = sf_f32 as f64;
    let row_height_phys = snap_row_height_phys(logical_row_height_px, sf_f32);
    ((row.saturating_mul(row_height_phys)) as f64) / sf
}

#[inline]
pub fn max_scroll_y(total_rows: u64, viewport_height_px: f64, row_height_px: f64) -> f64 {
    max_scroll_y_dpi(total_rows, viewport_height_px, row_height_px, 1.0)
}

#[inline]
pub fn max_scroll_y_dpi(
    total_rows: u64,
    viewport_height_px: f64,
    logical_row_height_px: f64,
    scale_factor: f32,
) -> f64 {
    if total_rows == 0 || logical_row_height_px <= 0.0 || !logical_row_height_px.is_finite() {
        return 0.0;
    }
    let sf_f32 = sanitize_scale_factor(scale_factor);
    let sf = sf_f32 as f64;
    let row_height_phys = snap_row_height_phys(logical_row_height_px, sf_f32);
    let total_height = ((total_rows.saturating_mul(row_height_phys)) as f64) / sf;
    let vp = if viewport_height_px.is_finite() {
        viewport_height_px.max(0.0)
    } else {
        0.0
    };
    let max_offset = (total_height - vp).max(0.0);
    let last_row_origin = (((total_rows - 1).saturating_mul(row_height_phys)) as f64) / sf;
    max_offset.min(last_row_origin)
}

/// Maps an `f64` logical pixel scroll offset with fractional DPI integer-physical snapping
/// directly to `(chunk_index, first_local_row, subpixel_y, global_first_row, effective_row_height_px, row_height_phys)`.
#[inline]
pub fn map_scroll_y_dpi(
    scroll_y_px: f64,
    logical_row_height_px: f64,
    scale_factor: f32,
    total_rows: u64,
    chunk_rows: u32,
) -> RowAddress {
    debug_assert!(logical_row_height_px > 0.0);
    debug_assert!(chunk_rows > 0);

    let sf_f32 = sanitize_scale_factor(scale_factor);
    let sf = sf_f32 as f64;
    let row_height_phys: u64 = ((logical_row_height_px * sf).round() as u64).max(1);
    let effective_row_height_px: f32 = (row_height_phys as f32) / sf_f32;

    if total_rows == 0 {
        return RowAddress {
            chunk_index: 0,
            first_local_row: 0,
            subpixel_y: 0.0,
            global_first_row: 0,
            effective_row_height_px,
            row_height_phys,
        };
    }

    let max_content_phys: u64 = total_rows.saturating_mul(row_height_phys);
    let max_content_logical: f64 = (max_content_phys as f64) / sf;
    let clamped_logical = if scroll_y_px.is_finite() {
        scroll_y_px.clamp(0.0, max_content_logical)
    } else {
        0.0
    };

    let scroll_phys: u64 = (clamped_logical * sf)
        .round()
        .clamp(0.0, max_content_phys as f64) as u64;
    let global_first_row = (scroll_phys / row_height_phys).min(total_rows - 1);
    let rem_phys = scroll_phys
        .saturating_sub(global_first_row * row_height_phys)
        .min(row_height_phys - 1);
    let subpixel_y = if rem_phys == 0 {
        0.0
    } else {
        -((rem_phys as f32) / sf_f32)
    };

    let chunk_rows_u64 = chunk_rows as u64;
    let chunk_index = (global_first_row / chunk_rows_u64) as u32;
    let first_local_row = (global_first_row % chunk_rows_u64) as u32;

    RowAddress {
        chunk_index,
        first_local_row,
        subpixel_y,
        global_first_row,
        effective_row_height_px,
        row_height_phys,
    }
}

/// Maps an `f64` pixel scroll offset at `scale_factor = 1.0`.
#[inline]
pub fn map_scroll_y(
    scroll_y_px: f64,
    row_height_px: f64,
    total_rows: u64,
    chunk_rows: u32,
) -> RowAddress {
    map_scroll_y_dpi(scroll_y_px, row_height_px, 1.0, total_rows, chunk_rows)
}
