//! Bounded O(1) LRU `ShapedLineCache` (keyed by full style + `FontKey`) with empty-bucket
//! pruning and zero-allocation `AsciiMonoAtlas` pre-cached monospace `paint_glyph` fast path
//! with a 2,048-byte UTF-8 cap.

use std::collections::HashMap;

use gpui_kit::{
    App, Font, FontFeatures, FontId, FontStyle, FontWeight, GlyphId, Hsla, Pixels, Point,
    ShapedLine, SharedString, TextAlign, TextRun, Window, point, px,
};

pub const DEFAULT_SHAPED_CACHE_CAPACITY: usize = 4096;
pub const MAX_CELL_DISPLAY_BYTES: usize = 2048;
const ASCII_MIN: u8 = 0x20;
const ASCII_MAX: u8 = 0x7E;
const ASCII_COUNT: usize = (ASCII_MAX - ASCII_MIN + 1) as usize; // 95 printable ASCII bytes
const NONE_IDX: u32 = u32::MAX;

/// Cleanly slices `s` at a UTF-8 codepoint boundary `<= max_bytes`.
#[inline]
pub fn truncate_utf8_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(clippy::enum_variant_names)]
pub enum TextStyleId {
    RowDarkText = 0,
    RowSelectedText = 1,
    RowExpertText = 2,
    RowMutedText = 3,
    HeaderText = 4,
    TreeRootText = 5,
    TreeFieldText = 6,
    TreeSelectedText = 7,
    HexOffsetText = 8,
    HexBytesText = 9,
    HexAsciiText = 10,
    HexHighlightText = 11,
    BadgeLightText = 12,
    MonoAccentText = 13,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FontKey {
    pub family: SharedString,
    pub weight: FontWeight,
    pub style: FontStyle,
    pub features: FontFeatures,
    pub fallbacks: Option<Vec<String>>,
}

impl From<&Font> for FontKey {
    fn from(font: &Font) -> Self {
        Self {
            family: font.family.clone(),
            weight: font.weight,
            style: font.style,
            features: font.features.clone(),
            fallbacks: font.fallbacks.as_ref().map(|f| f.fallback_list().to_vec()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StyleMetaKey {
    pub style_id: u8,
    pub font: FontKey,
    pub font_size_bits: u32,
    pub color_rgba_u32: u32,
    pub scale_factor_bits: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TextCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub len: usize,
    pub capacity: usize,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AsciiAtlasStats {
    pub fast_path_calls: u64,
    pub ascii_glyph_paints: u64,
    pub atlas_rebuilds: u64,
    pub advance_px: f32,
    pub is_uniform_mono: bool,
}

struct LruNode<V> {
    meta: StyleMetaKey,
    key: Box<str>,
    value: V,
    prev: u32,
    next: u32,
}

/// Pure bounded O(1) LRU keyed by `(StyleMetaKey, Box<str>)` with automatic empty-bucket pruning.
pub struct BoundedStyledLru<V> {
    capacity: usize,
    buckets: HashMap<StyleMetaKey, HashMap<Box<str>, u32>>,
    nodes: Vec<LruNode<V>>,
    head: u32, // MRU
    tail: u32, // LRU
    pub hits: u64,
    pub misses: u64,
}

impl<V> BoundedStyledLru<V> {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            capacity: cap,
            buckets: HashMap::with_capacity(32),
            nodes: Vec::with_capacity(cap),
            head: NONE_IDX,
            tail: NONE_IDX,
            hits: 0,
            misses: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    fn detach(&mut self, idx: u32) {
        let (prev, next) = {
            let n = &self.nodes[idx as usize];
            (n.prev, n.next)
        };
        if prev != NONE_IDX {
            self.nodes[prev as usize].next = next;
        } else {
            self.head = next;
        }
        if next != NONE_IDX {
            self.nodes[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }
        self.nodes[idx as usize].prev = NONE_IDX;
        self.nodes[idx as usize].next = NONE_IDX;
    }

    fn attach_front(&mut self, idx: u32) {
        self.nodes[idx as usize].prev = NONE_IDX;
        self.nodes[idx as usize].next = self.head;
        if self.head != NONE_IDX {
            self.nodes[self.head as usize].prev = idx;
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

    pub fn get_or_insert_with(
        &mut self,
        meta: StyleMetaKey,
        text: &str,
        build: impl FnOnce() -> V,
    ) -> &V {
        if let Some(&node_idx) = self.buckets.get(&meta).and_then(|m| m.get(text)) {
            self.hits += 1;
            self.move_to_front(node_idx);
            return &self.nodes[node_idx as usize].value;
        }

        self.misses += 1;
        let value = build();
        let key_box: Box<str> = text.into();

        if self.nodes.len() < self.capacity {
            let idx = self.nodes.len() as u32;
            self.nodes.push(LruNode {
                meta: meta.clone(),
                key: key_box.clone(),
                value,
                prev: NONE_IDX,
                next: NONE_IDX,
            });
            self.buckets.entry(meta).or_default().insert(key_box, idx);
            self.attach_front(idx);
            &self.nodes[idx as usize].value
        } else {
            let evict_idx = self.tail;
            self.detach(evict_idx);
            {
                let old = &self.nodes[evict_idx as usize];
                if let Some(map) = self.buckets.get_mut(&old.meta) {
                    map.remove(old.key.as_ref());
                    if map.is_empty() {
                        self.buckets.remove(&old.meta);
                    }
                }
            }
            self.nodes[evict_idx as usize] = LruNode {
                meta: meta.clone(),
                key: key_box.clone(),
                value,
                prev: NONE_IDX,
                next: NONE_IDX,
            };
            self.buckets
                .entry(meta)
                .or_default()
                .insert(key_box, evict_idx);
            self.attach_front(evict_idx);
            &self.nodes[evict_idx as usize].value
        }
    }
}

/// Bounded O(1) LRU cache for shaped lines keyed by the full style tuple:
/// `(style_id, font, font_size_bits, color_rgba_u32, scale_factor_bits, truncated_text)`.
pub struct ShapedLineCache {
    lru: BoundedStyledLru<ShapedLine>,
}

impl ShapedLineCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            lru: BoundedStyledLru::new(capacity),
        }
    }

    pub fn stats(&self) -> TextCacheStats {
        TextCacheStats {
            hits: self.lru.hits,
            misses: self.lru.misses,
            len: self.lru.len(),
            capacity: self.lru.capacity(),
        }
    }

    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.lru.bucket_count()
    }

    /// Gets a cached `ShapedLine` or shapes & caches it via `window.text_system().shape_line`.
    /// Zero heap allocations on cache hit; input is capped at `MAX_CELL_DISPLAY_BYTES`.
    pub fn get_or_shape(
        &mut self,
        style_id: TextStyleId,
        text: &str,
        font: &Font,
        font_size: Pixels,
        color: Hsla,
        window: &Window,
    ) -> &ShapedLine {
        let truncated = truncate_utf8_boundary(text, MAX_CELL_DISPLAY_BYTES);
        let meta = StyleMetaKey {
            style_id: style_id as u8,
            font: FontKey::from(font),
            font_size_bits: f32::from(font_size).to_bits(),
            color_rgba_u32: u32::from(color.to_rgb()),
            scale_factor_bits: window.scale_factor().to_bits(),
        };

        self.lru.get_or_insert_with(meta, truncated, || {
            let shared: SharedString = truncated.to_owned().into();
            let run = TextRun {
                len: shared.len(),
                font: font.clone(),
                color,
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            window
                .text_system()
                .shape_line(shared, font_size, &[run], None)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AtlasKey {
    font: FontKey,
    font_size_bits: u32,
    scale_factor_bits: u32,
}

/// Pre-shaped printable ASCII (`0x20..=0x7E`) monospace glyph atlas.
///
/// Shapes each of the 95 printable ASCII characters **once** per `(FontKey, font_size_bits, scale_factor_bits)`
/// and paints pure-ASCII monospace cells via `window.paint_glyph(...)` in a zero-allocation loop
/// only when the font is verified uniform-monospace across sampled glyphs and every character has a glyph.
pub struct AsciiMonoAtlas {
    key: Option<AtlasKey>,
    glyphs: [Option<(FontId, GlyphId)>; ASCII_COUNT],
    advance_px: Pixels,
    ascent: Pixels,
    descent: Pixels,
    is_uniform_mono: bool,
    pub fast_path_calls: u64,
    pub ascii_glyph_paints: u64,
    pub atlas_rebuilds: u64,
}

impl AsciiMonoAtlas {
    pub fn new() -> Self {
        Self {
            key: None,
            glyphs: [None; ASCII_COUNT],
            advance_px: px(7.2),
            ascent: px(10.0),
            descent: px(3.0),
            is_uniform_mono: false,
            fast_path_calls: 0,
            ascii_glyph_paints: 0,
            atlas_rebuilds: 0,
        }
    }

    #[inline]
    pub fn advance_px(&self) -> Pixels {
        self.advance_px
    }

    #[inline]
    pub fn is_uniform_mono(&self) -> bool {
        self.is_uniform_mono
    }

    pub fn stats(&self) -> AsciiAtlasStats {
        AsciiAtlasStats {
            fast_path_calls: self.fast_path_calls,
            ascii_glyph_paints: self.ascii_glyph_paints,
            atlas_rebuilds: self.atlas_rebuilds,
            advance_px: f32::from(self.advance_px),
            is_uniform_mono: self.is_uniform_mono,
        }
    }

    pub fn ensure_built(&mut self, font: &Font, font_size: Pixels, window: &Window) {
        let font_size_bits = f32::from(font_size).to_bits();
        let scale_factor_bits = window.scale_factor().to_bits();
        if let Some(ref k) = self.key
            && k.font.family == font.family
            && k.font.weight == font.weight
            && k.font.style == font.style
            && k.font.features == font.features
            && k.font.fallbacks.as_deref() == font.fallbacks.as_ref().map(|f| f.fallback_list())
            && k.font_size_bits == font_size_bits
            && k.scale_factor_bits == scale_factor_bits
        {
            return;
        }

        // Shape '0' first to establish reference advance_px and primary_font_id.
        let zero_run = TextRun {
            len: 1,
            font: font.clone(),
            color: gpui_kit::white(),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let shaped_zero =
            window
                .text_system()
                .shape_line(SharedString::from("0"), font_size, &[zero_run], None);
        let measured_advance = shaped_zero.width;
        let measured_f32 = f32::from(measured_advance);
        let primary_font_id: Option<FontId> = if shaped_zero.runs.len() == 1 {
            shaped_zero.runs.first().and_then(|r| {
                (r.glyphs.len() == 1 && r.glyphs[0].id != GlyphId(0)).then_some(r.font_id)
            })
        } else {
            None
        };

        let mut new_glyphs: [Option<(FontId, GlyphId)>; ASCII_COUNT] = [None; ASCII_COUNT];
        let mut max_ascent = shaped_zero.ascent;
        let mut max_descent = shaped_zero.descent;
        let mut all_uniform_mono = measured_f32 > 0.0 && primary_font_id.is_some();

        for b in ASCII_MIN..=ASCII_MAX {
            let shaped = if b == b'0' {
                shaped_zero.clone()
            } else {
                let ch_bytes = [b];
                let s = std::str::from_utf8(&ch_bytes).unwrap();
                let shared: SharedString = s.to_owned().into();
                let run = TextRun {
                    len: 1,
                    font: font.clone(),
                    color: gpui_kit::white(),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                window
                    .text_system()
                    .shape_line(shared, font_size, &[run], None)
            };

            if shaped.ascent > max_ascent {
                max_ascent = shaped.ascent;
            }
            if shaped.descent > max_descent {
                max_descent = shaped.descent;
            }

            let valid_glyph = if let Some(prim_id) = primary_font_id
                && shaped.runs.len() == 1
            {
                let run = &shaped.runs[0];
                if run.glyphs.len() == 1 {
                    let glyph = &run.glyphs[0];
                    let width_diff = (f32::from(shaped.width) - measured_f32).abs();
                    if glyph.id != GlyphId(0) && run.font_id == prim_id && width_diff <= 0.05 {
                        Some((run.font_id, glyph.id))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if valid_glyph.is_none() {
                all_uniform_mono = false;
            }
            new_glyphs[(b - ASCII_MIN) as usize] = valid_glyph;
        }

        self.glyphs = new_glyphs;
        self.is_uniform_mono = all_uniform_mono;
        self.advance_px = if measured_advance > px(0.0) {
            measured_advance
        } else {
            px(f32::from(font_size) * 0.6)
        };
        self.ascent = max_ascent;
        self.descent = max_descent;
        self.key = Some(AtlasKey {
            font: FontKey::from(font),
            font_size_bits,
            scale_factor_bits,
        });
        self.atlas_rebuilds += 1;
    }

    /// Paints `text` (truncated cleanly at `<= 2,048 B` UTF-8 boundary):
    /// - Only takes the `window.paint_glyph` fast path when `is_uniform_mono` is `true`,
    ///   every byte is printable ASCII (`0x20..=0x7E`), and every byte has `self.glyphs[b - 0x20].is_some()`.
    /// - Otherwise, falls back cleanly to `ShapedLineCache::get_or_shape(...)`.
    #[allow(clippy::too_many_arguments)]
    pub fn paint_ascii_or_cached(
        &mut self,
        cache: &mut ShapedLineCache,
        style_id: TextStyleId,
        text: &str,
        origin: Point<Pixels>,
        line_height: Pixels,
        font: &Font,
        font_size: Pixels,
        color: Hsla,
        window: &mut Window,
        cx: &mut App,
    ) {
        let truncated = truncate_utf8_boundary(text, MAX_CELL_DISPLAY_BYTES);
        if truncated.is_empty() {
            return;
        }

        let is_pure_ascii = truncated
            .as_bytes()
            .iter()
            .all(|&b| (ASCII_MIN..=ASCII_MAX).contains(&b));

        if is_pure_ascii {
            self.ensure_built(font, font_size, window);
            if self.is_uniform_mono
                && truncated
                    .as_bytes()
                    .iter()
                    .all(|&b| self.glyphs[(b - ASCII_MIN) as usize].is_some())
            {
                self.fast_path_calls += 1;
                let baseline_y =
                    origin.y + self.ascent + (line_height - self.ascent - self.descent) * 0.5;
                let advance = self.advance_px;
                for (idx, &b) in truncated.as_bytes().iter().enumerate() {
                    if b == b' ' {
                        continue;
                    }
                    if let Some((font_id, glyph_id)) = self.glyphs[(b - ASCII_MIN) as usize] {
                        let glyph_origin = point(origin.x + advance * (idx as f32), baseline_y);
                        let _ =
                            window.paint_glyph(glyph_origin, font_id, glyph_id, font_size, color);
                        self.ascii_glyph_paints += 1;
                    }
                }
                return;
            }
        }

        let shaped = cache.get_or_shape(style_id, truncated, font, font_size, color, window);
        let _ = shaped.paint(origin, line_height, TextAlign::Left, None, window, cx);
    }
}

impl Default for AsciiMonoAtlas {
    fn default() -> Self {
        Self::new()
    }
}
