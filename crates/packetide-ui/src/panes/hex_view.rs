//! Packet bytes: offset, 16 hex bytes, ASCII, for each data source the dissector produced
//! (the frame, reassembled PDUs, decrypted or decompressed data). The field selected or
//! hovered in Packet details is highlighted. Bytes are read off the UI thread.

use std::ops::Range;
use std::sync::Arc;

use gpui_kit::*;

use crate::theme::{MONO_FONT, PALETTE};

pub const BYTES_PER_ROW: usize = 16;

pub struct Source {
    pub name: String,
    pub data: Arc<Vec<u8>>,
}

pub struct HexView {
    sources: Vec<Source>,
    active: usize,
    /// (data source, byte range) of the field to highlight.
    highlight: Option<(usize, Range<usize>)>,
    loading: bool,
    scroll: UniformListScrollHandle,
}

impl HexView {
    pub fn new() -> Self {
        Self {
            sources: Vec::new(),
            active: 0,
            highlight: None,
            loading: false,
            scroll: UniformListScrollHandle::new(),
        }
    }

    pub fn is_loading(&self) -> bool {
        self.loading
    }

    pub fn set_loading(&mut self, cx: &mut Context<Self>) {
        self.loading = true;
        cx.notify();
    }

    /// Just the frame's bytes (before, or without, the dissector's data sources).
    pub fn set_bytes(&mut self, b: Option<Arc<Vec<u8>>>, cx: &mut Context<Self>) {
        let sources = b
            .map(|data| {
                vec![Source {
                    name: "Frame".into(),
                    data,
                }]
            })
            .unwrap_or_default();
        self.set_sources(sources, cx);
    }

    /// Replaces the data sources; keeps the scroll position if the first source is unchanged
    /// (the dissector's "Packet" source arriving after the raw frame bytes).
    pub fn set_sources(&mut self, sources: Vec<Source>, cx: &mut Context<Self>) {
        let same = matches!((self.sources.first(), sources.first()), (Some(a), Some(b)) if a.data == b.data);
        if !same {
            self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            self.highlight = None;
        }
        if self.active >= sources.len() || !same {
            self.active = 0;
        }
        self.sources = sources;
        self.loading = false;
        cx.notify();
    }

    pub fn tabs(&self) -> Vec<(String, usize)> {
        self.sources
            .iter()
            .map(|s| (s.name.clone(), s.data.len()))
            .collect()
    }

    pub fn active(&self) -> usize {
        self.active
    }

    pub fn set_active(&mut self, i: usize, cx: &mut Context<Self>) {
        if i < self.sources.len() && i != self.active {
            self.active = i;
            self.scroll.scroll_to_item(0, ScrollStrategy::Top);
            cx.notify();
        }
    }

    /// Highlights `len` bytes at `start` of data source `ds` and brings them into view,
    /// switching tabs if the field lives in another data source (as Wireshark does).
    pub fn set_highlight(&mut self, h: Option<(usize, usize, usize)>, cx: &mut Context<Self>) {
        let h = h.filter(|(ds, _, len)| *ds < self.sources.len() && *len > 0);
        let new = h.map(|(ds, start, len)| (ds, start..start + len));
        if new == self.highlight {
            return;
        }
        if let Some((ds, r)) = &new {
            if *ds != self.active {
                self.active = *ds;
            }
            self.scroll
                .scroll_to_item(r.start / BYTES_PER_ROW, ScrollStrategy::Nearest);
        }
        self.highlight = new;
        cx.notify();
    }
}

pub fn format_row(bytes: &[u8], row: usize) -> (String, String, String) {
    let start = row * BYTES_PER_ROW;
    let chunk = &bytes[start..(start + BYTES_PER_ROW).min(bytes.len())];
    let mut hex = String::with_capacity(BYTES_PER_ROW * 3 + 1);
    for (i, b) in chunk.iter().enumerate() {
        if i == 8 {
            hex.push(' ');
        }
        hex.push_str(&format!("{b:02x} "));
    }
    let ascii = chunk.iter().map(|&b| ascii_char(b)).collect();
    (format!("{start:04x}"), hex, ascii)
}

fn ascii_char(b: u8) -> char {
    if (0x20..0x7f).contains(&b) {
        b as char
    } else {
        '.'
    }
}

/// Character offsets in a [`format_row`] hex string covering bytes `a..b` of the row.
fn hex_span(a: usize, b: usize) -> Range<usize> {
    let pos = |i: usize| i * 3 + usize::from(i >= 8);
    // The highlight ends after the last byte's two digits, not its trailing space.
    pos(a)..pos(b - 1) + 2
}

fn styled(text: String, hl: Option<Range<usize>>, base: Hsla, on: Hsla, bg: Hsla) -> StyledText {
    let mut runs = Vec::new();
    let st = |color: Hsla, background: Option<Hsla>, len: usize| TextRun {
        len,
        font: font(MONO_FONT),
        color,
        background_color: background,
        underline: None,
        strikethrough: None,
    };
    match hl {
        Some(r) if r.start < r.end && r.end <= text.len() => {
            if r.start > 0 {
                runs.push(st(base, None, r.start));
            }
            runs.push(st(on, Some(bg), r.end - r.start));
            if r.end < text.len() {
                runs.push(st(base, None, text.len() - r.end));
            }
        }
        _ => runs.push(st(base, None, text.len())),
    }
    StyledText::new(text).with_runs(runs)
}

impl Render for HexView {
    fn render(&mut self, _: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let p = PALETTE();
        let base = div().size_full().font_family(MONO_FONT).text_size(px(12.0));
        let Some(src) = self.sources.get(self.active) else {
            // A packet's bytes load in well under 150 ms, so no spinner: just the quiet hint.
            return base
                .flex()
                .items_center()
                .justify_center()
                .text_color(p.subtle)
                .font_family(crate::theme::UI_FONT)
                .child(if self.loading {
                    ""
                } else {
                    "Packet bytes appear here"
                })
                .into_any_element();
        };
        let bytes = src.data.clone();
        let hl = self
            .highlight
            .as_ref()
            .filter(|(ds, _)| *ds == self.active)
            .map(|(_, r)| r.clone());
        let rows = bytes.len().div_ceil(BYTES_PER_ROW);
        base.child(
            uniform_list("hex-rows", rows, move |range, _, _| {
                range
                    .map(|r| {
                        let (off, hex, ascii) = format_row(&bytes, r);
                        let row_start = r * BYTES_PER_ROW;
                        let row_end = (row_start + BYTES_PER_ROW).min(bytes.len());
                        let local = hl.as_ref().and_then(|h| {
                            let a = h.start.max(row_start);
                            let b = h.end.min(row_end);
                            (a < b).then(|| (a - row_start, b - row_start))
                        });
                        let hl_bg = p.accent.opacity(0.35);
                        div()
                            .h(px(20.0))
                            .flex()
                            .items_center()
                            .gap_4()
                            .px_3()
                            .whitespace_nowrap()
                            .child(div().w(px(36.0)).text_color(p.subtle).child(off))
                            .child(div().w(px(400.0)).child(styled(
                                hex,
                                local.map(|(a, b)| hex_span(a, b)),
                                p.fg,
                                p.fg,
                                hl_bg,
                            )))
                            .child(div().child(styled(
                                ascii,
                                local.map(|(a, b)| a..b),
                                p.muted,
                                p.fg,
                                hl_bg,
                            )))
                    })
                    .collect()
            })
            .track_scroll(&self.scroll)
            .size_full()
            .py_1(),
        )
        .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn row_format() {
        let b: Vec<u8> = (0x41..0x41 + 20).collect();
        let (o, h, a) = super::format_row(&b, 0);
        assert_eq!(o, "0000");
        assert_eq!(h, "41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50 ");
        assert_eq!(a, "ABCDEFGHIJKLMNOP");
        let (o, _, a) = super::format_row(&b, 1);
        assert_eq!((o.as_str(), a.as_str()), ("0010", "QRST"));
    }

    #[test]
    fn hex_spans_skip_the_middle_gap() {
        let (_, h, _) = super::format_row(&[0u8; 16], 0);
        assert_eq!(&h[super::hex_span(0, 1)], "00");
        assert_eq!(&h[super::hex_span(7, 9)], "00  00");
        assert_eq!(&h[super::hex_span(8, 16)], "00 00 00 00 00 00 00 00");
    }
}
