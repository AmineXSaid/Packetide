//! Packet bytes: offset, 16 hex bytes, ASCII. Bytes are read off the UI thread.

use std::sync::Arc;

use gpui_kit::*;

use crate::theme::{MONO_FONT, PALETTE};

pub const BYTES_PER_ROW: usize = 16;

pub struct HexView {
    bytes: Option<Arc<Vec<u8>>>,
    loading: bool,
    scroll: UniformListScrollHandle,
}

impl HexView {
    pub fn new() -> Self {
        Self {
            bytes: None,
            loading: false,
            scroll: UniformListScrollHandle::new(),
        }
    }

    pub fn set_loading(&mut self, cx: &mut Context<Self>) {
        self.loading = true;
        cx.notify();
    }

    pub fn set_bytes(&mut self, b: Option<Arc<Vec<u8>>>, cx: &mut Context<Self>) {
        self.bytes = b;
        self.loading = false;
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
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
    let ascii = chunk
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    (format!("{start:04x}"), hex, ascii)
}

impl Render for HexView {
    fn render(&mut self, _: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let p = PALETTE();
        let base = div().size_full().font_family(MONO_FONT).text_size(px(12.0));
        let Some(bytes) = self.bytes.clone() else {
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
        let rows = bytes.len().div_ceil(BYTES_PER_ROW);
        base.child(
            uniform_list("hex-rows", rows, move |range, _, _| {
                range
                    .map(|r| {
                        let (off, hex, ascii) = format_row(&bytes, r);
                        div()
                            .h(px(20.0))
                            .flex()
                            .items_center()
                            .gap_4()
                            .px_3()
                            .whitespace_nowrap()
                            .child(div().w(px(36.0)).text_color(p.subtle).child(off))
                            .child(div().w(px(400.0)).text_color(p.fg).child(hex))
                            .child(div().text_color(p.muted).child(ascii))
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
}
